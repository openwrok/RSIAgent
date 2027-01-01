//! Read-only watcher handler for `view.findings.list`
//! (`plan2:AM-54`, `plan2:D-95`, `plan2:D-111`, `plan2:H3-01`, `plan2:H3-02`, `plan2:H3-03`).
//!
//! Runs exclusively inside a single namespace-bound [`evo_storage::views::ReadOnlyTx`]
//! opened from [`ViewContext`] and [`ReadOnlyStore`], closes the read transaction
//! before selection and JSON assembly, performs zero writes and zero outbound
//! calls, and enforces all shared pagination, cursor, and byte-limit invariants.

use super::{Key, PAGED, Paged, Row, ViewContext, assemble_page, page_request};
use crate::monitoring::findings::{
    Condition, Finding, Kind, Limit, Record, Severity, describe, select,
};
use evo_core::management_registry::MANAGEMENT_CATALOG;
use evo_core::{Error, Result};
use evo_storage::views::{
    FindingAckRecord, FindingsInputs, ReadOnlyStore, ViewFindingBackupStatus,
};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

fn paged_spec() -> Result<&'static Paged> {
    PAGED
        .iter()
        .find(|entry| entry.name == "view.findings.list")
        .ok_or(Error::Internal)
}

fn invalid_input() -> Error {
    Error::Invalid("invalid_input".into())
}

fn parse_severity(text: &str) -> Result<Severity> {
    match text {
        "critical" => Ok(Severity::Critical),
        "warn" => Ok(Severity::Warn),
        "info" => Ok(Severity::Info),
        _ => Err(invalid_input()),
    }
}

fn severity_str(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "critical",
        Severity::Warn => "warn",
        Severity::Info => "info",
    }
}

fn parse_kind(text: &str) -> Result<Kind> {
    match text {
        "host_cert_expiring" => Ok(Kind::HostCertExpiring),
        "budget_low" => Ok(Kind::BudgetLow),
        "budget_unreconciled" => Ok(Kind::BudgetUnreconciled),
        "candidate_pending_stale" => Ok(Kind::CandidatePendingStale),
        "rollback_recorded" => Ok(Kind::RollbackRecorded),
        "job_blocked" => Ok(Kind::JobBlocked),
        "recall_silent" => Ok(Kind::RecallSilent),
        "capture_silent" => Ok(Kind::CaptureSilent),
        "capacity_near_limit" => Ok(Kind::CapacityNearLimit),
        "revoke_cleanup_pending" => Ok(Kind::RevokeCleanupPending),
        "backup_stale" => Ok(Kind::BackupStale),
        "dev_channel_active" => Ok(Kind::DevChannelActive),
        "policy_unverified_benefit" => Ok(Kind::PolicyUnverifiedBenefit),
        _ => Err(invalid_input()),
    }
}

pub(crate) fn kind_str(kind: Kind) -> &'static str {
    match kind {
        Kind::HostCertExpiring => "host_cert_expiring",
        Kind::BudgetLow => "budget_low",
        Kind::BudgetUnreconciled => "budget_unreconciled",
        Kind::CandidatePendingStale => "candidate_pending_stale",
        Kind::RollbackRecorded => "rollback_recorded",
        Kind::JobBlocked => "job_blocked",
        Kind::RecallSilent => "recall_silent",
        Kind::CaptureSilent => "capture_silent",
        Kind::CapacityNearLimit => "capacity_near_limit",
        Kind::RevokeCleanupPending => "revoke_cleanup_pending",
        Kind::BackupStale => "backup_stale",
        Kind::DevChannelActive => "dev_channel_active",
        Kind::PolicyUnverifiedBenefit => "policy_unverified_benefit",
    }
}

/// Registered management operation names in deterministic ascending order
/// (bounded by `MANAGEMENT_CATALOG.len() == 109`, `plan2:H3-03`).
pub(crate) fn catalog_operations() -> Vec<&'static str> {
    let mut ops: Vec<&'static str> = MANAGEMENT_CATALOG.iter().map(|entry| entry.name).collect();
    ops.sort_unstable();
    ops
}

/// Materialize all pre-truncation watcher candidate findings from single-snapshot
/// storage inputs (`plan2:H3-01`, `plan2:H3-02`, `plan2:H3-04`).
///
/// Returns `(candidates_in_read_order, rollback_source_truncated)`.
pub(crate) fn describe_findings_inputs(
    inputs: &FindingsInputs,
    as_of_ms: i64,
) -> Result<(Vec<Finding>, bool)> {
    let mut candidates = Vec::new();
    let mut push = |condition: Condition| -> Result<()> {
        if let Some(finding) = describe(&condition, as_of_ms)? {
            candidates.push(finding);
        }
        Ok(())
    };

    for row in &inputs.budget_low {
        push(Condition::BudgetLow {
            billing_scope: row.billing_scope.clone(),
            root_budget_id: row.root_budget_id.clone(),
            used: row.used_micros,
            limit: row.limit_micros,
            created_at_s: row.created_at_s,
        })?;
    }

    for call in &inputs.budget_unreconciled {
        push(Condition::BudgetUnreconciled {
            billing_scope: call.billing_scope.clone(),
            call_id: call.call_id.clone(),
            dispatched_at_s: call.dispatched_at_s,
        })?;
    }

    for cand in &inputs.candidate_pending_stale {
        push(Condition::CandidatePendingStale {
            candidate: Record {
                id: cand.candidate_id.clone(),
                at_ms: cand.created_at_ms,
            },
        })?;
    }

    for rel in &inputs.rollback_recorded {
        push(Condition::RollbackRecorded {
            profile_id: rel.profile_id.clone(),
            release_id: rel.release_id.clone(),
        })?;
    }

    for job in &inputs.job_blocked {
        push(Condition::JobBlocked {
            operation: job.operation.clone(),
            job_id: job.job_id.clone(),
            created_at_s: job.created_at_s,
        })?;
    }

    // Instance capacity limits strictly precede bank limits so banks can never
    // crowd out instance limits (`plan2:D-95`, `plan2:H3-02`).
    let inst = inputs.instance_capacity;
    if inst.runs_limit > 0 {
        push(Condition::CapacityNearLimit {
            limit: Limit::Runs,
            used: inst.runs_used,
            cap: inst.runs_limit,
        })?;
    }
    if inst.events_limit > 0 {
        push(Condition::CapacityNearLimit {
            limit: Limit::Events,
            used: inst.events_used,
            cap: inst.events_limit,
        })?;
    }
    if inst.skills_limit > 0 {
        push(Condition::CapacityNearLimit {
            limit: Limit::Skills,
            used: inst.skills_used,
            cap: inst.skills_limit,
        })?;
    }
    for bank in &inputs.bank_capacities {
        if bank.records_total_limit > 0 {
            push(Condition::CapacityNearLimit {
                limit: Limit::RecordsTotal(bank.bank_id.clone()),
                used: bank.records_total,
                cap: bank.records_total_limit,
            })?;
        }
        if bank.active_shared_limit > 0 {
            push(Condition::CapacityNearLimit {
                limit: Limit::ActiveRecordsShared(bank.bank_id.clone()),
                used: bank.active_shared,
                cap: bank.active_shared_limit,
            })?;
        }
        if bank.active_session_limit > 0 {
            push(Condition::CapacityNearLimit {
                limit: Limit::ActiveRecordsSession(bank.bank_id.clone()),
                used: bank.active_session,
                cap: bank.active_session_limit,
            })?;
        }
    }

    for job in &inputs.revoke_cleanup_pending {
        push(Condition::RevokeCleanupPending {
            source_id: job.source_id.clone(),
            cleanup_job_id: job.job_id.clone(),
            created_at_s: job.created_at_s,
        })?;
    }

    if let ViewFindingBackupStatus::Stale { last_success } = &inputs.backup_status {
        push(Condition::BackupStale {
            last_success: last_success.clone(),
        })?;
    }

    Ok((candidates, inputs.rollback_source_truncated))
}

fn finding_item_json(finding: &Finding, ack: Option<&FindingAckRecord>) -> Value {
    let ack_val = match ack {
        Some(record) => json!({
            "actor": record.actor,
            "created_at_ms": record.created_at_ms,
        }),
        None => Value::Null,
    };
    json!({
        "finding_key": finding.finding_key,
        "kind": kind_str(finding.kind),
        "severity": severity_str(finding.severity),
        "subject_id": finding.subject_id,
        "occurrence": finding.occurrence,
        "summary": finding.summary,
        "since_ms": finding.since_ms,
        "acked": ack.is_some(),
        "ack": ack_val,
    })
}

/// Execute `view.findings.list` inside a single read-only transaction scoped to
/// `ctx.namespace()` (`plan2:AM-54`, `plan2:D-95`, `plan2:D-111`, `plan2:H3-01`,
/// `plan2:H3-02`, `plan2:H3-03`).
pub(super) async fn findings_list(
    ctx: &ViewContext,
    store: &ReadOnlyStore,
    request: &Value,
    request_bytes: usize,
    as_of_ms: i64,
) -> Result<Value> {
    let spec = paged_spec()?;
    let page_req = page_request(
        spec,
        request,
        request_bytes,
        &["severity", "kind", "include_acked"],
    )?;
    let object = request.as_object().ok_or_else(invalid_input)?;

    let severity_filter = match object.get("severity") {
        None => None,
        Some(val) => Some(parse_severity(val.as_str().ok_or_else(invalid_input)?)?),
    };
    let kind_filter = match object.get("kind") {
        None => None,
        Some(val) => Some(parse_kind(val.as_str().ok_or_else(invalid_input)?)?),
    };
    let include_acked = match object.get("include_acked") {
        None => true,
        Some(val) => val.as_bool().ok_or_else(invalid_input)?,
    };

    let after = match page_req.after.as_deref() {
        None => None,
        Some([Key::Text(sev), Key::Text(key)]) => {
            let sev_parsed =
                parse_severity(sev).map_err(|_| Error::Invalid("invalid_cursor".into()))?;
            if key.len() != 32 || !key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                return Err(Error::Invalid("invalid_cursor".into()));
            }
            Some((sev_parsed, key.as_str()))
        }
        Some(_) => return Err(Error::Invalid("invalid_cursor".into())),
    };

    let operations = catalog_operations();
    let mut tx = ctx.begin_read(store).await?;
    let snapshot_res: Result<(Vec<Finding>, bool, BTreeMap<String, FindingAckRecord>)> = async {
        let inputs = tx.collect_findings_inputs(as_of_ms, &operations).await?;
        let (candidates, rollback_source_truncated) = describe_findings_inputs(&inputs, as_of_ms)?;
        let mut acks = BTreeMap::new();
        for finding in &candidates {
            if let Some(ack) = tx
                .read_finding_ack(&finding.finding_key, kind_str(finding.kind))
                .await?
            {
                acks.insert(finding.finding_key.clone(), ack);
            }
        }
        Ok((candidates, rollback_source_truncated, acks))
    }
    .await;
    tx.close().await?;
    let (candidates, rollback_source_truncated, acks) = snapshot_res?;

    // Per-kind selection happens before view-level filtering (unacked-first,
    // stable, 14 per kind, <= 182 total; `plan2:H3-01`, `plan2:RV-11`).
    let mut selection = select(candidates, |key| acks.contains_key(key));
    if rollback_source_truncated && !selection.truncated_kinds.contains(&Kind::RollbackRecorded) {
        selection.truncated_kinds.push(Kind::RollbackRecorded);
        selection.truncated_kinds.sort();
    }

    let rows: Vec<Row> = selection
        .items
        .into_iter()
        .filter(|listed| {
            if !include_acked && listed.acked {
                return false;
            }
            if let Some(sev) = severity_filter
                && listed.finding.severity != sev
            {
                return false;
            }
            if let Some(kind) = kind_filter
                && listed.finding.kind != kind
            {
                return false;
            }
            if let Some((after_sev, after_key)) = after
                && (listed.finding.severity, listed.finding.finding_key.as_str())
                    <= (after_sev, after_key)
            {
                return false;
            }
            true
        })
        .map(|listed| {
            let ack = acks.get(&listed.finding.finding_key);
            let key = vec![
                Key::Text(severity_str(listed.finding.severity).to_owned()),
                Key::Text(listed.finding.finding_key.clone()),
            ];
            let item = finding_item_json(&listed.finding, ack);
            Row { item, key }
        })
        .collect();

    let mut extra = Map::new();
    let truncated_json: Vec<Value> = selection
        .truncated_kinds
        .into_iter()
        .map(|k| Value::String(kind_str(k).to_owned()))
        .collect();
    extra.insert("truncated_kinds".into(), Value::Array(truncated_json));

    assemble_page(spec, &page_req, rows, as_of_ms, extra)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::release_store::{
        PERSISTENT_RELEASE_SCHEMA, PersistentRelease, PersistentReleaseState,
    };
    use evo_core::{Context, Role, hash};
    use evo_storage::budget::RootBudgetAuthorization;
    use evo_storage::views::FINDING_ACK_SCHEMA;
    use evo_storage::{MANAGEMENT_JOB_V2_SCHEMA, ManagementJobState, ManagementJobV2, Store, sqlx};

    const NS: &str = "findings-unit-ns";
    // 2026-12-10T00:00:00Z and 2027-01-10T00:00:00Z in ms (match findings-selection.json).
    const DEC_2026_MS: i64 = 1_796_860_800_000;
    const JAN_2027_MS: i64 = DEC_2026_MS + 31 * 86_400_000;

    fn ctx() -> Context {
        Context::new(NS, "admin-1", Role::Admin).unwrap()
    }

    fn vctx() -> ViewContext {
        ViewContext::new(NS).unwrap()
    }

    fn d(label: &str) -> String {
        hash(label.as_bytes())
    }

    fn make_job(
        id: &str,
        operation: &str,
        state: ManagementJobState,
        created_at: i64,
    ) -> ManagementJobV2 {
        ManagementJobV2 {
            id: id.into(),
            schema_version: MANAGEMENT_JOB_V2_SCHEMA.into(),
            operation: operation.into(),
            request_key: format!("rk-{id}"),
            payload_digest: d(id),
            owner_actor: "admin-1".into(),
            owner_role: Role::Admin,
            state,
            step: "done".into(),
            private_input_ref: format!("in-{id}"),
            result: None,
            error_code: None,
            cancel_requested: false,
            lease_token: None,
            lease_until: 0,
            generation: 1,
            diagnostics: vec![],
            created_at,
            finished_at: Some(created_at + 1),
            cancel_arrival: None,
            pending_terminal_state: None,
            optimization: None,
            backup: None,
            routing_policy_digest: None,
            routing_model_digest: None,
            development_control_id: None,
        }
    }

    async fn call(ro: &ReadOnlyStore, req: Value, as_of_ms: i64) -> Value {
        let bytes = serde_json::to_vec(&req).unwrap().len();
        findings_list(&vctx(), ro, &req, bytes, as_of_ms)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn exact_second_and_millisecond_boundaries_and_month_rollover() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("exact-bounds.sqlite3");
        let store = Store::open(&db_path).await.unwrap();
        let admin = ctx();
        let ro = ReadOnlyStore::from_store(&store);

        let now_s = DEC_2026_MS / 1_000;
        let day_s = 86_400i64;
        let week_s = 7 * day_s;
        let week_ms = week_s * 1_000;

        // Budget + uncertain calls: exact 86,400s vs 86,399s.
        store
            .authorize_root_budget(
                &admin,
                &RootBudgetAuthorization {
                    billing_scope: "scope-exact".into(),
                    root_budget_id: "rb-exact".into(),
                    currency: "USD".into(),
                    pricing_version: "p-v1".into(),
                    payment_subject: "payer".into(),
                    authorization_receipt_digest: d("exact"),
                    per_call_cap_micros: 100_000,
                    total_limit_micros: 1_000_000,
                    allowed_namespaces: vec![NS.into()],
                    created_at: now_s - 10,
                },
            )
            .await
            .unwrap();

        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(&db_path))
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO root_budget_dispatch_groups (billing_scope, dispatch_group_id, owner_namespace, created_at)
             VALUES ('scope-exact', 'g1', ?1, ?2)",
        )
        .bind(NS)
        .bind(now_s - 2 * day_s)
        .execute(&pool)
        .await
        .unwrap();
        for (cid, ts) in [
            ("call-86400", now_s - day_s),
            ("call-86399", now_s - day_s + 1),
        ] {
            sqlx::query(
                "INSERT INTO root_budget_calls
                 (billing_scope, call_id, dispatch_group_id, namespace, stage, actual_input_digest,
                  reserved_micros, state, lease_token, lease_epoch, lease_until,
                  dispatch_id, execution_closed, execution_closed_at, execution_close_reason,
                  created_at, dispatched_at)
                 VALUES ('scope-exact', ?1, 'g1', ?2, 'reflection', ?3,
                         1000, 'uncertain', 'tok', 1, 0, ?4, 1, ?5, 'done', ?5, ?5)",
            )
            .bind(cid)
            .bind(NS)
            .bind(d(cid))
            .bind(format!("disp-{cid}"))
            .bind(ts)
            .execute(&pool)
            .await
            .unwrap();
        }

        // Pending candidates: exact 7d ms vs 1ms short.
        for (seq, cid, ts_ms) in [
            (1i64, "cand-exact-7d", DEC_2026_MS - week_ms),
            (2i64, "cand-1ms-short", DEC_2026_MS - week_ms + 1),
        ] {
            sqlx::query(
                "INSERT INTO view_candidate_index
                 (namespace, seq, candidate_id, parent_digest, bundle_digest, edit_manifest_digest,
                  report_id, report_digest, profile_id, proposer_actor, state, created_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, NULL, 'p1', 'w1', 'pending', ?7)",
            )
            .bind(NS)
            .bind(seq)
            .bind(cid)
            .bind(d(cid))
            .bind(d(cid))
            .bind(d(cid))
            .bind(ts_ms)
            .execute(&pool)
            .await
            .unwrap();
        }

        // Revoke cleanup jobs: exact 86,400s vs 86,399s.
        for (seq, jid, ts) in [
            (1i64, "rcj-86400", now_s - day_s),
            (2i64, "rcj-86399", now_s - day_s + 1),
        ] {
            sqlx::query(
                "INSERT INTO revoke_cleanup_jobs
                 (namespace, job_id, source_kind, source_id, watermark_seq, watermark_digest,
                  state, processed_nodes, created_at, updated_at)
                 VALUES (?1, ?2, 'run', 'run-1', ?3, ?4, 'pending', 0, ?5, ?5)",
            )
            .bind(NS)
            .bind(jid)
            .bind(seq)
            .bind(d(jid))
            .bind(ts)
            .execute(&pool)
            .await
            .unwrap();
        }
        pool.close().await;

        // Backup job at exact 1700000000s (matches findings-selection.json backup_stale_age).
        let mut session = store.session().await.unwrap();
        let bkp = make_job(
            "bkp-vec",
            "backup.create",
            ManagementJobState::Succeeded,
            1_700_000_000,
        );
        session
            .put(&admin, "job", &bkp.id, "admin-1", &bkp)
            .await
            .unwrap();

        // 15 rolled_back releases with distinct epochs to verify (epoch DESC, id ASC) truncation.
        for ep in 1..=15u64 {
            let rid = format!("rel-rb-{ep:02}");
            let rel = PersistentRelease {
                id: rid.clone(),
                schema_version: PERSISTENT_RELEASE_SCHEMA.into(),
                candidate_id: format!("c-{ep}"),
                bundle_digest: d(&rid),
                environment_digest: d(&rid),
                profile_id: "prof-z".into(),
                parent_digest: d(&rid),
                baseline_bundle_digest: d(&rid),
                report_id: format!("r-{ep}"),
                report_digest: d(&rid),
                proposer_actor: "w1".into(),
                evaluator_actor: "e1".into(),
                approved_by: "a1".into(),
                expected_parent_release_id: None,
                expected_pointer_epoch: ep,
                state: PersistentReleaseState::RolledBack,
                delivery_environment_digest: None,
            };
            session
                .put(&admin, "release", &rid, "admin-1", &rel)
                .await
                .unwrap();
        }
        session.commit().await.unwrap();

        // Verify backup_stale_age frozen vectors: 1700604800000 (listed) vs 1700604799000 (not listed).
        let b_at = call(&ro, json!({"kind": "backup_stale"}), 1_700_604_800_000).await;
        assert_eq!(b_at["items"].as_array().unwrap().len(), 1);
        assert_eq!(b_at["items"][0]["occurrence"], "bkp-vec");
        let b_short = call(&ro, json!({"kind": "backup_stale"}), 1_700_604_799_000).await;
        assert_eq!(b_short["items"], json!([]));

        // Verify exact 86,400s / 7d boundaries at DEC_2026_MS.
        let dec = call(&ro, json!({"page_size": 50}), DEC_2026_MS).await;
        let items = dec["items"].as_array().unwrap();
        let occs = |k: &str| -> Vec<&str> {
            items
                .iter()
                .filter(|it| it["kind"] == k)
                .map(|it| it["occurrence"].as_str().unwrap())
                .collect()
        };
        assert_eq!(occs("budget_unreconciled"), vec!["call-86400"]);
        assert_eq!(occs("candidate_pending_stale"), vec!["cand-exact-7d"]);
        assert_eq!(occs("revoke_cleanup_pending"), vec!["rcj-86400"]);

        // Rollback ordering: epoch 1 dropped, epochs 2..=15 kept, rollback_recorded in truncated_kinds.
        let rb_occs = occs("rollback_recorded");
        assert_eq!(rb_occs.len(), 14);
        assert!(
            !rb_occs.contains(&"rel-rb-01"),
            "lowest epoch must be dropped"
        );
        assert!(rb_occs.contains(&"rel-rb-15"), "highest epoch must be kept");
        assert!(
            dec["truncated_kinds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == "rollback_recorded")
        );

        // Frozen capacity_near_limit vectors for 2026-12 vs 2027-01 (skills 900 -> 990).
        let mut session = store.session().await.unwrap();
        for i in 0..900 {
            let cid = format!("sk-{i:04}");
            session
                .put(
                    &admin,
                    "candidate",
                    &cid,
                    "admin-1",
                    &json!({"id": cid, "proposal": {"kind": "skill"}}),
                )
                .await
                .unwrap();
        }
        session.commit().await.unwrap();

        let cap_dec = call(&ro, json!({"kind": "capacity_near_limit"}), DEC_2026_MS).await;
        assert_eq!(cap_dec["items"].as_array().unwrap().len(), 1);
        assert_eq!(
            cap_dec["items"][0]["finding_key"],
            "06dc2d9d4c3ea7e186fdafeae7d5683a"
        );
        assert_eq!(cap_dec["items"][0]["severity"], "warn");

        let cap_jan = call(&ro, json!({"kind": "capacity_near_limit"}), JAN_2027_MS).await;
        assert_eq!(
            cap_jan["items"][0]["finding_key"],
            "2b2db336274818a8d4fe2a2832142045"
        );

        // Ack Dec warn, then push to 990 -> critical vector, acked=false!
        let mut session = store.session().await.unwrap();
        session
            .put(
                &admin,
                "artifact",
                "fack-06dc2d9d4c3ea7e186fdafeae7d5683a",
                "admin-1",
                &json!({
                    "schema_version": FINDING_ACK_SCHEMA,
                    "id": "fack-06dc2d9d4c3ea7e186fdafeae7d5683a",
                    "finding_key": "06dc2d9d4c3ea7e186fdafeae7d5683a",
                    "kind": "capacity_near_limit",
                    "actor": "admin-1",
                    "note_sha256": Value::Null,
                    "created_at_ms": DEC_2026_MS,
                }),
            )
            .await
            .unwrap();
        for i in 900..990 {
            let cid = format!("sk-{i:04}");
            session
                .put(
                    &admin,
                    "candidate",
                    &cid,
                    "admin-1",
                    &json!({"id": cid, "proposal": {"kind": "skill"}}),
                )
                .await
                .unwrap();
        }
        session.commit().await.unwrap();

        let cap_crit = call(&ro, json!({"kind": "capacity_near_limit"}), DEC_2026_MS).await;
        assert_eq!(
            cap_crit["items"][0]["finding_key"],
            "9e1142697843641dba0317063d0e04bc"
        );
        assert_eq!(cap_crit["items"][0]["severity"], "critical");
        assert_eq!(cap_crit["items"][0]["acked"], false);

        store.close().await;
    }

    #[tokio::test]
    async fn explain_findings_plans_uses_indexes_with_zero_unindexed_scan_or_temp_btree() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("explain-findings.sqlite3");
        let store = Store::open(&db_path).await.unwrap();
        let admin = ctx();

        // Populate every table involved so SQLite chooses realistic plans.
        store
            .authorize_root_budget(
                &admin,
                &RootBudgetAuthorization {
                    billing_scope: "scope-000".into(),
                    root_budget_id: "rb-000".into(),
                    currency: "USD".into(),
                    pricing_version: "p-v1".into(),
                    payment_subject: "payer".into(),
                    authorization_receipt_digest: d("000"),
                    per_call_cap_micros: 100_000,
                    total_limit_micros: 1_000_000,
                    allowed_namespaces: vec![NS.into(), "findings-unit-other-ns".into()],
                    created_at: 1_700_000_000,
                },
            )
            .await
            .unwrap();
        let mut session = store.session().await.unwrap();
        for i in 0..32i64 {
            let job = make_job(
                &format!("job-{i:03}"),
                "backup.create",
                ManagementJobState::Succeeded,
                1_700_000_000 + i,
            );
            session
                .put(&admin, "job", &job.id, "admin-1", &job)
                .await
                .unwrap();
            let rid = format!("run-{i:03}");
            session
                .put(&admin, "run", &rid, "admin-1", &json!({"id": rid}))
                .await
                .unwrap();
            let eid = format!("evt-{i:03}");
            session
                .put(&admin, "event", &eid, "admin-1", &json!({"id": eid}))
                .await
                .unwrap();
            let sid = format!("skill-{i:03}");
            session
                .put(
                    &admin,
                    "candidate",
                    &sid,
                    "admin-1",
                    &json!({"id": sid, "proposal": {"kind": "skill"}}),
                )
                .await
                .unwrap();
        }
        session.commit().await.unwrap();

        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(&db_path))
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO root_budget_dispatch_groups (billing_scope, dispatch_group_id, owner_namespace, created_at)
             VALUES ('scope-000', 'g1', ?1, 1700000000)",
        )
        .bind(NS)
        .execute(&pool)
        .await
        .unwrap();
        for i in 0..32i64 {
            sqlx::query(
                "INSERT INTO root_budget_calls
                 (billing_scope, call_id, dispatch_group_id, namespace, stage, actual_input_digest,
                  reserved_micros, state, lease_token, lease_epoch, lease_until,
                  dispatch_id, execution_closed, execution_closed_at, execution_close_reason,
                  created_at, dispatched_at)
                 VALUES ('scope-000', ?1, 'g1', ?2, 'reflection', ?3,
                         1000, 'uncertain', 'tok', 1, 0, ?4, 1, 1700000000, 'done', 1700000000, 1700000000)",
            )
            .bind(format!("c-{i:03}"))
            .bind(NS)
            .bind(d(&format!("c-{i}")))
            .bind(format!("d-{i:03}"))
            .execute(&pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO view_candidate_index
                 (namespace, seq, candidate_id, parent_digest, bundle_digest, edit_manifest_digest,
                  report_id, report_digest, profile_id, proposer_actor, state, created_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, NULL, 'p1', 'w1', 'pending', ?7)",
            )
            .bind(NS)
            .bind(i + 1)
            .bind(format!("cand-{i:03}"))
            .bind(d("p"))
            .bind(d("b"))
            .bind(d("e"))
            .bind(1_700_000_000_000 + i)
            .execute(&pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO revoke_cleanup_jobs
                 (namespace, job_id, source_kind, source_id, watermark_seq, watermark_digest,
                  state, processed_nodes, created_at, updated_at)
                 VALUES (?1, ?2, 'run', 'run-000', ?3, ?4, 'pending', 0, ?5, ?5)",
            )
            .bind(NS)
            .bind(format!("rcj-{i:03}"))
            .bind(i + 1)
            .bind(d(&format!("rcj-{i}")))
            .bind(1_700_000_000 + i)
            .execute(&pool)
            .await
            .unwrap();
        }
        sqlx::query(
            "INSERT INTO memory_banks
             (bank_id, namespace, repo_id, bank_label, data_use, bank_epoch_id,
              current_seq, record_count, active_count, session_active_count,
              state, allow_host_scope_promotion, extraction_enabled, created_at_ms, updated_at_ms)
             VALUES ('b1', ?1, 'r1', 'l1', 'development', 'e1', 1, 10, 5, 2, 'active', 0, 0, 1000, 1000)",
        )
        .bind(NS)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("ANALYZE").execute(&pool).await.unwrap();
        pool.close().await;

        let ro = ReadOnlyStore::from_store(&store);
        let mut tx = ro.begin_read(NS).await.unwrap();
        let plans = tx.explain_findings_plans().await.unwrap();
        tx.close().await.unwrap();

        assert_eq!(plans.len(), 16, "all 16 findings queries must be explained");
        let mut by_tag = BTreeMap::new();
        for (tag, plan) in plans {
            assert!(
                !plan.contains("USE TEMP B-TREE"),
                "{tag} must not use temp B-tree: {plan}"
            );
            assert!(
                !plan.contains("AUTOMATIC"),
                "{tag} must not build an automatic index: {plan}"
            );
            for part in plan.split(" | ") {
                if part.contains("SCAN ") {
                    assert!(
                        part.contains("USING INDEX")
                            || part.contains("USING COVERING INDEX")
                            || part.contains("USING PRIMARY KEY")
                            || part.starts_with("SCAN (subquery-"),
                        "{tag} has unindexed table SCAN: {plan}"
                    );
                }
            }
            by_tag.insert(tag, plan);
        }

        assert!(by_tag["findings_budget_scopes"].contains("root_budget_namespaces_ns"));
        assert!(
            by_tag["findings_budget_unreconciled"]
                .contains("SEARCH root_budget_calls USING INDEX root_budget_calls_active"),
            "unexpected findings_budget_unreconciled plan: {}",
            by_tag["findings_budget_unreconciled"]
        );
        assert!(by_tag["findings_candidate_pending_stale"].contains("view_candidate_index_state"));
        assert!(by_tag["findings_job_blocked_latest"].contains("objects_view_job_operation"));
        assert!(by_tag["findings_backup_stale_recent"].contains("objects_view_job_operation"));
        assert!(by_tag["capacity_runs_count"].contains("objects_capacity_run"));
        assert!(by_tag["capacity_runs_marked"].contains("objects_capacity_run"));
        assert!(by_tag["capacity_events_count"].contains("objects_capacity_event"));
        assert!(by_tag["capacity_events_read"].contains("objects_capacity_event"));
        assert!(by_tag["capacity_skills"].contains("objects_capacity_skill"));
        assert!(by_tag["findings_capacity_memory_banks"].contains("memory_banks_namespace"));
        assert!(by_tag["findings_revoke_cleanup_pending"].contains("revoke_cleanup_jobs_open"));

        store.close().await;
    }
}
