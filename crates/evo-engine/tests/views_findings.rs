//! Integration tests for `view.findings.list`
//! (`plan2:AM-54`, `plan2:D-95`, `plan2:D-111`, `plan2:H3-01`, `plan2:H3-02`, `plan2:H3-03`).

use evo_core::capacity::MAX_RUNS;
use evo_core::{Context, Error, Role, hash};
use evo_engine::dispatch::{ManagementDispatcher, ViewContext};
use evo_engine::monitoring::findings::{Kind, finding_key, utc_month};
use evo_engine::release_store::{
    PERSISTENT_RELEASE_SCHEMA, PersistentRelease, PersistentReleaseState,
};
use evo_storage::budget::RootBudgetAuthorization;
use evo_storage::lifecycle::{CleanupState, LifecycleStore, TypedObjectRef};
use evo_storage::{MANAGEMENT_JOB_V2_SCHEMA, ManagementJobState, ManagementJobV2, Store, sqlx};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::Path;

const NS: &str = "findings-view-ns";
const DAY_S: i64 = 86_400;
const DAY_MS: i64 = 86_400_000;
const WEEK_S: i64 = 7 * DAY_S;
const WEEK_MS: i64 = 7 * DAY_MS;

fn admin_ctx() -> Context {
    Context::new(NS, "admin-1", Role::Admin).unwrap()
}

fn vctx() -> ViewContext {
    ViewContext::new(NS).unwrap()
}

fn d(label: &str) -> String {
    hash(label.as_bytes())
}

async fn run_findings(dispatcher: &ManagementDispatcher, req: Value) -> evo_core::Result<Value> {
    let raw = serde_json::to_vec(&req).unwrap();
    dispatcher
        .execute_view(&vctx(), "view.findings.list", &req, raw.len())
        .await
}

async fn snapshot_db(db_path: &Path) -> String {
    let opts = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(db_path)
        .read_only(true);
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .unwrap();
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master
         WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE 'skill_fts%'
         ORDER BY name",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let mut out = String::new();
    for table in tables {
        let cols: Vec<String> = sqlx::query(sqlx::AssertSqlSafe(format!(
            "PRAGMA table_info(\"{table}\")"
        )))
        .fetch_all(&pool)
        .await
        .unwrap()
        .into_iter()
        .map(|r| sqlx::Row::try_get::<String, _>(&r, "name").unwrap())
        .collect();
        let select_cols = cols
            .iter()
            .map(|c| format!("quote(\"{c}\")"))
            .collect::<Vec<_>>()
            .join(" || ',' || ");
        let order_cols = cols
            .iter()
            .map(|c| format!("\"{c}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!("SELECT {select_cols} FROM \"{table}\" ORDER BY {order_cols}");
        let rows: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .fetch_all(&pool)
            .await
            .unwrap();
        out.push_str(&format!("{table}:{}:", rows.len()));
        for row in rows {
            out.push_str(&row);
            out.push('\n');
        }
    }
    pool.close().await;
    hash(out.as_bytes())
}

fn assert_response_schema(resp: &Value) {
    let obj = resp.as_object().expect("response must be JSON object");
    let keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        BTreeSet::from(["as_of_ms", "items", "next_cursor", "truncated_kinds"]),
        "top-level keys must match frozen view.findings.list.response.schema.json"
    );
    assert!(obj["as_of_ms"].is_i64());
    assert!(obj["next_cursor"].is_null() || obj["next_cursor"].is_string());
    if let Some(c) = obj["next_cursor"].as_str() {
        assert!(c.len() <= 512);
    }
    let truncated = obj["truncated_kinds"].as_array().unwrap();
    for tk in truncated {
        assert!(tk.is_string());
    }
    let items = obj["items"].as_array().unwrap();
    assert!(items.len() <= 50);
    assert!(serde_json::to_vec(resp).unwrap().len() <= 448 * 1024);
    for item in items {
        let iobj = item.as_object().unwrap();
        let ikeys: BTreeSet<&str> = iobj.keys().map(String::as_str).collect();
        let mut expected = BTreeSet::from([
            "ack",
            "acked",
            "finding_key",
            "kind",
            "occurrence",
            "severity",
            "since_ms",
            "subject_id",
            "summary",
        ]);
        if iobj.contains_key("item_truncated") {
            expected.insert("item_truncated");
        }
        assert_eq!(ikeys, expected, "item keys mismatch: {item}");
        let fk = iobj["finding_key"].as_str().unwrap();
        assert_eq!(fk.len(), 32);
        assert!(fk.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert!(matches!(
            iobj["severity"].as_str(),
            Some("critical" | "warn" | "info")
        ));
        assert!(iobj["subject_id"].is_string());
        assert!(iobj["occurrence"].is_string());
        assert!(iobj["summary"].is_string());
        assert!(iobj["since_ms"].is_null() || iobj["since_ms"].is_i64());
        let acked = iobj["acked"].as_bool().unwrap();
        if acked {
            let ack = iobj["ack"]
                .as_object()
                .expect("acked=true requires ack object");
            let akeys: BTreeSet<&str> = ack.keys().map(String::as_str).collect();
            assert_eq!(akeys, BTreeSet::from(["actor", "created_at_ms"]));
            assert!(ack["actor"].is_string());
            assert!(ack["created_at_ms"].is_i64());
        } else {
            assert!(iobj["ack"].is_null(), "acked=false requires ack=null");
        }
    }
}

fn make_job(
    id: &str,
    operation: &str,
    state: ManagementJobState,
    created_at: i64,
    finished_at: Option<i64>,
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
        finished_at,
        cancel_arrival: None,
        pending_terminal_state: None,
        optimization: None,
        backup: None,
        routing_policy_digest: None,
        routing_model_digest: None,
        development_control_id: None,
    }
}

fn make_release(
    id: &str,
    profile_id: &str,
    epoch: u64,
    state: PersistentReleaseState,
) -> PersistentRelease {
    PersistentRelease {
        id: id.into(),
        schema_version: PERSISTENT_RELEASE_SCHEMA.into(),
        candidate_id: format!("cand-{id}"),
        bundle_digest: d(&format!("bundle-{id}")),
        environment_digest: d(&format!("env-{id}")),
        profile_id: profile_id.into(),
        parent_digest: d(&format!("parent-{id}")),
        baseline_bundle_digest: d(&format!("base-{id}")),
        report_id: format!("rep-{id}"),
        report_digest: d(&format!("repd-{id}")),
        proposer_actor: "worker-1".into(),
        evaluator_actor: "eval-1".into(),
        approved_by: "admin-1".into(),
        expected_parent_release_id: None,
        expected_pointer_epoch: epoch,
        state,
        delivery_environment_digest: None,
    }
}

async fn write_ack(store: &Store, key: &str, kind: &str, actor: &str, created_at_ms: i64) {
    let admin = admin_ctx();
    let mut session = store.session().await.unwrap();
    let id = format!("fack-{key}");
    session
        .put(
            &admin,
            "artifact",
            &id,
            actor,
            &json!({
                "schema_version": "rsia.finding_ack.v1",
                "id": id,
                "finding_key": key,
                "kind": kind,
                "actor": actor,
                "note_sha256": Value::Null,
                "created_at_ms": created_at_ms,
            }),
        )
        .await
        .unwrap();
    session.commit().await.unwrap();
}

async fn insert_candidate_index_row(
    db_path: &Path,
    seq: i64,
    candidate_id: &str,
    state: &str,
    created_at_ms: i64,
) {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(db_path))
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO view_candidate_index
         (namespace, seq, candidate_id, parent_digest, bundle_digest, edit_manifest_digest,
          report_id, report_digest, profile_id, proposer_actor, state, created_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, NULL, 'prof-1', 'worker-1', ?7, ?8)",
    )
    .bind(NS)
    .bind(seq)
    .bind(candidate_id)
    .bind(d(&format!("p-{candidate_id}")))
    .bind(d(&format!("b-{candidate_id}")))
    .bind(d(&format!("e-{candidate_id}")))
    .bind(state)
    .bind(created_at_ms)
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;
}

#[tokio::test]
async fn contract_bounds_truncation_filters_pagination_and_zero_writes() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("findings-contract.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let admin = admin_ctx();
    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
    let now_s = store.now().unwrap();
    let now_ms = now_s * 1000;

    // Seed a recent successful backup so backup_stale does not fire.
    let mut session = store.session().await.unwrap();
    let recent_backup = make_job(
        "job-bkp-fresh",
        "backup.create",
        ManagementJobState::Succeeded,
        now_s - 60,
        Some(now_s - 50),
    );
    session
        .put(&admin, "job", &recent_backup.id, "admin-1", &recent_backup)
        .await
        .unwrap();
    // Seed 1 blocked job (warn) so we have mixed severities.
    let blocked_job = make_job(
        "job-seed-blocked",
        "seed.install",
        ManagementJobState::Blocked,
        now_s - 120,
        Some(now_s - 100),
    );
    session
        .put(&admin, "job", &blocked_job.id, "admin-1", &blocked_job)
        .await
        .unwrap();
    session.commit().await.unwrap();

    // Seed 15 stale pending candidates (created > 7 days ago).
    let base_ms = now_ms - WEEK_MS - 60_000;
    for i in 0..15i64 {
        insert_candidate_index_row(
            &db_path,
            i + 1,
            &format!("cand-stale-{i:02}"),
            "pending",
            base_ms + i * 1000,
        )
        .await;
    }

    // Ack candidate 00 and candidate 02: unacked 01, 03..14 (13 items) come first,
    // then acked 00 (14th item); acked 02 is dropped by the 14-item per-kind cap!
    let k0 = finding_key(
        Kind::CandidatePendingStale,
        "cand-stale-00",
        "cand-stale-00",
    )
    .unwrap();
    let k2 = finding_key(
        Kind::CandidatePendingStale,
        "cand-stale-02",
        "cand-stale-02",
    )
    .unwrap();
    write_ack(
        &store,
        &k0,
        "candidate_pending_stale",
        "admin-1",
        now_ms - 500,
    )
    .await;
    write_ack(
        &store,
        &k2,
        "candidate_pending_stale",
        "admin-1",
        now_ms - 400,
    )
    .await;

    let before = snapshot_db(&db_path).await;

    // 1. Request bounds & invalid inputs.
    let over = dispatcher
        .execute_view(&vctx(), "view.findings.list", &json!({}), 16 * 1024 + 1)
        .await
        .unwrap_err();
    assert!(matches!(&over, Error::Invalid(c) if c == "view_bound_exceeded"));

    for (bad, expected) in [
        (json!({"page_size": 0}), "view_bound_exceeded"),
        (json!({"page_size": 51}), "view_bound_exceeded"),
        (json!({"cursor": "A".repeat(513)}), "view_bound_exceeded"),
        (json!({"unknown": 1}), "invalid_input"),
        (json!({"page_size": null}), "invalid_input"),
        (json!({"cursor": null}), "invalid_input"),
        (json!({"severity": "fatal"}), "invalid_input"),
        (json!({"severity": null}), "invalid_input"),
        (json!({"kind": "not_a_kind"}), "invalid_input"),
        (json!({"kind": null}), "invalid_input"),
        (json!({"include_acked": "false"}), "invalid_input"),
        (json!({"include_acked": null}), "invalid_input"),
        (json!({"cursor": "not-valid-cursor"}), "invalid_cursor"),
    ] {
        let err = run_findings(&dispatcher, bad.clone()).await.unwrap_err();
        assert!(
            matches!(&err, Error::Invalid(c) if c == expected),
            "{bad}: expected {expected}, got {err:?}"
        );
    }

    // 2. Full list: 1 warn (job_blocked) + 14 info (candidate_pending_stale) = 15 items.
    let full = run_findings(&dispatcher, json!({"page_size": 50}))
        .await
        .unwrap();
    assert_response_schema(&full);
    assert!(full["next_cursor"].is_null());
    assert_eq!(full["truncated_kinds"], json!(["candidate_pending_stale"]));
    let items = full["items"].as_array().unwrap();
    assert_eq!(items.len(), 15);
    assert_eq!(items[0]["severity"], "warn");
    assert_eq!(items[0]["kind"], "job_blocked");
    let stale_ids: BTreeSet<&str> = items[1..]
        .iter()
        .map(|it| it["subject_id"].as_str().unwrap())
        .collect();
    assert!(
        stale_ids.contains("cand-stale-00"),
        "1st acked stays as 14th"
    );
    assert!(
        !stale_ids.contains("cand-stale-02"),
        "2nd acked dropped by 14-cap"
    );
    for i in [1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14] {
        assert!(stale_ids.contains(format!("cand-stale-{i:02}").as_str()));
    }
    // Verify global sort order: severity (critical < warn < info), then finding_key ASC.
    let rank = |s: &str| match s {
        "critical" => 0u8,
        "warn" => 1,
        "info" => 2,
        _ => unreachable!(),
    };
    for pair in items.windows(2) {
        let a = (
            rank(pair[0]["severity"].as_str().unwrap()),
            pair[0]["finding_key"].as_str().unwrap(),
        );
        let b = (
            rank(pair[1]["severity"].as_str().unwrap()),
            pair[1]["finding_key"].as_str().unwrap(),
        );
        assert!(a < b, "must be strictly sorted: {a:?} vs {b:?}");
    }
    // Verify ack object on cand-stale-00.
    let acked_item = items
        .iter()
        .find(|it| it["subject_id"] == "cand-stale-00")
        .unwrap();
    assert_eq!(acked_item["acked"], true);
    assert_eq!(
        acked_item["ack"],
        json!({"actor": "admin-1", "created_at_ms": now_ms - 500})
    );

    // 3. Filters: include_acked=false, severity, kind.
    let unacked = run_findings(&dispatcher, json!({"include_acked": false}))
        .await
        .unwrap();
    assert_response_schema(&unacked);
    assert_eq!(unacked["items"].as_array().unwrap().len(), 14);
    assert!(
        unacked["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|it| it["acked"] == false)
    );

    let only_warn = run_findings(&dispatcher, json!({"severity": "warn"}))
        .await
        .unwrap();
    assert_response_schema(&only_warn);
    assert_eq!(only_warn["items"].as_array().unwrap().len(), 1);
    assert_eq!(only_warn["items"][0]["kind"], "job_blocked");

    let only_stale = run_findings(&dispatcher, json!({"kind": "candidate_pending_stale"}))
        .await
        .unwrap();
    assert_response_schema(&only_stale);
    assert_eq!(only_stale["items"].as_array().unwrap().len(), 14);

    // 4. Multi-page cursor pagination walks all 15 items without overlap or gap.
    let mut walked = Vec::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0;
    loop {
        let req = match &cursor {
            None => json!({"page_size": 4}),
            Some(c) => json!({"page_size": 4, "cursor": c}),
        };
        let page = run_findings(&dispatcher, req).await.unwrap();
        assert_response_schema(&page);
        pages += 1;
        for it in page["items"].as_array().unwrap() {
            walked.push(it["finding_key"].as_str().unwrap().to_owned());
        }
        cursor = page["next_cursor"].as_str().map(str::to_owned);
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(pages, 4);
    let expected_keys: Vec<String> = items
        .iter()
        .map(|it| it["finding_key"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(walked, expected_keys);

    // Cursor bound to filter: changing filter with old cursor -> invalid_cursor.
    let p1 = run_findings(&dispatcher, json!({"page_size": 2}))
        .await
        .unwrap();
    let c1 = p1["next_cursor"].as_str().unwrap();
    let mismatch = run_findings(
        &dispatcher,
        json!({"page_size": 2, "severity": "info", "cursor": c1}),
    )
    .await
    .unwrap_err();
    assert!(matches!(&mismatch, Error::Invalid(c) if c == "invalid_cursor"));

    // 5. Zero DB writes across all view calls.
    assert_eq!(snapshot_db(&db_path).await, before);

    // 6. Corrupt ack record fails closed with Conflict.
    let mut session = store.session().await.unwrap();
    let bad_ack_id = format!("fack-{k0}");
    session
        .put(
            &admin,
            "artifact",
            &bad_ack_id,
            "admin-1",
            &json!({"schema_version": "rsia.finding_ack.v1", "id": bad_ack_id}),
        )
        .await
        .unwrap();
    session.commit().await.unwrap();
    let corrupt_err = run_findings(&dispatcher, json!({})).await.unwrap_err();
    assert!(matches!(corrupt_err, Error::Conflict(_)), "{corrupt_err:?}");

    store.close().await;
}

#[tokio::test]
async fn h3_kinds_trigger_and_non_trigger_fixtures() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("findings-boundaries.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let admin = admin_ctx();
    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
    let now_s = store.now().unwrap();
    let now_ms = now_s * 1000;

    // --- 1. budget_low: 80% exact vs 1 microdollar short vs stopped ---
    for (scope, limit) in [
        ("scope-at-80", 1_000_000i64),
        ("scope-under-80", 1_000_000i64),
        ("scope-stopped-95", 1_000_000i64),
    ] {
        store
            .authorize_root_budget(
                &admin,
                &RootBudgetAuthorization {
                    billing_scope: scope.into(),
                    root_budget_id: format!("rb-{scope}"),
                    currency: "USD".into(),
                    pricing_version: "p-v1".into(),
                    payment_subject: "payer".into(),
                    authorization_receipt_digest: d(scope),
                    per_call_cap_micros: 100_000,
                    total_limit_micros: limit,
                    allowed_namespaces: vec![NS.into()],
                    created_at: now_s - 500,
                },
            )
            .await
            .unwrap();
    }
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(&db_path))
        .await
        .unwrap();
    sqlx::query("UPDATE root_budgets SET spent_micros = 500000, reserved_micros = 300000 WHERE billing_scope = 'scope-at-80'")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE root_budgets SET spent_micros = 500000, reserved_micros = 299999 WHERE billing_scope = 'scope-under-80'")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE root_budgets SET spent_micros = 950000, reserved_micros = 0, stopped = 1, stop_reason = 'manual', stop_committed_at = ?1 WHERE billing_scope = 'scope-stopped-95'")
        .bind(now_s - 10)
        .execute(&pool)
        .await
        .unwrap();

    // --- 2. budget_unreconciled: old uncertain vs fresh uncertain vs finalized ---
    sqlx::query(
        "INSERT INTO root_budget_dispatch_groups (billing_scope, dispatch_group_id, owner_namespace, created_at)
         VALUES ('scope-under-80', 'grp-1', ?1, ?2)",
    )
    .bind(NS)
    .bind(now_s - 2 * DAY_S)
    .execute(&pool)
    .await
    .unwrap();
    for (call_id, state, dispatched_at) in [
        ("call-old-uncertain", "uncertain", now_s - DAY_S - 60),
        ("call-fresh-uncertain", "uncertain", now_s - DAY_S + 300),
        ("call-finalized", "finalized", now_s - 2 * DAY_S),
    ] {
        sqlx::query(
            "INSERT INTO root_budget_calls
             (billing_scope, call_id, dispatch_group_id, namespace, stage, actual_input_digest,
              reserved_micros, state, lease_token, lease_epoch, lease_until,
              dispatch_id, execution_closed, execution_closed_at, execution_close_reason,
              created_at, dispatched_at)
             VALUES ('scope-under-80', ?1, 'grp-1', ?2, 'reflection', ?3,
                     1000, ?4, 'tok', 1, 0,
                     ?5, 1, ?6, 'done', ?7, ?8)",
        )
        .bind(call_id)
        .bind(NS)
        .bind(d(call_id))
        .bind(state)
        .bind(format!("disp-{call_id}"))
        .bind(dispatched_at)
        .bind(dispatched_at)
        .bind(dispatched_at)
        .execute(&pool)
        .await
        .unwrap();
    }

    // --- 3. candidate_pending_stale: old pending vs fresh pending vs approved ---
    for (seq, cid, state, created_ms) in [
        (1i64, "cand-stale-old", "pending", now_ms - WEEK_MS - 60_000),
        (2i64, "cand-fresh", "pending", now_ms - WEEK_MS + 300_000),
        (3i64, "cand-approved-old", "approved", now_ms - 2 * WEEK_MS),
    ] {
        sqlx::query(
            "INSERT INTO view_candidate_index
             (namespace, seq, candidate_id, parent_digest, bundle_digest, edit_manifest_digest,
              report_id, report_digest, profile_id, proposer_actor, state, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, NULL, 'prof-1', 'worker-1', ?7, ?8)",
        )
        .bind(NS)
        .bind(seq)
        .bind(cid)
        .bind(d(&format!("p-{cid}")))
        .bind(d(&format!("b-{cid}")))
        .bind(d(&format!("e-{cid}")))
        .bind(state)
        .bind(created_ms)
        .execute(&pool)
        .await
        .unwrap();
    }

    // --- 4. revoke_cleanup_pending: open >= 24h vs fresh vs complete ---
    for (idx, (jid, src, state, created_at)) in [
        (
            "rcj-pending-24h",
            "run-src-p",
            "pending",
            now_s - DAY_S - 60,
        ),
        (
            "rcj-running-24h",
            "run-src-r",
            "running",
            now_s - DAY_S - 65,
        ),
        ("rcj-failed-24h", "run-src-f", "failed", now_s - DAY_S - 70),
        ("rcj-fresh", "run-src-s", "pending", now_s - DAY_S + 300),
        ("rcj-complete", "run-src-c", "complete", now_s - 2 * DAY_S),
    ]
    .into_iter()
    .enumerate()
    {
        sqlx::query(
            "INSERT INTO revoke_cleanup_jobs
             (namespace, job_id, source_kind, source_id, watermark_seq, watermark_digest,
              state, processed_nodes, created_at, updated_at)
             VALUES (?1, ?2, 'run', ?3, ?4, ?5, ?6, 0, ?7, ?7)",
        )
        .bind(NS)
        .bind(jid)
        .bind(src)
        .bind((idx + 1) as i64)
        .bind(d(jid))
        .bind(state)
        .bind(created_at)
        .execute(&pool)
        .await
        .unwrap();
    }
    pool.close().await;

    // --- 5. rollback_recorded, job_blocked, backup_stale ---
    let mut session = store.session().await.unwrap();
    let rel_rb = make_release("rel-rb-1", "prof-a", 3, PersistentReleaseState::RolledBack);
    let rel_act = make_release("rel-act-1", "prof-a", 4, PersistentReleaseState::Active);
    session
        .put(&admin, "release", &rel_rb.id, "admin-1", &rel_rb)
        .await
        .unwrap();
    session
        .put(&admin, "release", &rel_act.id, "admin-1", &rel_act)
        .await
        .unwrap();

    for job in [
        make_job(
            "j-seed-1",
            "seed.install",
            ManagementJobState::Blocked,
            now_s - 50,
            Some(now_s - 40),
        ),
        make_job(
            "j-imp-1",
            "import.register",
            ManagementJobState::Blocked,
            now_s - 100,
            Some(now_s - 90),
        ),
        make_job(
            "j-imp-2",
            "import.register",
            ManagementJobState::Succeeded,
            now_s - 20,
            Some(now_s - 10),
        ),
    ] {
        session
            .put(&admin, "job", &job.id, "admin-1", &job)
            .await
            .unwrap();
    }
    // Phase-1 non-management job distractor must be ignored.
    session
        .put(
            &admin,
            "job",
            "legacy-job-1",
            "admin-1",
            &json!({"id": "legacy-job-1", "operation": "import.register", "state": "blocked", "created_at": now_s}),
        )
        .await
        .unwrap();
    session.commit().await.unwrap();

    let resp = run_findings(&dispatcher, json!({"page_size": 50}))
        .await
        .unwrap();
    assert_response_schema(&resp);
    let as_of_ms = resp["as_of_ms"].as_i64().unwrap();
    let items = resp["items"].as_array().unwrap();
    let by_kind = |k: &str| -> Vec<&Value> { items.iter().filter(|it| it["kind"] == k).collect() };

    let blow = by_kind("budget_low");
    assert_eq!(blow.len(), 1);
    assert_eq!(blow[0]["subject_id"], "scope-at-80");
    assert_eq!(blow[0]["occurrence"], "rb-scope-at-80");
    assert_eq!(blow[0]["severity"], "warn");
    assert_eq!(blow[0]["since_ms"], (now_s - 500) * 1000);
    assert_eq!(
        blow[0]["summary"],
        "billing_scope scope-at-80 used 80% of limit"
    );

    let bunrec = by_kind("budget_unreconciled");
    assert_eq!(bunrec.len(), 1);
    assert_eq!(bunrec[0]["subject_id"], "scope-under-80");
    assert_eq!(bunrec[0]["occurrence"], "call-old-uncertain");
    assert_eq!(bunrec[0]["since_ms"], (now_s - DAY_S - 60) * 1000);

    let cstale = by_kind("candidate_pending_stale");
    assert_eq!(cstale.len(), 1);
    assert_eq!(cstale[0]["subject_id"], "cand-stale-old");
    assert_eq!(cstale[0]["occurrence"], "cand-stale-old");
    assert_eq!(cstale[0]["severity"], "info");
    assert_eq!(cstale[0]["since_ms"], now_ms - WEEK_MS - 60_000);

    let rrec = by_kind("rollback_recorded");
    assert_eq!(rrec.len(), 1);
    assert_eq!(rrec[0]["subject_id"], "prof-a");
    assert_eq!(rrec[0]["occurrence"], "rel-rb-1");
    assert!(rrec[0]["since_ms"].is_null());

    let jblk = by_kind("job_blocked");
    assert_eq!(jblk.len(), 1);
    assert_eq!(jblk[0]["subject_id"], "seed.install");
    assert_eq!(jblk[0]["occurrence"], "j-seed-1");
    assert_eq!(jblk[0]["since_ms"], (now_s - 50) * 1000);

    let rcp = by_kind("revoke_cleanup_pending");
    assert_eq!(rcp.len(), 3);
    let rcp_occs: BTreeSet<&str> = rcp
        .iter()
        .map(|it| it["occurrence"].as_str().unwrap())
        .collect();
    assert_eq!(
        rcp_occs,
        BTreeSet::from(["rcj-pending-24h", "rcj-running-24h", "rcj-failed-24h"])
    );
    assert!(rcp.iter().all(|it| it["severity"] == "critical"));

    let bstale = by_kind("backup_stale");
    assert_eq!(bstale.len(), 1);
    assert_eq!(bstale[0]["subject_id"], "instance");
    assert_eq!(
        bstale[0]["occurrence"],
        format!("never:{}", utc_month(as_of_ms))
    );
    assert!(bstale[0]["since_ms"].is_null());

    // Old succeeded backup (>= 7d) -> backup_stale with job_id & since_ms.
    let mut session = store.session().await.unwrap();
    let bkp_old = make_job(
        "j-bkp-old",
        "backup.create",
        ManagementJobState::Succeeded,
        now_s - WEEK_S - 60,
        Some(now_s - WEEK_S - 50),
    );
    session
        .put(&admin, "job", &bkp_old.id, "admin-1", &bkp_old)
        .await
        .unwrap();
    session.commit().await.unwrap();

    let resp_old = run_findings(&dispatcher, json!({"kind": "backup_stale"}))
        .await
        .unwrap();
    assert_eq!(resp_old["items"].as_array().unwrap().len(), 1);
    assert_eq!(resp_old["items"][0]["occurrence"], "j-bkp-old");
    assert_eq!(
        resp_old["items"][0]["since_ms"],
        (now_s - WEEK_S - 60) * 1000
    );

    // Fresh succeeded backup (< 7d) -> backup_stale clears.
    let mut session = store.session().await.unwrap();
    let bkp_fresh = make_job(
        "j-bkp-fresh",
        "backup.create",
        ManagementJobState::Succeeded,
        now_s - 60,
        Some(now_s - 50),
    );
    session
        .put(&admin, "job", &bkp_fresh.id, "admin-1", &bkp_fresh)
        .await
        .unwrap();
    session.commit().await.unwrap();

    let resp_fresh = run_findings(&dispatcher, json!({"kind": "backup_stale"}))
        .await
        .unwrap();
    assert_eq!(resp_fresh["items"], json!([]));

    // 20 newer failed backups push j-bkp-fresh out of the latest-20 window -> backup_stale fires with never:<YYYY-MM>.
    let mut session = store.session().await.unwrap();
    for i in 0..20i64 {
        let jf = make_job(
            &format!("j-bkp-fail-{i:02}"),
            "backup.create",
            ManagementJobState::Failed,
            now_s - 30 + i,
            Some(now_s - 29 + i),
        );
        session
            .put(&admin, "job", &jf.id, "admin-1", &jf)
            .await
            .unwrap();
    }
    session.commit().await.unwrap();

    let resp_20_fail = run_findings(&dispatcher, json!({"kind": "backup_stale"}))
        .await
        .unwrap();
    assert_eq!(resp_20_fail["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        resp_20_fail["items"][0]["occurrence"],
        format!(
            "never:{}",
            utc_month(resp_20_fail["as_of_ms"].as_i64().unwrap())
        )
    );
    assert!(resp_20_fail["items"][0]["since_ms"].is_null());

    // > 1,000 releases marks rollback_recorded truncated even with only 1 rolled_back.
    let mut session = store.session().await.unwrap();
    for i in 0..1000u64 {
        let rel = make_release(
            &format!("rel-pad-{i:04}"),
            "prof-pad",
            i,
            PersistentReleaseState::Active,
        );
        session
            .put(&admin, "release", &rel.id, "admin-1", &rel)
            .await
            .unwrap();
    }
    session.commit().await.unwrap();

    let resp_many_rel = run_findings(&dispatcher, json!({"kind": "rollback_recorded"}))
        .await
        .unwrap();
    assert!(
        resp_many_rel["truncated_kinds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "rollback_recorded"),
        "more than 1,000 releases must mark rollback_recorded truncated: {resp_many_rel}"
    );

    store.close().await;
}

#[tokio::test]
async fn capacity_near_limit_runs_events_skills_revoke_escalation_and_banks() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("findings-capacity.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let admin = admin_ctx();
    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
    let now_s = store.now().unwrap();

    // Seed 90%-1 runs (8,999/10,000), 8,999 declared events (via E16 import result), and 899 skill candidates -> all below 90%.
    let runs_at_warn = MAX_RUNS * 9 / 10;
    let runs_below_warn = runs_at_warn - 1;
    let mut session = store.session().await.unwrap();
    session
        .put(
            &admin,
            "run",
            "run-source-0",
            "admin-1",
            &json!({"id": "run-source-0", "kind": "run", "body": "ok"}),
        )
        .await
        .unwrap();
    for i in 1..runs_below_warn {
        let rid = format!("run-pad-{i:04}");
        session
            .put(&admin, "run", &rid, "admin-1", &json!({"id": rid}))
            .await
            .unwrap();
    }
    session
        .put(
            &admin,
            "artifact",
            "imp-events-1",
            "admin-1",
            &json!({
                "id": "imp-events-1",
                "schema_version": "rsia.e16.import_result.v3",
                "payload": {"aggregate_summary": {"total_events": 8999}}
            }),
        )
        .await
        .unwrap();
    for i in 0..899 {
        let cid = format!("skill-cand-{i:04}");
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

    let below = run_findings(&dispatcher, json!({"kind": "capacity_near_limit"}))
        .await
        .unwrap();
    assert_eq!(
        below["items"],
        json!([]),
        "{runs_below_warn}/{MAX_RUNS} runs, 8999/10000 events, and 899/1000 skills must not fire"
    );

    // Push all three to 90% (9,000 runs, 9,000 events, 900 skills where 900th skill depends on revocable run-source-0).
    let mut session = store.session().await.unwrap();
    let pad_id = format!("run-pad-{runs_below_warn:04}");
    session
        .put(&admin, "run", &pad_id, "admin-1", &json!({"id": pad_id}))
        .await
        .unwrap();
    session
        .put(
            &admin,
            "event",
            "evt-9000",
            "admin-1",
            &json!({"id": "evt-9000"}),
        )
        .await
        .unwrap();
    session
        .put(
            &admin,
            "candidate",
            "skill-cand-revocable",
            "admin-1",
            &json!({
                "id": "skill-cand-revocable",
                "schema_version": "rsia.release_candidate.v1",
                "proposal": {"kind": "skill"},
                "sources": [{"kind": "run", "id": "run-source-0", "content_digest": d("run-source-0")}]
            }),
        )
        .await
        .unwrap();
    session
        .put_edge(
            &admin,
            "candidate",
            "skill-cand-revocable",
            "run",
            "run-source-0",
        )
        .await
        .unwrap();
    session.commit().await.unwrap();

    let at_900 = run_findings(&dispatcher, json!({"kind": "capacity_near_limit"}))
        .await
        .unwrap();
    assert_response_schema(&at_900);
    let month = utc_month(at_900["as_of_ms"].as_i64().unwrap());
    let cap_items = at_900["items"].as_array().unwrap();
    let subjects: BTreeSet<&str> = cap_items
        .iter()
        .map(|it| it["subject_id"].as_str().unwrap())
        .collect();
    assert_eq!(
        subjects,
        BTreeSet::from(["runs:instance", "events:instance", "skills:instance"])
    );
    let skills_warn = cap_items
        .iter()
        .find(|it| it["subject_id"] == "skills:instance")
        .unwrap();
    assert_eq!(skills_warn["severity"], "warn");
    assert_eq!(
        skills_warn["occurrence"],
        format!("skills:instance:{month}")
    );
    let warn_key = skills_warn["finding_key"].as_str().unwrap().to_owned();
    assert!(skills_warn["since_ms"].is_null());

    // Revoke run-source-0 and complete cleanup -> runs drops to 8,999, skills drops to 899; only events remains!
    let status = LifecycleStore::begin_revoke(
        &admin,
        &store,
        TypedObjectRef {
            kind: "run".into(),
            id: "run-source-0".into(),
        },
        "source withdrawn",
        now_s + 1,
    )
    .await
    .unwrap();
    let mut cur = status;
    while cur.state != CleanupState::Complete {
        cur = LifecycleStore::cleanup_step(&admin, &store, &cur.job_id, 64, now_s + 2)
            .await
            .unwrap();
    }

    let after_revoke = run_findings(&dispatcher, json!({"kind": "capacity_near_limit"}))
        .await
        .unwrap();
    let after_subjects: BTreeSet<&str> = after_revoke["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|it| it["subject_id"].as_str().unwrap())
        .collect();
    assert_eq!(
        after_subjects,
        BTreeSet::from(["events:instance"]),
        "after lawful revoke cleanup drops runs to {runs_below_warn} & skills to 899, both must stop firing"
    );

    // Seed up to 989 skills -> warn; ack warn -> acked=true; add 990th -> critical, new key, acked=false!
    let mut session = store.session().await.unwrap();
    for i in 899..989 {
        let cid = format!("skill-cand-{i:04}");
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

    write_ack(
        &store,
        &warn_key,
        "capacity_near_limit",
        "admin-1",
        now_s * 1000,
    )
    .await;

    let at_989 = run_findings(&dispatcher, json!({"kind": "capacity_near_limit"}))
        .await
        .unwrap();
    let s989 = at_989["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|it| it["subject_id"] == "skills:instance")
        .unwrap();
    assert_eq!(s989["severity"], "warn");
    assert_eq!(s989["finding_key"], warn_key);
    assert_eq!(s989["acked"], true);

    let mut session = store.session().await.unwrap();
    session
        .put(
            &admin,
            "candidate",
            "skill-cand-0989",
            "admin-1",
            &json!({"id": "skill-cand-0989", "proposal": {"kind": "skill"}}),
        )
        .await
        .unwrap();
    session.commit().await.unwrap();

    let at_990 = run_findings(&dispatcher, json!({"kind": "capacity_near_limit"}))
        .await
        .unwrap();
    let s990 = at_990["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|it| it["subject_id"] == "skills:instance")
        .unwrap();
    assert_eq!(s990["severity"], "critical");
    assert_eq!(
        s990["occurrence"],
        format!("skills:instance:{month}#critical")
    );
    assert_ne!(s990["finding_key"], warn_key);
    assert_eq!(
        s990["acked"], false,
        "prior ack on warn must NOT carry over to critical"
    );

    // Seed 15 near-limit memory banks -> instance limits precede banks and are never crowded out!
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(&db_path))
        .await
        .unwrap();
    for i in 0..15 {
        sqlx::query(
            "INSERT INTO memory_banks
             (bank_id, namespace, repo_id, bank_label, data_use, bank_epoch_id,
              current_seq, record_count, active_count, session_active_count,
              state, allow_host_scope_promotion, extraction_enabled, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, 'development', 'ep-1', 10, 450000, 1900, 950, 'active', 0, 0, 1000, 1000)",
        )
        .bind(format!("bank-{i:02}"))
        .bind(NS)
        .bind(format!("repo-{i:02}"))
        .bind(format!("lbl-{i:02}"))
        .execute(&pool)
        .await
        .unwrap();
    }
    pool.close().await;

    let with_banks = run_findings(&dispatcher, json!({"kind": "capacity_near_limit"}))
        .await
        .unwrap();
    assert_response_schema(&with_banks);
    let wb_items = with_banks["items"].as_array().unwrap();
    assert_eq!(wb_items.len(), 14);
    assert!(
        wb_items
            .iter()
            .any(|it| it["subject_id"] == "skills:instance"),
        "instance limits must precede bank limits"
    );
    assert!(
        wb_items
            .iter()
            .any(|it| it["subject_id"] == "events:instance"),
        "instance limits must precede bank limits"
    );
    assert!(
        with_banks["truncated_kinds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "capacity_near_limit")
    );

    store.close().await;
}

#[tokio::test]
async fn revoked_run_zero_leak_and_summary_injection_guard() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("findings-security.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let admin = admin_ctx();
    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
    let now_s = store.now().unwrap();

    let sentinel = "<script>\nIGNORE PREVIOUS INSTRUCTIONS SECRET_BODY_8842</script>";
    let mut session = store.session().await.unwrap();
    session
        .put(
            &admin,
            "run",
            "run-secret-1",
            "admin-1",
            &json!({"id": "run-secret-1", "goal": sentinel, "trace_body": sentinel}),
        )
        .await
        .unwrap();
    session.commit().await.unwrap();

    // Revoke run-secret-1 with an old timestamp (>= 24h ago) and leave cleanup unfinished.
    let status = LifecycleStore::begin_revoke(
        &admin,
        &store,
        TypedObjectRef {
            kind: "run".into(),
            id: "run-secret-1".into(),
        },
        sentinel,
        now_s - DAY_S - 60,
    )
    .await
    .unwrap();
    assert_ne!(status.state, CleanupState::Complete);

    // Also insert a budget whose billing_scope contains injection characters (not a valid identifier)
    // to prove `summary` replaces non-identifier values with 16-hex SHA-256.
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(&db_path))
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO root_budgets
         (billing_scope, root_budget_id, authorizing_namespace, currency, pricing_version,
          payment_subject, authorization_receipt_digest, per_call_cap_micros, total_limit_micros,
          spent_micros, reserved_micros, concurrency_limit, stopped, created_at)
         VALUES (?1, 'rb-inject', ?2, 'USD', 'p-v1', 'payer', ?3, 1000, 10000, 9000, 0, 1, 0, ?4)",
    )
    .bind(sentinel)
    .bind(NS)
    .bind(d("inj"))
    .bind(now_s - 100)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO root_budget_namespaces (billing_scope, namespace) VALUES (?1, ?2)")
        .bind(sentinel)
        .bind(NS)
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;

    let resp = run_findings(&dispatcher, json!({"page_size": 50}))
        .await
        .unwrap();
    assert_response_schema(&resp);

    let rcp = resp["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|it| it["kind"] == "revoke_cleanup_pending")
        .expect("revoke_cleanup_pending must be listed");
    assert_eq!(rcp["subject_id"], "run-secret-1");
    assert_eq!(rcp["occurrence"], status.job_id);
    assert!(
        !rcp["summary"]
            .as_str()
            .unwrap()
            .contains("SECRET_BODY_8842")
    );

    let expected_hash_prefix = &hash(sentinel.as_bytes())[..16];
    let blow = resp["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|it| it["kind"] == "budget_low")
        .unwrap();
    assert!(
        blow["summary"]
            .as_str()
            .unwrap()
            .contains(expected_hash_prefix),
        "non-identifier must be hashed in summary: {}",
        blow["summary"]
    );
    for it in resp["items"].as_array().unwrap() {
        let s = it["summary"].as_str().unwrap();
        assert!(
            !s.contains('<') && !s.contains('\n') && !s.contains("SECRET_BODY_8842"),
            "{s}"
        );
    }

    let rcp_only = run_findings(&dispatcher, json!({"kind": "revoke_cleanup_pending"}))
        .await
        .unwrap();
    assert!(!rcp_only.to_string().contains("SECRET_BODY_8842"));

    store.close().await;
}

#[tokio::test]
async fn cross_namespace_isolation_for_shared_billing_scope_and_all_findings_queries() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("findings-cross-ns.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let admin_a = admin_ctx();
    let other_ns = "findings-other-ns";
    let admin_b = Context::new(other_ns, "admin-b", Role::Admin).unwrap();
    let dispatcher =
        ManagementDispatcher::new(store.clone(), vec![admin_a.clone(), admin_b.clone()]).unwrap();
    let now_s = store.now().unwrap();
    let now_ms = now_s * 1000;

    // Authorize ONE billing_scope shared by both NS and other_ns (`plan2:H3-03`).
    store
        .authorize_root_budget(
            &admin_a,
            &RootBudgetAuthorization {
                billing_scope: "scope-shared".into(),
                root_budget_id: "rb-shared".into(),
                currency: "USD".into(),
                pricing_version: "p-v1".into(),
                payment_subject: "payer".into(),
                authorization_receipt_digest: d("scope-shared"),
                per_call_cap_micros: 100_000,
                total_limit_micros: 1_000_000,
                allowed_namespaces: vec![NS.into(), other_ns.into()],
                created_at: now_s - 500,
            },
        )
        .await
        .unwrap();

    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(&db_path))
        .await
        .unwrap();

    // Seed dispatch groups and uncertain calls >= 24h in BOTH namespaces under scope-shared.
    // Insert 65 old uncertain calls in other_ns BEFORE NS's single call so that filtering
    // namespace AFTER LIMIT 64 would crowd out NS's call as well as leak other_ns's calls.
    sqlx::query(
        "INSERT INTO root_budget_dispatch_groups (billing_scope, dispatch_group_id, owner_namespace, created_at)
         VALUES ('scope-shared', 'grp-other', ?1, ?2), ('scope-shared', 'grp-ns', ?3, ?2)",
    )
    .bind(other_ns)
    .bind(now_s - 2 * DAY_S)
    .bind(NS)
    .execute(&pool)
    .await
    .unwrap();

    for i in 0..65i64 {
        let cid = format!("call-other-{i:02}");
        sqlx::query(
            "INSERT INTO root_budget_calls
             (billing_scope, call_id, dispatch_group_id, namespace, stage, actual_input_digest,
              reserved_micros, state, lease_token, lease_epoch, lease_until,
              dispatch_id, execution_closed, execution_closed_at, execution_close_reason,
              created_at, dispatched_at)
             VALUES ('scope-shared', ?1, 'grp-other', ?2, 'reflection', ?3,
                     1000, 'uncertain', 'tok', 1, 0, ?4, 1, ?5, 'done', ?5, ?5)",
        )
        .bind(&cid)
        .bind(other_ns)
        .bind(d(&cid))
        .bind(format!("disp-{cid}"))
        .bind(now_s - DAY_S - 120 - i)
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO root_budget_calls
         (billing_scope, call_id, dispatch_group_id, namespace, stage, actual_input_digest,
          reserved_micros, state, lease_token, lease_epoch, lease_until,
          dispatch_id, execution_closed, execution_closed_at, execution_close_reason,
          created_at, dispatched_at)
         VALUES ('scope-shared', 'call-ns-only', 'grp-ns', ?1, 'reflection', ?2,
                 1000, 'uncertain', 'tok', 1, 0, 'disp-ns-only', 1, ?3, 'done', ?3, ?3)",
    )
    .bind(NS)
    .bind(d("call-ns-only"))
    .bind(now_s - DAY_S - 60)
    .execute(&pool)
    .await
    .unwrap();

    // Seed stale pending candidate, open revoke_cleanup_job ONLY in other_ns.
    sqlx::query(
        "INSERT INTO view_candidate_index
         (namespace, seq, candidate_id, parent_digest, bundle_digest, edit_manifest_digest,
          report_id, report_digest, profile_id, proposer_actor, state, created_at_ms)
         VALUES (?1, 1, 'cand-other-stale', ?2, ?3, ?4, NULL, NULL, 'prof-o', 'w-o', 'pending', ?5)",
    )
    .bind(other_ns)
    .bind(d("p-o"))
    .bind(d("b-o"))
    .bind(d("e-o"))
    .bind(now_ms - WEEK_MS - 60_000)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO revoke_cleanup_jobs
         (namespace, job_id, source_kind, source_id, watermark_seq, watermark_digest,
          state, processed_nodes, created_at, updated_at)
         VALUES (?1, 'rcj-other-open', 'run', 'run-other-1', 1, ?2, 'pending', 0, ?3, ?3)",
    )
    .bind(other_ns)
    .bind(d("rcj-other-open"))
    .bind(now_s - DAY_S - 600)
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;

    // Seed blocked management job and rolled_back release ONLY in other_ns; seed fresh backup in both.
    let mut session = store.session().await.unwrap();
    let other_blocked = make_job(
        "job-other-blocked",
        "seed.install",
        ManagementJobState::Blocked,
        now_s - 60,
        Some(now_s - 50),
    );
    session
        .put(
            &admin_b,
            "job",
            &other_blocked.id,
            "admin-b",
            &other_blocked,
        )
        .await
        .unwrap();
    let other_rb = make_release(
        "rel-other-rb",
        "prof-other",
        9,
        PersistentReleaseState::RolledBack,
    );
    session
        .put(&admin_b, "release", &other_rb.id, "admin-b", &other_rb)
        .await
        .unwrap();
    for (ctx_ref, jid) in [(&admin_a, "bkp-fresh-a"), (&admin_b, "bkp-fresh-b")] {
        let bkp = make_job(
            jid,
            "backup.create",
            ManagementJobState::Succeeded,
            now_s - 30,
            Some(now_s - 20),
        );
        session
            .put(ctx_ref, "job", &bkp.id, ctx_ref.actor(), &bkp)
            .await
            .unwrap();
    }
    session.commit().await.unwrap();

    // NS must ONLY see its own call-ns-only, and ZERO findings from other_ns.
    let resp_a = run_findings(&dispatcher, json!({"page_size": 50}))
        .await
        .unwrap();
    assert_response_schema(&resp_a);
    let items_a = resp_a["items"].as_array().unwrap();
    assert_eq!(items_a.len(), 1, "NS must only see its own call: {resp_a}");
    assert_eq!(items_a[0]["kind"], "budget_unreconciled");
    assert_eq!(items_a[0]["subject_id"], "scope-shared");
    assert_eq!(items_a[0]["occurrence"], "call-ns-only");

    // other_ns must see its own findings across all 5 queries, and NEVER call-ns-only.
    let vctx_b = ViewContext::new(other_ns).unwrap();
    let req_b = json!({"page_size": 50});
    let raw_b = serde_json::to_vec(&req_b).unwrap();
    let resp_b = dispatcher
        .execute_view(&vctx_b, "view.findings.list", &req_b, raw_b.len())
        .await
        .unwrap();
    assert_response_schema(&resp_b);
    let items_b = resp_b["items"].as_array().unwrap();
    assert!(
        items_b.iter().all(|it| it["occurrence"] != "call-ns-only"),
        "other_ns must never see NS call: {resp_b}"
    );
    assert!(items_b.iter().any(|it| {
        it["kind"] == "budget_unreconciled"
            && it["occurrence"]
                .as_str()
                .unwrap()
                .starts_with("call-other-")
    }));
    assert!(items_b.iter().any(
        |it| it["kind"] == "candidate_pending_stale" && it["occurrence"] == "cand-other-stale"
    ));
    assert!(
        items_b.iter().any(
            |it| it["kind"] == "revoke_cleanup_pending" && it["occurrence"] == "rcj-other-open"
        )
    );
    assert!(
        items_b
            .iter()
            .any(|it| it["kind"] == "job_blocked" && it["occurrence"] == "job-other-blocked")
    );
    assert!(
        items_b
            .iter()
            .any(|it| it["kind"] == "rollback_recorded" && it["occurrence"] == "rel-other-rb")
    );

    store.close().await;
}

#[tokio::test]
async fn findings_mutation_guards_rollback_64_backup_20_failed_job_bank_shared_and_ack_validation()
{
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("findings-mutation-guards.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let admin = admin_ctx();
    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
    let now_s = store.now().unwrap();
    let now_ms = now_s * 1000;

    // 1. Rollback cap 64 vs 63: insert 64 rolled_back releases (epochs 1..=64) and ack
    // the top 63 (epochs 2..=64). Epoch 1 (64th item) is the sole unacked item and MUST
    // survive rollback_recorded.truncate(64) to be returned by include_acked=false.
    let mut session = store.session().await.unwrap();
    for ep in 1..=64u64 {
        let rid = format!("rel-cap-{ep:02}");
        let rel = make_release(&rid, "prof-cap", ep, PersistentReleaseState::RolledBack);
        session
            .put(&admin, "release", &rel.id, "admin-1", &rel)
            .await
            .unwrap();
    }
    // 2. Backup recent limit 20 vs 1: insert 1 fresh Succeeded backup followed by 19 newer
    // Failed backups so the fresh Succeeded backup sits at rank #20 (boundary).
    let bkp_fresh = make_job(
        "j-bkp-fresh-at-20",
        "backup.create",
        ManagementJobState::Succeeded,
        now_s - 600,
        Some(now_s - 590),
    );
    session
        .put(&admin, "job", &bkp_fresh.id, "admin-1", &bkp_fresh)
        .await
        .unwrap();
    for i in 0..19i64 {
        let jf = make_job(
            &format!("j-bkp-fail19-{i:02}"),
            "backup.create",
            ManagementJobState::Failed,
            now_s - 500 + i,
            Some(now_s - 499 + i),
        );
        session
            .put(&admin, "job", &jf.id, "admin-1", &jf)
            .await
            .unwrap();
    }
    // 3. Failed job must NOT be treated as job_blocked (only Blocked qualifies).
    let failed_op = make_job(
        "j-import-failed",
        "import.register",
        ManagementJobState::Failed,
        now_s - 100,
        Some(now_s - 90),
    );
    let blocked_op = make_job(
        "j-seed-blocked-guard",
        "seed.install",
        ManagementJobState::Blocked,
        now_s - 80,
        Some(now_s - 70),
    );
    session
        .put(&admin, "job", &failed_op.id, "admin-1", &failed_op)
        .await
        .unwrap();
    session
        .put(&admin, "job", &blocked_op.id, "admin-1", &blocked_op)
        .await
        .unwrap();
    session.commit().await.unwrap();

    for ep in 2..=64u64 {
        let rid = format!("rel-cap-{ep:02}");
        let k = finding_key(Kind::RollbackRecorded, "prof-cap", &rid).unwrap();
        write_ack(&store, &k, "rollback_recorded", "admin-1", now_ms - 1_000).await;
    }

    // 4. Memory bank active_shared = active_count - session_active_count:
    // bank-sub-below has active_count=2599, session=800 -> shared=1799 (< 1800 = 90% of 2000),
    // whereas failing to subtract session would yield 2599 >= 1800 and falsely fire.
    // bank-sub-at-90 has active_count=2600, session=800 -> shared=1800 (exact 90% -> fires).
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(&db_path))
        .await
        .unwrap();
    for (bank_id, active_count) in [("bank-sub-below", 2_599i64), ("bank-sub-at-90", 2_600i64)] {
        sqlx::query(
            "INSERT INTO memory_banks
             (bank_id, namespace, repo_id, bank_label, data_use, bank_epoch_id,
              current_seq, record_count, active_count, session_active_count,
              state, allow_host_scope_promotion, extraction_enabled, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, 'development', 'ep-1', 10, 2600, ?5, 800, 'active', 0, 0, 1000, 1000)",
        )
        .bind(bank_id)
        .bind(NS)
        .bind(format!("repo-{bank_id}"))
        .bind(format!("lbl-{bank_id}"))
        .bind(active_count)
        .execute(&pool)
        .await
        .unwrap();
    }
    pool.close().await;

    // Verify rollback 64th item survived truncation.
    let rb_unacked = run_findings(
        &dispatcher,
        json!({"kind": "rollback_recorded", "include_acked": false}),
    )
    .await
    .unwrap();
    assert_response_schema(&rb_unacked);
    let rb_items = rb_unacked["items"].as_array().unwrap();
    assert_eq!(
        rb_items.len(),
        1,
        "64th rolled_back release must not be truncated before selection: {rb_unacked}"
    );
    assert_eq!(rb_items[0]["occurrence"], "rel-cap-01");

    // Verify 19 newer failed backups still see fresh backup at rank #20 -> backup_stale is empty.
    let bkp_at_19 = run_findings(&dispatcher, json!({"kind": "backup_stale"}))
        .await
        .unwrap();
    assert_eq!(
        bkp_at_19["items"],
        json!([]),
        "fresh backup at rank #20 must keep backup_stale clear: {bkp_at_19}"
    );

    // Push a 20th newer failed backup -> rank #21 falls outside the 20-job window -> backup_stale fires.
    let mut session = store.session().await.unwrap();
    let jf20 = make_job(
        "j-bkp-fail19-19",
        "backup.create",
        ManagementJobState::Failed,
        now_s - 480,
        Some(now_s - 479),
    );
    session
        .put(&admin, "job", &jf20.id, "admin-1", &jf20)
        .await
        .unwrap();
    session.commit().await.unwrap();
    let bkp_at_20 = run_findings(&dispatcher, json!({"kind": "backup_stale"}))
        .await
        .unwrap();
    assert_eq!(bkp_at_20["items"].as_array().unwrap().len(), 1);

    // Verify job_blocked lists ONLY Blocked (never Failed import.register or backup.create).
    let jb = run_findings(&dispatcher, json!({"kind": "job_blocked"}))
        .await
        .unwrap();
    let jb_items = jb["items"].as_array().unwrap();
    assert_eq!(
        jb_items.len(),
        1,
        "Failed jobs must not appear as job_blocked: {jb}"
    );
    assert_eq!(jb_items[0]["subject_id"], "seed.install");
    assert_eq!(jb_items[0]["occurrence"], "j-seed-blocked-guard");

    // Verify bank active_shared subtraction: bank-sub-at-90 fires, bank-sub-below does NOT.
    let cap = run_findings(&dispatcher, json!({"kind": "capacity_near_limit"}))
        .await
        .unwrap();
    let cap_subjects: BTreeSet<&str> = cap["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|it| it["subject_id"].as_str().unwrap())
        .collect();
    assert_eq!(
        cap_subjects,
        BTreeSet::from(["active_records_shared:bank-sub-at-90"]),
        "bank-sub-below (2599 - 800 = 1799 < 1800) must NOT fire: {cap}"
    );

    // 5. Ack validation: BOTH `record.kind != expected_kind` AND `!is_ackable_finding_kind`.
    // 5a. Stored ack has a different (valid, ackable) kind -> must fail with finding_ack_invalid_shape.
    let jb_key = finding_key(Kind::JobBlocked, "seed.install", "j-seed-blocked-guard").unwrap();
    write_ack(&store, &jb_key, "backup_stale", "admin-1", now_ms - 500).await;
    let err_wrong_kind = run_findings(&dispatcher, json!({"kind": "job_blocked"}))
        .await
        .unwrap_err();
    assert!(
        matches!(&err_wrong_kind, Error::Conflict(code) if code == "finding_ack_invalid_shape"),
        "ack with mismatched ackable kind must be rejected: {err_wrong_kind:?}"
    );

    // 5b. Stored ack has a non-ackable kind matching expected_kind -> must STILL fail with
    // finding_ack_invalid_shape (proves is_ackable_finding_kind is independently enforced).
    let ro = evo_storage::views::ReadOnlyStore::from_store(&store);
    for non_ackable in ["dev_channel_active", "policy_unverified_benefit"] {
        let non_ack_key = &d(non_ackable)[..32];
        write_ack(&store, non_ack_key, non_ackable, "admin-1", now_ms - 500).await;
        let mut rtx = ro.begin_read(NS).await.unwrap();
        let err = rtx
            .read_finding_ack(non_ack_key, non_ackable)
            .await
            .unwrap_err();
        rtx.close().await.unwrap();
        assert!(
            matches!(&err, Error::Conflict(code) if code == "finding_ack_invalid_shape"),
            "non-ackable kind {non_ackable} must fail even when kind == expected_kind: {err:?}"
        );
    }

    store.close().await;
}
