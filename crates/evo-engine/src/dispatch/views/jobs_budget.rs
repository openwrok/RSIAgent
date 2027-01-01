//! Read-only view handlers for `view.jobs.list` and `view.budget.summary`
//! (`plan2:AM-27`, `plan2:D-69`, `plan2:D-75`, `plan2:D-121`, `plan2:H1-04`,
//! `plan2:H1-06`, `plan2:RV-55`).
//!
//! Both handlers run exclusively inside a single namespace-bound [`ReadOnlyTx`]
//! opened from [`ViewContext`] and [`ReadOnlyStore`], close the read
//! transaction before assembling JSON responses, and enforce all shared
//! pagination, cursor, and byte-limit invariants via `views::page_request` and
//! `views::assemble_page`.

use super::{Key, PAGED, Paged, Row, ViewContext, assemble_page, page_request};
use evo_core::{Error, Result};
use evo_storage::ManagementJobState;
use evo_storage::views::{
    ReadOnlyStore, ViewBudgetStagePlan, ViewBudgetSummaryRow, ViewJobRow, ViewRoutingBindingSummary,
};
use serde_json::{Map, Value, json};

fn paged_spec(name: &'static str) -> Result<&'static Paged> {
    PAGED
        .iter()
        .find(|entry| entry.name == name)
        .ok_or(Error::Internal)
}

fn invalid_input() -> Error {
    Error::Invalid("invalid_input".into())
}

fn optional_string_field<'a>(object: &'a Map<String, Value>, key: &str) -> Result<Option<&'a str>> {
    match object.get(key) {
        None => Ok(None),
        Some(value) => {
            let text = value.as_str().ok_or_else(invalid_input)?;
            if text.is_empty() || text.len() > 128 || text.chars().any(char::is_control) {
                return Err(invalid_input());
            }
            Ok(Some(text))
        }
    }
}

fn job_state_str(state: ManagementJobState) -> &'static str {
    match state {
        ManagementJobState::Queued => "queued",
        ManagementJobState::Running => "running",
        ManagementJobState::Draining => "draining",
        ManagementJobState::Succeeded => "succeeded",
        ManagementJobState::Failed => "failed",
        ManagementJobState::Cancelled => "cancelled",
        ManagementJobState::Blocked => "blocked",
    }
}

fn job_item_json(row: &ViewJobRow) -> Value {
    json!({
        "job_id": row.job_id,
        "operation": row.operation,
        "actor": row.actor,
        "state": job_state_str(row.state),
        "error_code": row.error_code,
        "created_at": row.created_at,
        "finished_at": row.finished_at,
    })
}

fn stage_plan_json(plan: &ViewBudgetStagePlan) -> Value {
    let stages: Vec<Value> = plan
        .stages
        .iter()
        .map(|s| {
            json!({
                "stage": s.stage,
                "per_call_limit_micros": s.per_call_limit_micros,
                "allocated_micros": s.allocated_micros,
                "occupied_micros": s.occupied_micros,
            })
        })
        .collect();
    json!({
        "seq": plan.seq,
        "plan_digest": plan.plan_digest,
        "stages": stages,
    })
}

fn budget_item_json(row: &ViewBudgetSummaryRow) -> Value {
    json!({
        "billing_scope": row.billing_scope,
        "root_budget_id": row.root_budget_id,
        "currency": row.currency,
        "pricing_version": row.pricing_version,
        "total_limit_micros": row.total_limit_micros,
        "per_call_cap_micros": row.per_call_cap_micros,
        "spent_micros": row.spent_micros,
        "reserved_micros": row.reserved_micros,
        "stopped": row.stopped,
        "limit_amend_count": row.limit_amend_count,
        "stage_plan": row.stage_plan.as_ref().map(stage_plan_json),
    })
}

fn routing_binding_json(binding: Option<&ViewRoutingBindingSummary>) -> Value {
    match binding {
        None => Value::Null,
        Some(binding) => json!({
            "binding_seq": binding.binding_seq,
            "policy_digest": binding.policy_digest,
            "pricing_version": binding.pricing_version,
            "ranking_routed": binding.ranking_routed,
        }),
    }
}

/// Execute `view.jobs.list` inside a single read-only transaction scoped to
/// `ctx.namespace()` (`plan2:H1-04`, `plan2:H1-06`, `plan2:RV-55`).
pub(super) async fn jobs_list(
    ctx: &ViewContext,
    store: &ReadOnlyStore,
    request: &Value,
    request_bytes: usize,
    as_of_ms: i64,
) -> Result<Value> {
    let spec = paged_spec("view.jobs.list")?;
    let page_req = page_request(spec, request, request_bytes, &["state", "operation"])?;
    let object = request.as_object().ok_or_else(invalid_input)?;
    let state = optional_string_field(object, "state")?;
    if let Some(state_val) = state
        && !matches!(
            state_val,
            "queued" | "running" | "draining" | "succeeded" | "failed" | "cancelled" | "blocked"
        )
    {
        return Err(invalid_input());
    }
    let operation = optional_string_field(object, "operation")?;

    let after = match page_req.after.as_deref() {
        None => None,
        Some([Key::Int(created_at), Key::Text(job_id)]) => Some((*created_at, job_id.as_str())),
        Some(_) => return Err(Error::Invalid("invalid_cursor".into())),
    };

    let limit = page_req.page_size.checked_add(1).ok_or(Error::Internal)?;
    let mut tx = ctx.begin_read(store).await?;
    let fetched = tx
        .list_management_jobs(state, operation, after, limit)
        .await;
    tx.close().await?;
    let rows = fetched?;

    let projected: Vec<Row> = rows
        .into_iter()
        .map(|row| {
            let key = vec![Key::Int(row.created_at), Key::Text(row.job_id.clone())];
            let item = job_item_json(&row);
            Row { item, key }
        })
        .collect();
    assemble_page(spec, &page_req, projected, as_of_ms, Map::new())
}

/// Execute `view.budget.summary` inside a single read-only transaction scoped
/// to `ctx.namespace()` (`plan2:H1-04`, `plan2:H1-06`, `plan2:D-121`).
pub(super) async fn budget_summary(
    ctx: &ViewContext,
    store: &ReadOnlyStore,
    request: &Value,
    request_bytes: usize,
    as_of_ms: i64,
) -> Result<Value> {
    let spec = paged_spec("view.budget.summary")?;
    let page_req = page_request(spec, request, request_bytes, &["billing_scope"])?;
    let object = request.as_object().ok_or_else(invalid_input)?;
    let billing_scope = optional_string_field(object, "billing_scope")?;

    let after_scope = match page_req.after.as_deref() {
        None => None,
        Some([Key::Text(scope)]) => Some(scope.as_str()),
        Some(_) => return Err(Error::Invalid("invalid_cursor".into())),
    };

    let limit = page_req.page_size.checked_add(1).ok_or(Error::Internal)?;
    let mut tx = ctx.begin_read(store).await?;
    let fetched = tx
        .list_budget_summaries(billing_scope, after_scope, limit)
        .await;
    tx.close().await?;
    let page = fetched?;

    let mut extra = Map::new();
    extra.insert(
        "routing_binding".into(),
        routing_binding_json(page.routing_binding.as_ref()),
    );
    let projected: Vec<Row> = page
        .rows
        .into_iter()
        .map(|row| {
            let key = vec![Key::Text(row.billing_scope.clone())];
            let item = budget_item_json(&row);
            Row { item, key }
        })
        .collect();
    assemble_page(spec, &page_req, projected, as_of_ms, extra)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dispatch::views::{CURSOR_MAX_BYTES, REQUEST_MAX_BYTES, RESPONSE_MAX_BYTES};
    use evo_core::evaluation::{
        Money, OPTIMIZATION_BUDGET_SCHEMA, OptimizationBudgetPlan, OptimizationStage,
        ROOT_STAGE_BUDGET_PLAN_SCHEMA, RootStageBudgetPlanV1, StageMoneyBudget,
    };
    use evo_core::routing::POLICY_SCHEMA;
    use evo_core::{Context, Role, hash};
    use evo_storage::budget::RootBudgetAuthorization;
    use evo_storage::routing::{model_identity_digest, parse_routing_bind_request};
    use evo_storage::{MANAGEMENT_JOB_V2_SCHEMA, ManagementJobV2, Store};
    use std::collections::BTreeSet;

    fn ctx(ns: &str) -> Context {
        Context::new(ns, "admin-1", Role::Admin).unwrap()
    }

    fn vctx(ns: &str) -> ViewContext {
        ViewContext::new(ns).unwrap()
    }

    fn make_job(
        id: &str,
        operation: &str,
        state: ManagementJobState,
        created_at: i64,
        finished_at: Option<i64>,
        error_code: Option<String>,
    ) -> ManagementJobV2 {
        ManagementJobV2 {
            id: id.into(),
            schema_version: MANAGEMENT_JOB_V2_SCHEMA.into(),
            operation: operation.into(),
            request_key: format!("rk-{id}"),
            payload_digest: hash(id.as_bytes()),
            owner_actor: "admin-1".into(),
            owner_role: Role::Admin,
            state,
            step: "done".into(),
            private_input_ref: format!("in-{id}"),
            result: None,
            error_code,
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

    fn assert_jobs_list_matches_frozen_schema(resp: &Value) {
        let obj = resp.as_object().expect("response must be object");
        let keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            BTreeSet::from(["as_of_ms", "items", "next_cursor"]),
            "exact top-level keys required by view.jobs.list.response.schema.json"
        );
        assert!(obj["as_of_ms"].is_i64());
        assert!(obj["next_cursor"].is_null() || obj["next_cursor"].is_string());
        if let Some(c) = obj["next_cursor"].as_str() {
            assert!(c.len() <= CURSOR_MAX_BYTES);
        }
        assert!(serde_json::to_vec(resp).unwrap().len() <= RESPONSE_MAX_BYTES);
        let items = obj["items"].as_array().unwrap();
        assert!(items.len() <= 100);
        for item in items {
            let iobj = item.as_object().unwrap();
            let ikeys: BTreeSet<&str> = iobj.keys().map(String::as_str).collect();
            let mut expected = BTreeSet::from([
                "actor",
                "created_at",
                "error_code",
                "finished_at",
                "job_id",
                "operation",
                "state",
            ]);
            if iobj.contains_key("item_truncated") {
                assert!(iobj["item_truncated"].is_boolean());
                expected.insert("item_truncated");
            }
            assert_eq!(ikeys, expected);
            assert!(iobj["job_id"].is_string());
            assert!(iobj["operation"].is_string());
            assert!(iobj["actor"].is_string());
            assert!(matches!(
                iobj["state"].as_str(),
                Some(
                    "queued"
                        | "running"
                        | "draining"
                        | "succeeded"
                        | "failed"
                        | "cancelled"
                        | "blocked"
                )
            ));
            assert!(iobj["error_code"].is_null() || iobj["error_code"].is_string());
            assert!(iobj["created_at"].is_i64());
            assert!(iobj["finished_at"].is_null() || iobj["finished_at"].is_i64());
        }
    }

    fn assert_budget_summary_matches_frozen_schema(resp: &Value) {
        let obj = resp.as_object().expect("response must be object");
        let keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            BTreeSet::from(["as_of_ms", "items", "next_cursor", "routing_binding"]),
            "exact top-level keys required by view.budget.summary.response.schema.json"
        );
        assert!(obj["as_of_ms"].is_i64());
        assert!(obj["next_cursor"].is_null() || obj["next_cursor"].is_string());
        if let Some(c) = obj["next_cursor"].as_str() {
            assert!(c.len() <= CURSOR_MAX_BYTES);
        }
        assert!(serde_json::to_vec(resp).unwrap().len() <= RESPONSE_MAX_BYTES);
        if !obj["routing_binding"].is_null() {
            let rb = obj["routing_binding"].as_object().unwrap();
            let rb_keys: BTreeSet<&str> = rb.keys().map(String::as_str).collect();
            assert_eq!(
                rb_keys,
                BTreeSet::from([
                    "binding_seq",
                    "policy_digest",
                    "pricing_version",
                    "ranking_routed",
                ])
            );
            assert!(rb["binding_seq"].as_i64().unwrap() >= 1);
            let digest = rb["policy_digest"].as_str().unwrap();
            assert_eq!(digest.len(), 64);
            assert!(
                digest
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            );
            assert!(rb["pricing_version"].is_string());
            assert!(rb["ranking_routed"].is_boolean());
        }
        let items = obj["items"].as_array().unwrap();
        assert!(items.len() <= 100);
        for item in items {
            let iobj = item.as_object().unwrap();
            let ikeys: BTreeSet<&str> = iobj.keys().map(String::as_str).collect();
            let mut expected = BTreeSet::from([
                "billing_scope",
                "currency",
                "limit_amend_count",
                "per_call_cap_micros",
                "pricing_version",
                "reserved_micros",
                "root_budget_id",
                "spent_micros",
                "stage_plan",
                "stopped",
                "total_limit_micros",
            ]);
            if iobj.contains_key("item_truncated") {
                expected.insert("item_truncated");
            }
            assert_eq!(ikeys, expected);
            assert!(iobj["stopped"].is_boolean());
            assert!(iobj["limit_amend_count"].is_i64());
            if let Some(sp) = iobj["stage_plan"].as_object() {
                let sp_keys: BTreeSet<&str> = sp.keys().map(String::as_str).collect();
                assert_eq!(sp_keys, BTreeSet::from(["plan_digest", "seq", "stages"]));
                for st in sp["stages"].as_array().unwrap() {
                    let sobj = st.as_object().unwrap();
                    let skeys: BTreeSet<&str> = sobj.keys().map(String::as_str).collect();
                    assert_eq!(
                        skeys,
                        BTreeSet::from([
                            "allocated_micros",
                            "occupied_micros",
                            "per_call_limit_micros",
                            "stage",
                        ])
                    );
                }
            } else {
                assert!(iobj["stage_plan"].is_null());
            }
        }
    }

    fn invalid_code(err: Error) -> String {
        match err {
            Error::Invalid(code) => code,
            other => panic!("expected Error::Invalid, got {other:?}"),
        }
    }

    async fn db_fingerprint(store: &Store) -> String {
        let mut session = store.session().await.unwrap();
        let ctx = ctx("ns_v");
        let wm = session.watermark(&ctx).await.unwrap();
        session.commit().await.unwrap();
        let ro = ReadOnlyStore::from_store(store);
        let mut tx = ro.begin_read("ns_v").await.unwrap();
        let jobs = tx.count_objects("job").await.unwrap();
        let artifacts = tx.count_objects("artifact").await.unwrap();
        tx.close().await.unwrap();
        format!("{wm:?}:{jobs}:{artifacts}")
    }

    #[tokio::test]
    async fn view_jobs_list_paginates_filters_truncates_and_rejects_bad_requests() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("jobs-view.sqlite3"))
            .await
            .unwrap();
        let admin = ctx("ns_v");
        let mut session = store.session().await.unwrap();
        // 5 jobs with timestamp ties + 1 Phase-1 distractor.
        for (id, op, state, created, finished) in [
            (
                "job-e",
                "backup.create",
                ManagementJobState::Succeeded,
                200,
                Some(210),
            ),
            (
                "job-d",
                "backup.create",
                ManagementJobState::Failed,
                200,
                Some(205),
            ),
            (
                "job-c",
                "seed.install",
                ManagementJobState::Queued,
                200,
                None,
            ),
            (
                "job-b",
                "backup.create",
                ManagementJobState::Failed,
                150,
                Some(155),
            ),
            (
                "job-a",
                "seed.install",
                ManagementJobState::Running,
                100,
                None,
            ),
        ] {
            let job = make_job(id, op, state, created, finished, None);
            session
                .put(&admin, "job", id, "admin-1", &job)
                .await
                .unwrap();
        }
        session
            .put(
                &admin,
                "job",
                "phase1-legacy",
                "admin-1",
                &json!({"id": "phase1-legacy", "kind": "old", "created_at": 999}),
            )
            .await
            .unwrap();
        session.commit().await.unwrap();

        let ro = ReadOnlyStore::from_store(&store);
        let vc = vctx("ns_v");
        let before = db_fingerprint(&store).await;

        // Walk 2 items per page: 3 pages, zero overlap, exact order.
        let mut seen = Vec::new();
        let mut cursor: Option<String> = None;
        let mut pages = 0usize;
        loop {
            let req = match &cursor {
                None => json!({"page_size": 2}),
                Some(c) => json!({"page_size": 2, "cursor": c}),
            };
            let req_bytes = req.to_string().len();
            let resp = jobs_list(&vc, &ro, &req, req_bytes, 1_700_000_000_000)
                .await
                .unwrap();
            assert_jobs_list_matches_frozen_schema(&resp);
            pages += 1;
            for item in resp["items"].as_array().unwrap() {
                seen.push(item["job_id"].as_str().unwrap().to_owned());
            }
            cursor = resp["next_cursor"].as_str().map(str::to_owned);
            if cursor.is_none() {
                break;
            }
        }
        assert_eq!(pages, 3);
        assert_eq!(seen, vec!["job-e", "job-d", "job-c", "job-b", "job-a"]);

        // Changing filter while reusing cursor must fail with invalid_cursor.
        let p1 = jobs_list(&vc, &ro, &json!({"page_size": 1}), 15, 1_700_000_000_000)
            .await
            .unwrap();
        let c1 = p1["next_cursor"].as_str().unwrap().to_owned();
        let err = jobs_list(
            &vc,
            &ro,
            &json!({"page_size": 1, "state": "failed", "cursor": c1}),
            128,
            1_700_000_000_000,
        )
        .await
        .unwrap_err();
        assert_eq!(invalid_code(err), "invalid_cursor");

        // Reject invalid inputs and bounds.
        assert_eq!(
            invalid_code(
                jobs_list(&vc, &ro, &json!({}), REQUEST_MAX_BYTES + 1, 1)
                    .await
                    .unwrap_err()
            ),
            "view_bound_exceeded"
        );
        assert_eq!(
            invalid_code(
                jobs_list(&vc, &ro, &json!({"page_size": 101}), 17, 1)
                    .await
                    .unwrap_err()
            ),
            "view_bound_exceeded"
        );
        assert_eq!(
            invalid_code(
                jobs_list(&vc, &ro, &json!({"page_size": 0}), 15, 1)
                    .await
                    .unwrap_err()
            ),
            "view_bound_exceeded"
        );
        for bad in [
            json!({"unknown": 1}),
            json!({"cursor": null}),
            json!({"page_size": null}),
            json!({"state": "bogus"}),
            json!({"state": 123}),
            json!({"operation": ""}),
            json!({"operation": null}),
        ] {
            let b = bad.to_string().len();
            assert_eq!(
                invalid_code(jobs_list(&vc, &ro, &bad, b, 1).await.unwrap_err()),
                "invalid_input",
                "expected invalid_input for {bad}"
            );
        }

        // Two oversized items (>446 KiB each): each must truncate to <=446 KiB
        // with `item_truncated: true`, and the 448 KiB response budget must
        // split them across pages with `next_cursor` naming the first huge item
        // (zero empty-page deadlock).
        let huge_error = "x".repeat(470 * 1024);
        let mut session = store.session().await.unwrap();
        for (id, created) in [("job-z-huge-2", 501i64), ("job-z-huge-1", 500i64)] {
            let big_job = make_job(
                id,
                "backup.create",
                ManagementJobState::Failed,
                created,
                Some(created + 1),
                Some(huge_error.clone()),
            );
            session
                .put(&admin, "job", id, "admin-1", &big_job)
                .await
                .unwrap();
        }
        session.commit().await.unwrap();
        let big_resp = jobs_list(&vc, &ro, &json!({"page_size": 10}), 16, 1)
            .await
            .unwrap();
        assert_jobs_list_matches_frozen_schema(&big_resp);
        let big_items = big_resp["items"].as_array().unwrap();
        assert_eq!(
            big_items.len(),
            1,
            "two 446 KiB items exceed 448 KiB so page 1 must emit 1 item and paginate the rest"
        );
        assert_eq!(big_items[0]["job_id"], "job-z-huge-2");
        assert_eq!(big_items[0]["item_truncated"], true);
        let next = big_resp["next_cursor"].as_str().expect("must emit cursor");
        let big_resp_2 = jobs_list(&vc, &ro, &json!({"page_size": 10, "cursor": next}), 256, 1)
            .await
            .unwrap();
        assert_jobs_list_matches_frozen_schema(&big_resp_2);
        let big_items_2 = big_resp_2["items"].as_array().unwrap();
        assert_eq!(big_items_2[0]["job_id"], "job-z-huge-1");
        assert_eq!(big_items_2[0]["item_truncated"], true);

        // Zero writes on read calls (verify watermark before/after a clean read).
        let snap_before = db_fingerprint(&store).await;
        let _ = jobs_list(&vc, &ro, &json!({"state": "failed"}), 18, 1)
            .await
            .unwrap();
        let snap_after = db_fingerprint(&store).await;
        assert_eq!(snap_before, snap_after);
        let _ = before;

        store.close().await;
    }

    #[tokio::test]
    async fn view_budget_summary_returns_routing_binding_on_every_page_and_validates_inputs() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("budget-view.sqlite3"))
            .await
            .unwrap();
        let admin = ctx("ns_v");
        let ro = ReadOnlyStore::from_store(&store);
        let vc = vctx("ns_v");

        // 0 budgets and no routing binding -> empty items, routing_binding: null.
        let empty = budget_summary(&vc, &ro, &json!({}), 2, 1_700_000_000_000)
            .await
            .unwrap();
        assert_budget_summary_matches_frozen_schema(&empty);
        assert_eq!(empty["items"], json!([]));
        assert_eq!(empty["next_cursor"], Value::Null);
        assert_eq!(empty["routing_binding"], Value::Null);

        // Bind a routing policy with `ranking` NOT routed (`ranking_routed == false`).
        let transport_digest = hash(b"transport-v1");
        let mut reg = json!({
            "service_id": "svc-a",
            "protocol": "chat_completions_nonstream_v1",
            "endpoint": "http://127.0.0.1:18081",
            "model": "m1",
            "credential_kind": "local_loopback",
            "max_output_tokens": 128,
            "timeout_ms": 5000,
            "price": {
                "currency": "USD",
                "input_micros_per_mtok": 10,
                "output_micros_per_mtok": 20
            },
            "sampling_support": ["vendor_default_v1"],
            "transport_code_digest": transport_digest,
        });
        reg["model_digest"] = Value::String(model_identity_digest("ns_v", &reg).unwrap());
        let reg_json = serde_json::to_string(&reg).unwrap();
        let reg_digest = hash(reg_json.as_bytes());
        let mut session = store.session().await.unwrap();
        session
            .insert_service_registration(
                &admin,
                "svc-a",
                &reg_json,
                &reg_digest,
                "rk-svc-a",
                &hash(b"rk-svc-a"),
                1_700_000_000,
            )
            .await
            .unwrap();
        let bind_req = parse_routing_bind_request(&json!({
            "request_key": "rk-bind-1",
            "expected_current_binding_seq": 0,
            "policy": {
                "schema": POLICY_SCHEMA,
                "namespace": "ns_v",
                "sampling_profile": "vendor_default_v1",
                "stages": {
                    "history_collection": {"mode": "none"},
                    "reflection": {"mode": "service", "service_id": "svc-a"},
                    "merge": {"mode": "none"},
                    "ranking": {"mode": "none"},
                    "development_execution": {"mode": "none"},
                    "development_scoring": {"mode": "none"},
                    "practice": {"mode": "none"},
                    "consolidation": {"mode": "none"},
                    "guidance": {"mode": "none"},
                    "curriculum": {"mode": "none"},
                    "candidate_generation": {"mode": "none"}
                }
            }
        }))
        .unwrap();
        let bound = session
            .bind_routing_policy(&admin, &bind_req, &transport_digest, 1_700_000_001)
            .await
            .unwrap();
        session.commit().await.unwrap();

        // Still 0 budgets -> `routing_binding` MUST still be returned!
        let empty_bound = budget_summary(&vc, &ro, &json!({}), 2, 1_700_000_000_000)
            .await
            .unwrap();
        assert_budget_summary_matches_frozen_schema(&empty_bound);
        assert_eq!(empty_bound["items"], json!([]));
        assert_eq!(empty_bound["routing_binding"]["binding_seq"], 1);
        assert_eq!(
            empty_bound["routing_binding"]["policy_digest"],
            bound.policy_digest
        );
        assert_eq!(
            empty_bound["routing_binding"]["pricing_version"],
            bound.pricing_version
        );
        assert_eq!(empty_bound["routing_binding"]["ranking_routed"], false);

        // Seed 3 budgets, bind a stage plan on scope-b, paginate with page_size=2.
        for scope in ["scope-a", "scope-b", "scope-c"] {
            store
                .authorize_root_budget(
                    &admin,
                    &RootBudgetAuthorization {
                        billing_scope: scope.into(),
                        root_budget_id: format!("rb-{scope}"),
                        currency: "USD".into(),
                        pricing_version: "p-v1".into(),
                        payment_subject: "payer".into(),
                        authorization_receipt_digest: hash(scope.as_bytes()),
                        per_call_cap_micros: 50_000,
                        total_limit_micros: 500_000,
                        allowed_namespaces: vec!["ns_v".into()],
                        created_at: 1_700_000_010,
                    },
                )
                .await
                .unwrap();
        }
        let money = |amount: &str| Money {
            currency: "USD".into(),
            pricing_version: "p-v1".into(),
            amount: amount.into(),
        };
        let stages = [
            OptimizationStage::HistoryCollection,
            OptimizationStage::Reflection,
            OptimizationStage::Merge,
            OptimizationStage::Ranking,
            OptimizationStage::DevelopmentExecution,
            OptimizationStage::DevelopmentScoring,
            OptimizationStage::Practice,
            OptimizationStage::Consolidation,
            OptimizationStage::Guidance,
            OptimizationStage::HumanReview,
            OptimizationStage::StorageCpu,
        ]
        .into_iter()
        .map(|stage| StageMoneyBudget {
            stage,
            per_call_limit: if stage == OptimizationStage::Merge {
                money("0.01")
            } else {
                money("0")
            },
            experiment_total: if stage == OptimizationStage::Merge {
                money("0.1")
            } else {
                money("0")
            },
        })
        .collect();
        let plan = RootStageBudgetPlanV1 {
            schema_version: ROOT_STAGE_BUDGET_PLAN_SCHEMA.into(),
            optimization_budget: OptimizationBudgetPlan {
                schema_version: OPTIMIZATION_BUDGET_SCHEMA.into(),
                root_budget_scope_id: "scope-b".into(),
                payer_id: "payer".into(),
                root_total: money("0.5"),
                admin_authorization_receipt_digest: Some(hash(b"scope-b")),
                stages,
            },
            curriculum: None,
            candidate_generation: None,
            meta_evaluation: None,
            gray_operations: None,
        };
        let mut session = store.session().await.unwrap();
        session
            .bind_root_stage_plan(
                &admin,
                &evo_storage::budget::RootStagePlanBindRequest {
                    billing_scope: "scope-b".into(),
                    expected_seq: 0,
                    plan,
                },
            )
            .await
            .unwrap();
        session.commit().await.unwrap();

        let p1 = budget_summary(&vc, &ro, &json!({"page_size": 2}), 15, 1_700_000_000_000)
            .await
            .unwrap();
        assert_budget_summary_matches_frozen_schema(&p1);
        assert_eq!(p1["items"].as_array().unwrap().len(), 2);
        assert_eq!(p1["items"][0]["billing_scope"], "scope-a");
        assert_eq!(p1["items"][0]["stage_plan"], Value::Null);
        assert_eq!(p1["items"][1]["billing_scope"], "scope-b");
        assert_eq!(
            p1["items"][1]["stage_plan"]["stages"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(p1["items"][1]["stage_plan"]["stages"][0]["stage"], "merge");
        assert_eq!(p1["routing_binding"]["binding_seq"], 1);
        let c1 = p1["next_cursor"].as_str().unwrap();

        let p2 = budget_summary(
            &vc,
            &ro,
            &json!({"page_size": 2, "cursor": c1}),
            128,
            1_700_000_000_000,
        )
        .await
        .unwrap();
        assert_budget_summary_matches_frozen_schema(&p2);
        assert_eq!(p2["items"].as_array().unwrap().len(), 1);
        assert_eq!(p2["items"][0]["billing_scope"], "scope-c");
        assert_eq!(p2["next_cursor"], Value::Null);
        assert_eq!(p2["routing_binding"]["binding_seq"], 1);

        // Non-matching `billing_scope` filter still returns `routing_binding`!
        let miss = budget_summary(
            &vc,
            &ro,
            &json!({"billing_scope": "no-such-scope"}),
            35,
            1_700_000_000_000,
        )
        .await
        .unwrap();
        assert_budget_summary_matches_frozen_schema(&miss);
        assert_eq!(miss["items"], json!([]));
        assert_eq!(miss["routing_binding"]["binding_seq"], 1);

        // Invalid inputs rejected.
        for bad in [
            json!({"unknown": true}),
            json!({"billing_scope": ""}),
            json!({"billing_scope": null}),
            json!({"billing_scope": 42}),
            json!({"cursor": null}),
        ] {
            let b = bad.to_string().len();
            assert_eq!(
                invalid_code(budget_summary(&vc, &ro, &bad, b, 1).await.unwrap_err()),
                "invalid_input",
                "expected invalid_input for {bad}"
            );
        }

        store.close().await;
    }

    #[tokio::test]
    async fn view_jobs_and_budget_enforce_filter_bounds_operation_filter_and_stopped_flag() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("jobs-budget-bounds.sqlite3");
        let store = Store::open(&db_path).await.unwrap();
        let admin = ctx("ns_v");
        let mut session = store.session().await.unwrap();
        for (id, op, state, created, finished) in [
            (
                "job-4",
                "backup.create",
                ManagementJobState::Failed,
                300,
                Some(305),
            ),
            (
                "job-3",
                "seed.install",
                ManagementJobState::Failed,
                300,
                Some(304),
            ),
            (
                "job-2",
                "backup.create",
                ManagementJobState::Failed,
                300,
                Some(303),
            ),
            (
                "job-1",
                "backup.create",
                ManagementJobState::Failed,
                250,
                Some(255),
            ),
            (
                "job-0",
                "backup.create",
                ManagementJobState::Succeeded,
                250,
                Some(251),
            ),
        ] {
            let job = make_job(id, op, state, created, finished, None);
            session
                .put(&admin, "job", id, "admin-1", &job)
                .await
                .unwrap();
        }
        session.commit().await.unwrap();

        for scope in ["scope-active", "scope-stopped"] {
            store
                .authorize_root_budget(
                    &admin,
                    &RootBudgetAuthorization {
                        billing_scope: scope.into(),
                        root_budget_id: format!("rb-{scope}"),
                        currency: "USD".into(),
                        pricing_version: "p-v1".into(),
                        payment_subject: "payer".into(),
                        authorization_receipt_digest: hash(scope.as_bytes()),
                        per_call_cap_micros: 50_000,
                        total_limit_micros: 500_000,
                        allowed_namespaces: vec!["ns_v".into()],
                        created_at: 1_700_000_010,
                    },
                )
                .await
                .unwrap();
        }
        // Mark `scope-stopped` as stopped via direct SQL update on `root_budgets`.
        {
            use evo_storage::sqlx::{
                Connection as _, SqliteConnection, sqlite::SqliteConnectOptions,
            };
            let mut conn =
                SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(&db_path))
                    .await
                    .unwrap();
            evo_storage::sqlx::query(
                "UPDATE root_budgets SET stopped = 1, stop_reason = 'unit_test_stop', stop_committed_at = 1700000020 WHERE billing_scope = 'scope-stopped'",
            )
            .execute(&mut conn)
            .await
            .unwrap();
            conn.close().await.unwrap();
        }

        let ro = ReadOnlyStore::from_store(&store);
        let vc = vctx("ns_v");

        // 1. Exact 128-byte filter strings are accepted; 129-byte and control characters are rejected.
        let ok_128 = "a".repeat(128);
        let bad_129 = "a".repeat(129);
        let req_op_128 = json!({"operation": ok_128});
        let resp_op_128 = jobs_list(&vc, &ro, &req_op_128, req_op_128.to_string().len(), 1)
            .await
            .unwrap();
        assert_eq!(resp_op_128["items"], json!([]));
        let req_scope_128 = json!({"billing_scope": ok_128});
        let resp_scope_128 =
            budget_summary(&vc, &ro, &req_scope_128, req_scope_128.to_string().len(), 1)
                .await
                .unwrap();
        assert_eq!(resp_scope_128["items"], json!([]));

        for bad in [
            json!({"operation": bad_129}),
            json!({"operation": "backup\ncreate"}),
            json!({"operation": "backup\0create"}),
            json!({"operation": "backup\x7fcreate"}),
            json!({"state": "failed\n"}),
        ] {
            let b = bad.to_string().len();
            assert_eq!(
                invalid_code(jobs_list(&vc, &ro, &bad, b, 1).await.unwrap_err()),
                "invalid_input",
                "expected invalid_input for {bad}"
            );
        }
        for bad in [
            json!({"billing_scope": bad_129}),
            json!({"billing_scope": "scope\n1"}),
            json!({"billing_scope": "scope\x001"}),
            json!({"billing_scope": "scope\x7f1"}),
        ] {
            let b = bad.to_string().len();
            assert_eq!(
                invalid_code(budget_summary(&vc, &ro, &bad, b, 1).await.unwrap_err()),
                "invalid_input",
                "expected invalid_input for {bad}"
            );
        }

        // 2. `operation` filter alone and combined `state + operation` filter + Q1/Q2 cursor.
        let op_only = jobs_list(
            &vc,
            &ro,
            &json!({"operation": "seed.install"}),
            30,
            1_700_000_000_000,
        )
        .await
        .unwrap();
        let op_ids: Vec<&str> = op_only["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|it| it["job_id"].as_str().unwrap())
            .collect();
        assert_eq!(op_ids, vec!["job-3"]);

        let mut seen = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let req = match &cursor {
                None => json!({"state": "failed", "operation": "backup.create", "page_size": 1}),
                Some(c) => {
                    json!({"state": "failed", "operation": "backup.create", "page_size": 1, "cursor": c})
                }
            };
            let resp = jobs_list(&vc, &ro, &req, req.to_string().len(), 1_700_000_000_000)
                .await
                .unwrap();
            assert_jobs_list_matches_frozen_schema(&resp);
            for item in resp["items"].as_array().unwrap() {
                seen.push(item["job_id"].as_str().unwrap().to_owned());
            }
            if seen.len() == 1 {
                // Reusing the filtered cursor with a changed `operation` must return invalid_cursor.
                let c = resp["next_cursor"].as_str().unwrap();
                let mismatch = json!({"state": "failed", "operation": "seed.install", "page_size": 1, "cursor": c});
                assert_eq!(
                    invalid_code(
                        jobs_list(&vc, &ro, &mismatch, mismatch.to_string().len(), 1)
                            .await
                            .unwrap_err()
                    ),
                    "invalid_cursor"
                );
            }
            cursor = resp["next_cursor"].as_str().map(str::to_owned);
            if cursor.is_none() {
                break;
            }
        }
        assert_eq!(seen, vec!["job-4", "job-2", "job-1"]);

        // 3. `budget_summary` accurately projects `stopped: true` vs `stopped: false`.
        let b_resp = budget_summary(&vc, &ro, &json!({}), 2, 1_700_000_000_000)
            .await
            .unwrap();
        assert_budget_summary_matches_frozen_schema(&b_resp);
        let items = b_resp["items"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["billing_scope"], "scope-active");
        assert_eq!(items[0]["stopped"], false);
        assert_eq!(items[1]["billing_scope"], "scope-stopped");
        assert_eq!(items[1]["stopped"], true);

        store.close().await;
    }
}
