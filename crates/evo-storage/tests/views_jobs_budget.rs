//! Storage-layer tests for `ManagementJobV2.finished_at`, `view.jobs.list`
//! two-step keyset pagination, `view.budget.summary` covering-index pagination,
//! routing binding readout, and `EXPLAIN QUERY PLAN` enforcement
//! (plan2:H1-04, plan2:H1-06, plan2:RV-55, plan2:D-69, plan2:D-75, plan2:D-121).

use evo_core::evaluation::{
    Money, OPTIMIZATION_BUDGET_SCHEMA, OptimizationBudgetPlan, OptimizationStage,
    ROOT_STAGE_BUDGET_PLAN_SCHEMA, RootStageBudgetPlanV1, StageMoneyBudget,
};
use evo_core::routing::POLICY_SCHEMA;
use evo_core::{Context, Error, Role, hash};
use evo_storage::budget::{BudgetCallReservation, BudgetStage, RootBudgetAuthorization};
use evo_storage::routing::{model_identity_digest, parse_routing_bind_request};
use evo_storage::sqlx::{self, Connection, SqliteConnection, sqlite::SqliteConnectOptions};
use evo_storage::views::{ReadOnlyStore, ViewBudgetSummaryPage, ViewJobRow};
use evo_storage::{
    MANAGEMENT_JOB_V1_SCHEMA, MANAGEMENT_JOB_V2_SCHEMA, ManagementJob, ManagementJobState,
    ManagementJobV2, Store, VersionedManagementJob,
};
use serde_json::{Value, json};

fn ctx(ns: &str, actor: &str, role: Role) -> Context {
    Context::new(ns, actor, role).unwrap()
}

fn make_v2_job(
    id: &str,
    operation: &str,
    state: ManagementJobState,
    created_at: i64,
    finished_at: Option<i64>,
    error_code: Option<&str>,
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
        private_input_ref: format!("input-{id}"),
        result: None,
        error_code: error_code.map(str::to_owned),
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

fn make_v1_job(
    id: &str,
    operation: &str,
    state: ManagementJobState,
    created_at: i64,
) -> ManagementJob {
    ManagementJob {
        id: id.into(),
        schema_version: MANAGEMENT_JOB_V1_SCHEMA.into(),
        operation: operation.into(),
        request_key: format!("rk-{id}"),
        payload_digest: hash(id.as_bytes()),
        owner_actor: "admin-v1".into(),
        owner_role: Role::Admin,
        state,
        step: "done".into(),
        private_input_ref: format!("input-{id}"),
        result: None,
        error_code: None,
        cancel_requested: false,
        lease_token: None,
        lease_until: 0,
        generation: 1,
        diagnostics: vec![],
        created_at,
    }
}

#[test]
fn management_job_v2_finished_at_preserves_legacy_bytes_and_rejects_explicit_null() {
    let legacy = make_v2_job(
        "job-legacy",
        "backup.create",
        ManagementJobState::Succeeded,
        100,
        None,
        None,
    );
    let legacy_bytes = serde_json::to_string(&legacy).unwrap();
    assert!(
        !legacy_bytes.contains("finished_at"),
        "None finished_at must be omitted from serialized bytes: {legacy_bytes}"
    );
    let round_trip: ManagementJobV2 = serde_json::from_str(&legacy_bytes).unwrap();
    assert_eq!(round_trip.finished_at, None);
    assert_eq!(
        serde_json::to_string(&round_trip).unwrap(),
        legacy_bytes,
        "legacy job must re-serialize byte-for-byte identically"
    );

    // Explicit `"finished_at": null` must be refused.
    let mut with_null: Value = serde_json::from_str(&legacy_bytes).unwrap();
    with_null["finished_at"] = Value::Null;
    assert!(
        serde_json::from_value::<ManagementJobV2>(with_null).is_err(),
        "explicit null finished_at must be rejected"
    );

    // Present integer `finished_at` round-trips cleanly.
    let finished = make_v2_job(
        "job-finished",
        "backup.create",
        ManagementJobState::Succeeded,
        100,
        Some(1700000123),
        None,
    );
    let finished_bytes = serde_json::to_string(&finished).unwrap();
    assert!(finished_bytes.contains("\"finished_at\":1700000123"));
    let decoded: ManagementJobV2 = serde_json::from_str(&finished_bytes).unwrap();
    assert_eq!(decoded.finished_at, Some(1700000123));
    assert_eq!(
        VersionedManagementJob::V2(decoded).finished_at(),
        Some(1700000123)
    );
}

#[tokio::test]
async fn jobs_list_two_step_keyset_pagination_excludes_phase1_jobs_and_meets_explain_plan() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("jobs.sqlite3");
    let store = Store::open(&db).await.unwrap();
    let admin = ctx("ns_jobs", "admin-1", Role::Admin);
    let other_ns = ctx("ns_other", "admin-2", Role::Admin);

    // Seed 1,050 management jobs (mix of v1/v2, states, operations, timestamp ties)
    // plus 40 Phase-1 `evo_core::Job` distractor rows and 20 other-namespace jobs.
    let mut session = store.session().await.unwrap();
    let states = [
        ManagementJobState::Queued,
        ManagementJobState::Running,
        ManagementJobState::Draining,
        ManagementJobState::Succeeded,
        ManagementJobState::Failed,
        ManagementJobState::Cancelled,
        ManagementJobState::Blocked,
    ];
    let ops = [
        "backup.create",
        "optimization.step",
        "import.execute",
        "seed.install",
    ];
    let mut expected_all: Vec<(i64, String)> = Vec::new();
    for i in 0..1050usize {
        // Deliberate ties: 5 jobs per timestamp bucket to exercise Q1 + Q2 seam!
        let created_at = 1_700_000_000 + (i as i64 / 5);
        let id = format!("mgmt-job-{i:04}");
        let state = states[i % states.len()];
        let op = ops[i % ops.len()];
        if i % 10 == 0 {
            let v1 = make_v1_job(&id, op, state, created_at);
            session
                .put(&admin, "job", &id, "admin-1", &v1)
                .await
                .unwrap();
        } else {
            let finished = matches!(
                state,
                ManagementJobState::Succeeded
                    | ManagementJobState::Failed
                    | ManagementJobState::Cancelled
                    | ManagementJobState::Blocked
            )
            .then_some(created_at + 42);
            let err = (state == ManagementJobState::Failed).then_some("sample_failed");
            let v2 = make_v2_job(&id, op, state, created_at, finished, err);
            session
                .put(&admin, "job", &id, "admin-1", &v2)
                .await
                .unwrap();
        }
        expected_all.push((created_at, id));
    }
    // Distractor Phase-1 `evo_core::Job` rows without management schema_version.
    for d in 0..40usize {
        let id = format!("phase1-job-{d:03}");
        let distractor = json!({
            "id": id,
            "kind": "consolidation",
            "state": "succeeded",
            "created_at": 1_900_000_000 + d as i64,
        });
        session
            .put(&admin, "job", &id, "admin-1", &distractor)
            .await
            .unwrap();
    }
    // Other namespace rows that must never leak.
    for o in 0..20usize {
        let id = format!("other-job-{o:03}");
        let v2 = make_v2_job(
            &id,
            "backup.create",
            ManagementJobState::Succeeded,
            1_800_000_000 + o as i64,
            Some(1_800_000_100),
            None,
        );
        session
            .put(&other_ns, "job", &id, "admin-2", &v2)
            .await
            .unwrap();
    }
    session.commit().await.unwrap();

    // Sort expected by `(created_at DESC, job_id DESC)`.
    expected_all.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

    // Verify full keyset walk with page size 73 (splits tie buckets across Q1 and Q2).
    let ro = ReadOnlyStore::from_store(&store);
    let mut tx = ro.begin_read("ns_jobs").await.unwrap();
    let mut collected: Vec<ViewJobRow> = Vec::new();
    let mut after: Option<(i64, String)> = None;
    loop {
        let batch = tx
            .list_management_jobs(
                None,
                None,
                after.as_ref().map(|(c, id)| (*c, id.as_str())),
                74,
            )
            .await
            .unwrap();
        let has_more = batch.len() > 73;
        let page: Vec<ViewJobRow> = batch.into_iter().take(73).collect();
        if let Some(last) = page.last() {
            after = Some((last.created_at, last.job_id.clone()));
        }
        collected.extend(page);
        if !has_more {
            break;
        }
    }
    let got_keys: Vec<(i64, String)> = collected
        .iter()
        .map(|r| (r.created_at, r.job_id.clone()))
        .collect();
    assert_eq!(
        got_keys, expected_all,
        "unfiltered keyset walk must be lossless and duplicate-free"
    );
    assert!(
        collected
            .iter()
            .all(|r| !r.job_id.starts_with("phase1-") && !r.job_id.starts_with("other-")),
        "Phase-1 distractors and other-namespace jobs must never appear"
    );
    // Check v1 has finished_at == None and terminal v2 has Some(created_at + 42).
    let v1_row = collected
        .iter()
        .find(|r| r.job_id == "mgmt-job-0000")
        .unwrap();
    assert_eq!(v1_row.finished_at, None);
    assert_eq!(v1_row.actor, "admin-v1");
    let v2_done = collected
        .iter()
        .find(|r| r.job_id == "mgmt-job-0003")
        .unwrap();
    assert_eq!(v2_done.state, ManagementJobState::Succeeded);
    assert_eq!(v2_done.finished_at, Some(v2_done.created_at + 42));

    // Check filtered walks: state only, operation only, state + operation.
    let failed_only = tx
        .list_management_jobs(Some("failed"), None, None, 100)
        .await
        .unwrap();
    assert!(!failed_only.is_empty());
    assert!(
        failed_only
            .iter()
            .all(|r| r.state == ManagementJobState::Failed)
    );

    let backup_only = tx
        .list_management_jobs(None, Some("backup.create"), None, 100)
        .await
        .unwrap();
    assert!(!backup_only.is_empty());
    assert!(backup_only.iter().all(|r| r.operation == "backup.create"));

    let combined = tx
        .list_management_jobs(Some("failed"), Some("backup.create"), None, 100)
        .await
        .unwrap();
    assert!(!combined.is_empty());
    assert!(
        combined
            .iter()
            .all(|r| r.state == ManagementJobState::Failed && r.operation == "backup.create")
    );

    // Invalid state filter must be refused.
    assert!(matches!(
        tx.list_management_jobs(Some("not_a_state"), None, None, 10)
            .await,
        Err(Error::Invalid(_))
    ));

    // Verify EXPLAIN QUERY PLAN for all 12 job queries (Page 1, Q1, Q2 across 4 filter combinations).
    let plans = tx.explain_management_jobs_plans().await.unwrap();
    assert_eq!(plans.len(), 12);
    let mut hit_job = false;
    let mut hit_state = false;
    let mut hit_op = false;
    for (label, detail) in &plans {
        assert!(
            !detail.contains("SCAN objects")
                && !detail.contains("USE TEMP B-TREE")
                && !detail.contains("AUTOMATIC"),
            "disallowed query plan for {label}: {detail}"
        );
        if detail.contains("objects_view_job ") || detail.contains("objects_view_job(") {
            hit_job = true;
        }
        if detail.contains("objects_view_job_state") {
            hit_state = true;
        }
        if detail.contains("objects_view_job_operation") {
            hit_op = true;
        }
    }
    assert!(hit_job, "objects_view_job was never hit: {plans:?}");
    assert!(hit_state, "objects_view_job_state was never hit: {plans:?}");
    assert!(
        hit_op,
        "objects_view_job_operation was never hit: {plans:?}"
    );

    tx.close().await.unwrap();
    store.close().await;
}

#[tokio::test]
async fn budget_summary_covering_index_stage_plan_amend_count_and_routing_binding() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("budget.sqlite3");
    let store = Store::open(&db).await.unwrap();
    let admin = ctx("ns_budget", "admin-1", Role::Admin);
    let other = ctx("ns_other", "admin-2", Role::Admin);

    // Seed 105 root budgets for `ns_budget` plus 5 for `ns_other`.
    for i in 0..105usize {
        let scope = format!("scope-{i:03}");
        store
            .authorize_root_budget(
                &admin,
                &RootBudgetAuthorization {
                    billing_scope: scope.clone(),
                    root_budget_id: format!("rb-{i:03}"),
                    currency: "USD".into(),
                    pricing_version: "pricing-v1".into(),
                    payment_subject: "payer-1".into(),
                    authorization_receipt_digest: hash(scope.as_bytes()),
                    per_call_cap_micros: 100_000,
                    total_limit_micros: 1_000_000,
                    allowed_namespaces: vec!["ns_budget".into()],
                    created_at: 1_700_000_000,
                },
            )
            .await
            .unwrap();
    }
    for prefix in ["other-scope", "zz-other-scope"] {
        for i in 0..5usize {
            let scope = format!("{prefix}-{i:02}");
            store
                .authorize_root_budget(
                    &other,
                    &RootBudgetAuthorization {
                        billing_scope: scope.clone(),
                        root_budget_id: format!("rb-{prefix}-{i:02}"),
                        currency: "USD".into(),
                        pricing_version: "pricing-v1".into(),
                        payment_subject: "payer-2".into(),
                        authorization_receipt_digest: hash(scope.as_bytes()),
                        per_call_cap_micros: 100_000,
                        total_limit_micros: 1_000_000,
                        allowed_namespaces: vec!["ns_other".into()],
                        created_at: 1_700_000_000,
                    },
                )
                .await
                .unwrap();
        }
    }

    // Amend scope-000 twice so `limit_amend_count == 2`.
    for (idx, new_total) in [(1, 900_000i64), (2, 800_000i64)] {
        let req = evo_storage::budget::parse_root_budget_amend(&json!({
            "request_key": format!("amend-{idx}"),
            "billing_scope": "scope-000",
            "reason": "tighten for test",
            "new_total_limit_micros": new_total,
        }))
        .unwrap();
        let mut session = store.session().await.unwrap();
        session
            .amend_root_budget(&admin, &req, 1_700_000_000 + idx)
            .await
            .unwrap();
        session.commit().await.unwrap();
    }

    // Bind a stage plan on scope-000 with ONLY Reflection and Ranking allocated.
    let money = |amount: &str| Money {
        currency: "USD".into(),
        pricing_version: "pricing-v1".into(),
        amount: amount.into(),
    };
    let all_opt_stages = [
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
    ];
    let stage_entries: Vec<StageMoneyBudget> = all_opt_stages
        .into_iter()
        .map(|stage| match stage {
            OptimizationStage::Reflection => StageMoneyBudget {
                stage,
                per_call_limit: money("0.05"),
                experiment_total: money("0.3"),
            },
            OptimizationStage::Ranking => StageMoneyBudget {
                stage,
                per_call_limit: money("0.02"),
                experiment_total: money("0.1"),
            },
            other => StageMoneyBudget {
                stage: other,
                per_call_limit: money("0"),
                experiment_total: money("0"),
            },
        })
        .collect();
    let plan = RootStageBudgetPlanV1 {
        schema_version: ROOT_STAGE_BUDGET_PLAN_SCHEMA.into(),
        optimization_budget: OptimizationBudgetPlan {
            schema_version: OPTIMIZATION_BUDGET_SCHEMA.into(),
            root_budget_scope_id: "scope-000".into(),
            payer_id: "payer-1".into(),
            root_total: money("0.8"),
            admin_authorization_receipt_digest: Some(hash(b"scope-000")),
            stages: stage_entries,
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
                billing_scope: "scope-000".into(),
                expected_seq: 0,
                plan: plan.clone(),
            },
        )
        .await
        .unwrap();
    session.commit().await.unwrap();

    // Before routing binding exists: `routing_binding` must be `None`.
    let ro = ReadOnlyStore::from_store(&store);
    {
        let mut tx = ro.begin_read("ns_budget").await.unwrap();
        let empty_match: ViewBudgetSummaryPage = tx
            .list_budget_summaries(Some("nonexistent-scope"), None, 25)
            .await
            .unwrap();
        assert!(empty_match.rows.is_empty());
        assert!(empty_match.routing_binding.is_none());
        tx.close().await.unwrap();
    }

    // Register a loopback service and bind a routing policy with `ranking` routed!
    let transport_digest = hash(b"test-transport-code");
    let mut reg_obj = json!({
        "service_id": "svc-local-1",
        "protocol": "chat_completions_nonstream_v1",
        "endpoint": "http://127.0.0.1:18080",
        "model": "test-model",
        "credential_kind": "local_loopback",
        "max_output_tokens": 256,
        "timeout_ms": 5000,
        "price": {
            "currency": "USD",
            "input_micros_per_mtok": 100,
            "output_micros_per_mtok": 200
        },
        "sampling_support": ["vendor_default_v1"],
        "transport_code_digest": transport_digest,
    });
    let model_digest = model_identity_digest("ns_budget", &reg_obj).unwrap();
    reg_obj["model_digest"] = Value::String(model_digest);
    let reg_json = serde_json::to_string(&reg_obj).unwrap();
    let reg_digest = hash(reg_json.as_bytes());
    {
        let mut session = store.session().await.unwrap();
        session
            .insert_service_registration(
                &admin,
                "svc-local-1",
                &reg_json,
                &reg_digest,
                "reg-svc-1",
                &hash(b"reg-svc-1"),
                1_700_000_010,
            )
            .await
            .unwrap();
        let policy_json = json!({
            "schema": POLICY_SCHEMA,
            "namespace": "ns_budget",
            "sampling_profile": "vendor_default_v1",
            "stages": {
                "history_collection": {"mode": "none"},
                "reflection": {"mode": "service", "service_id": "svc-local-1"},
                "merge": {"mode": "none"},
                "ranking": {"mode": "service", "service_id": "svc-local-1"},
                "development_execution": {"mode": "none"},
                "development_scoring": {"mode": "none"},
                "practice": {"mode": "none"},
                "consolidation": {"mode": "none"},
                "guidance": {"mode": "none"},
                "curriculum": {"mode": "none"},
                "candidate_generation": {"mode": "none"}
            }
        });
        let bind_req = parse_routing_bind_request(&json!({
            "request_key": "bind-1",
            "expected_current_binding_seq": 0,
            "policy": policy_json,
        }))
        .unwrap();
        let bound = session
            .bind_routing_policy(&admin, &bind_req, &transport_digest, 1_700_000_020)
            .await
            .unwrap();
        assert_eq!(bound.binding_seq, 1);
        session.commit().await.unwrap();
    }

    // Reserve one call on scope-000 Reflection stage to verify `occupied_micros`!
    {
        let mut session = store.session().await.unwrap();
        session
            .record_root_stage_plan_control(
                &admin,
                "scope-000",
                "experiment",
                "exp-1",
                &hash(b"exp-1"),
            )
            .await
            .unwrap();
        session
            .reserve_budget_call_with_stage_plan_typed(
                &admin,
                &BudgetCallReservation {
                    billing_scope: "scope-000".into(),
                    call_id: "call-1".into(),
                    dispatch_group_id: "grp-1".into(),
                    stage: BudgetStage::Reflection,
                    actual_input_digest: hash(b"in-1"),
                    request_artifact: None,
                    max_cost_micros: 12_345,
                    lease_token: "lease-1".into(),
                    lease_until: 2_000_000_000,
                    now: 1_700_000_030,
                },
                &[],
                &evo_storage::budget::StagePlanAttribution::Control(
                    evo_storage::budget::StagePlanControlSelector {
                        namespace: "ns_budget".into(),
                        control_kind: "experiment".into(),
                        control_id: "exp-1".into(),
                    },
                ),
            )
            .await
            .unwrap()
            .unwrap();
        session.commit().await.unwrap();
    }

    // Paginate all 105 budgets with page size 40 and verify `routing_binding` is present on EVERY page
    // AND when a filter matches 0 rows!
    let mut tx = ro.begin_read("ns_budget").await.unwrap();
    let empty_with_binding = tx
        .list_budget_summaries(Some("missing-scope"), None, 25)
        .await
        .unwrap();
    assert!(empty_with_binding.rows.is_empty());
    let binding = empty_with_binding.routing_binding.unwrap();
    assert_eq!(binding.binding_seq, 1);
    assert!(binding.ranking_routed);
    assert_eq!(binding.policy_digest.len(), 64);

    // Exact lookup for a scope belonging to another namespace that sorts after
    // `ns_budget`'s scopes must return empty (and must exist when queried under `ns_other`).
    let foreign_exact = tx
        .list_budget_summaries(Some("zz-other-scope-00"), None, 25)
        .await
        .unwrap();
    assert!(
        foreign_exact.rows.is_empty(),
        "exact budget lookup must isolate by namespace"
    );

    let mut all_scopes = Vec::new();
    let mut after: Option<String> = None;
    let mut page_count = 0usize;
    let mut first_row_checked = false;
    loop {
        let page = tx
            .list_budget_summaries(None, after.as_deref(), 41)
            .await
            .unwrap();
        page_count += 1;
        assert_eq!(
            page.routing_binding.as_ref().map(|b| b.binding_seq),
            Some(1),
            "routing_binding must be returned on every page"
        );
        let has_more = page.rows.len() > 40;
        let items: Vec<_> = page.rows.into_iter().take(40).collect();
        if let Some(last) = items.last() {
            after = Some(last.billing_scope.clone());
        }
        for row in &items {
            if row.billing_scope == "scope-000" {
                assert_eq!(row.total_limit_micros, 800_000);
                assert_eq!(row.limit_amend_count, 2);
                assert_eq!(row.reserved_micros, 12_345);
                let sp = row.stage_plan.as_ref().expect("scope-000 has stage_plan");
                assert_eq!(sp.seq, 1);
                assert_eq!(sp.plan_digest, plan.digest().unwrap());
                assert_eq!(
                    sp.stages.len(),
                    2,
                    "stage_plan.stages must list only allocated stages"
                );
                assert_eq!(sp.stages[0].stage, "reflection");
                assert_eq!(sp.stages[0].per_call_limit_micros, 50_000);
                assert_eq!(sp.stages[0].allocated_micros, 300_000);
                assert_eq!(sp.stages[0].occupied_micros, 12_345);
                assert_eq!(sp.stages[1].stage, "ranking");
                assert_eq!(sp.stages[1].per_call_limit_micros, 20_000);
                assert_eq!(sp.stages[1].allocated_micros, 100_000);
                assert_eq!(sp.stages[1].occupied_micros, 0);
                first_row_checked = true;
            } else {
                assert_eq!(row.limit_amend_count, 0);
                assert!(row.stage_plan.is_none());
            }
            all_scopes.push(row.billing_scope.clone());
        }
        if !has_more {
            break;
        }
    }
    assert_eq!(page_count, 3);
    assert!(first_row_checked);
    let expected_scopes: Vec<String> = (0..105).map(|i| format!("scope-{i:03}")).collect();
    assert_eq!(all_scopes, expected_scopes);

    // Verify EXPLAIN QUERY PLAN for all budget summary queries!
    let plans = tx.explain_budget_summary_plans().await.unwrap();
    assert_eq!(plans.len(), 10);
    let mut ns_covering_count = 0usize;
    let mut total_covering_count = 0usize;
    for (label, detail) in &plans {
        assert!(
            !detail.contains("SCAN root_budget")
                && !detail.contains("SCAN model_routing")
                && !detail.contains("SCAN model_service")
                && !detail.contains("USE TEMP B-TREE")
                && !detail.contains("AUTOMATIC"),
            "disallowed query plan for {label}: {detail}"
        );
        if detail.contains("COVERING INDEX") {
            total_covering_count += 1;
        }
        if detail.contains("COVERING INDEX root_budget_namespaces_ns") {
            ns_covering_count += 1;
        }
    }
    assert_eq!(
        ns_covering_count, 2,
        "expected first/after scope queries to hit COVERING INDEX root_budget_namespaces_ns: {plans:?}"
    );
    assert_eq!(
        total_covering_count, 3,
        "expected 3 covering-index plans (first/after/exact scope queries): {plans:?}"
    );

    tx.close().await.unwrap();

    // Confirm the foreign scope really exists under `ns_other` so the empty exact lookup above is non-vacuous.
    let mut other_tx = ro.begin_read("ns_other").await.unwrap();
    let own_exact = other_tx
        .list_budget_summaries(Some("zz-other-scope-00"), None, 25)
        .await
        .unwrap();
    assert_eq!(own_exact.rows.len(), 1);
    assert_eq!(own_exact.rows[0].billing_scope, "zz-other-scope-00");
    other_tx.close().await.unwrap();

    store.close().await;
}

#[tokio::test]
async fn budget_summary_occupied_micros_covers_all_call_states_and_mismatch_fallbacks() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("budget-occ.sqlite3");
    let store = Store::open(&db).await.unwrap();
    let admin = ctx("ns_occ", "admin-1", Role::Admin);

    store
        .authorize_root_budget(
            &admin,
            &RootBudgetAuthorization {
                billing_scope: "scope-occ".into(),
                root_budget_id: "rb-occ".into(),
                currency: "USD".into(),
                pricing_version: "pricing-v1".into(),
                payment_subject: "payer-1".into(),
                authorization_receipt_digest: hash(b"scope-occ"),
                per_call_cap_micros: 100_000,
                total_limit_micros: 1_000_000,
                allowed_namespaces: vec!["ns_occ".into()],
                created_at: 1_700_000_000,
            },
        )
        .await
        .unwrap();

    let money = |amount: &str| Money {
        currency: "USD".into(),
        pricing_version: "pricing-v1".into(),
        amount: amount.into(),
    };
    let all_opt_stages = [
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
    ];
    let stage_entries: Vec<StageMoneyBudget> = all_opt_stages
        .into_iter()
        .map(|stage| match stage {
            OptimizationStage::Reflection => StageMoneyBudget {
                stage,
                per_call_limit: money("0.1"),
                experiment_total: money("0.5"),
            },
            other => StageMoneyBudget {
                stage: other,
                per_call_limit: money("0"),
                experiment_total: money("0"),
            },
        })
        .collect();
    let plan = RootStageBudgetPlanV1 {
        schema_version: ROOT_STAGE_BUDGET_PLAN_SCHEMA.into(),
        optimization_budget: OptimizationBudgetPlan {
            schema_version: OPTIMIZATION_BUDGET_SCHEMA.into(),
            root_budget_scope_id: "scope-occ".into(),
            payer_id: "payer-1".into(),
            root_total: money("1"),
            admin_authorization_receipt_digest: Some(hash(b"scope-occ")),
            stages: stage_entries,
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
                billing_scope: "scope-occ".into(),
                expected_seq: 0,
                plan,
            },
        )
        .await
        .unwrap();
    session.commit().await.unwrap();

    // Seed one dispatch group and one call per occupied_micros branch directly
    // into `root_budget_calls` while satisfying every table constraint.
    let mut conn = SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(&db))
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO root_budget_dispatch_groups \
         (billing_scope, dispatch_group_id, owner_namespace, created_at) \
         VALUES ('scope-occ', 'grp-occ', 'ns_occ', 1700000001)",
    )
    .execute(&mut conn)
    .await
    .unwrap();

    // (call_id, state, reserved_micros, actual_cost_micros, actual_currency, actual_pricing_version)
    type CallCase<'a> = (
        &'a str,
        &'a str,
        i64,
        Option<i64>,
        Option<&'a str>,
        Option<&'a str>,
    );
    let cases: [CallCase<'_>; 9] = [
        ("c-01-reserved", "reserved", 10_000, None, None, None),
        ("c-02-dispatched", "dispatched", 20_000, None, None, None),
        ("c-03-uncertain", "uncertain", 30_000, None, None, None),
        (
            "c-04-finalized-match",
            "finalized",
            40_000,
            Some(15_000),
            Some("USD"),
            Some("pricing-v1"),
        ),
        (
            "c-05-finalized-bad-currency",
            "finalized",
            50_000,
            Some(5_000),
            Some("EUR"),
            Some("pricing-v1"),
        ),
        (
            "c-06-finalized-bad-pricing",
            "finalized",
            60_000,
            Some(6_000),
            Some("USD"),
            Some("pricing-v2"),
        ),
        (
            "c-07-finalized-no-actual",
            "finalized",
            7_000,
            None,
            Some("USD"),
            Some("pricing-v1"),
        ),
        ("c-08-released", "released", 70_000, None, None, None),
        ("c-09-cancelled", "cancelled", 80_000, None, None, None),
    ];
    for (idx, (call_id, state, reserved, actual, currency, pricing)) in
        cases.into_iter().enumerate()
    {
        sqlx::query(
            "INSERT INTO root_budget_calls \
             (billing_scope, call_id, dispatch_group_id, namespace, stage, actual_input_digest, \
              reserved_micros, state, lease_token, lease_epoch, lease_until, \
              actual_cost_micros, actual_currency, actual_pricing_version, \
              execution_closed, created_at) \
             VALUES ('scope-occ', ?, 'grp-occ', 'ns_occ', 'reflection', ?, ?, ?, ?, 1, 2000000000, ?, ?, ?, 1, ?)",
        )
        .bind(call_id)
        .bind(hash(call_id.as_bytes()))
        .bind(reserved)
        .bind(state)
        .bind(format!("lease-{idx}"))
        .bind(actual)
        .bind(currency)
        .bind(pricing)
        .bind(1_700_000_010 + idx as i64)
        .execute(&mut conn)
        .await
        .unwrap();
    }
    conn.close().await.unwrap();

    // Expected occupied_micros on Reflection:
    //   reserved(10_000) + dispatched(20_000) + uncertain(30_000)
    //   + finalized match(actual 15_000) + finalized currency mismatch(reserved 50_000)
    //   + finalized pricing mismatch(reserved 60_000) + finalized missing actual(reserved 7_000)
    //   + released(0) + cancelled(0) = 192_000.
    let ro = ReadOnlyStore::from_store(&store);
    let mut tx = ro.begin_read("ns_occ").await.unwrap();
    let page = tx
        .list_budget_summaries(Some("scope-occ"), None, 10)
        .await
        .unwrap();
    assert_eq!(page.rows.len(), 1);
    let sp = page.rows[0].stage_plan.as_ref().expect("stage plan");
    assert_eq!(sp.stages.len(), 1);
    assert_eq!(sp.stages[0].stage, "reflection");
    assert_eq!(sp.stages[0].occupied_micros, 192_000);
    tx.close().await.unwrap();
    store.close().await;
}

#[tokio::test]
async fn filtered_q1_q2_pagination_stopped_flag_and_stage_plan_digest_guard() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("filtered-q1-q2.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let admin = ctx("ns_fq", "admin-fq", Role::Admin);

    // Seed jobs spanning tied timestamps (Q1) and earlier timestamps (Q2) across
    // distinct (state, operation) combinations plus a Phase-1 distractor.
    let mut session = store.session().await.unwrap();
    for (id, op, state, created, finished) in [
        (
            "job-f",
            "backup.create",
            ManagementJobState::Failed,
            500,
            Some(510),
        ),
        (
            "job-e",
            "seed.install",
            ManagementJobState::Failed,
            500,
            Some(509),
        ),
        (
            "job-d",
            "backup.create",
            ManagementJobState::Failed,
            500,
            Some(508),
        ),
        (
            "job-c",
            "backup.create",
            ManagementJobState::Succeeded,
            500,
            Some(507),
        ),
        (
            "job-b",
            "backup.create",
            ManagementJobState::Failed,
            400,
            Some(405),
        ),
        (
            "job-a",
            "seed.install",
            ManagementJobState::Failed,
            300,
            Some(302),
        ),
    ] {
        let job = make_v2_job(id, op, state, created, finished, None);
        session
            .put(&admin, "job", id, admin.actor(), &job)
            .await
            .unwrap();
    }
    session
        .put(
            &admin,
            "job",
            "legacy-phase1",
            admin.actor(),
            &json!({"id": "legacy-phase1", "state": "failed", "operation": "backup.create", "created_at": 999}),
        )
        .await
        .unwrap();
    session.commit().await.unwrap();

    let ro = ReadOnlyStore::from_store(&store);
    let collect_all =
        |state: Option<&'static str>, operation: Option<&'static str>, page_size: usize| {
            let ro = ro.clone();
            async move {
                let mut ids = Vec::new();
                let mut after: Option<(i64, String)> = None;
                loop {
                    let mut tx = ro.begin_read("ns_fq").await.unwrap();
                    let page = tx
                        .list_management_jobs(
                            state,
                            operation,
                            after.as_ref().map(|(ts, id)| (*ts, id.as_str())),
                            page_size + 1,
                        )
                        .await
                        .unwrap();
                    tx.close().await.unwrap();
                    let has_more = page.len() > page_size;
                    let take = if has_more { page_size } else { page.len() };
                    for row in &page[..take] {
                        ids.push(row.job_id.clone());
                    }
                    if !has_more {
                        break;
                    }
                    let last = &page[take - 1];
                    after = Some((last.created_at, last.job_id.clone()));
                }
                ids
            }
        };

    // Exercise Q1 (same timestamp, id < cursor) and Q2 (earlier timestamp) under all filter combos.
    for page_size in [1usize, 2] {
        assert_eq!(
            collect_all(Some("failed"), None, page_size).await,
            vec!["job-f", "job-e", "job-d", "job-b", "job-a"],
            "state-only filtered Q1/Q2 pagination (page_size={page_size})"
        );
        assert_eq!(
            collect_all(None, Some("backup.create"), page_size).await,
            vec!["job-f", "job-d", "job-c", "job-b"],
            "operation-only filtered Q1/Q2 pagination (page_size={page_size})"
        );
        assert_eq!(
            collect_all(Some("failed"), Some("backup.create"), page_size).await,
            vec!["job-f", "job-d", "job-b"],
            "combined state+operation filtered Q1/Q2 pagination (page_size={page_size})"
        );
    }

    // Authorize two root budgets: one active, one stopped, plus a valid stage plan on active.
    for scope in ["scope-active", "scope-stopped"] {
        store
            .authorize_root_budget(
                &admin,
                &RootBudgetAuthorization {
                    billing_scope: scope.into(),
                    root_budget_id: format!("rb-{scope}"),
                    currency: "USD".into(),
                    pricing_version: "pricing-v1".into(),
                    payment_subject: "payer-fq".into(),
                    authorization_receipt_digest: hash(scope.as_bytes()),
                    per_call_cap_micros: 100_000,
                    total_limit_micros: 1_000_000,
                    allowed_namespaces: vec!["ns_fq".into()],
                    created_at: 1_700_000_000,
                },
            )
            .await
            .unwrap();
    }
    let money = |amount: &str| Money {
        currency: "USD".into(),
        pricing_version: "pricing-v1".into(),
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
        per_call_limit: if stage == OptimizationStage::Reflection {
            money("0.05")
        } else {
            money("0")
        },
        experiment_total: if stage == OptimizationStage::Reflection {
            money("0.2")
        } else {
            money("0")
        },
    })
    .collect();
    let plan = RootStageBudgetPlanV1 {
        schema_version: ROOT_STAGE_BUDGET_PLAN_SCHEMA.into(),
        optimization_budget: OptimizationBudgetPlan {
            schema_version: OPTIMIZATION_BUDGET_SCHEMA.into(),
            root_budget_scope_id: "scope-active".into(),
            payer_id: "payer-fq".into(),
            root_total: money("1"),
            admin_authorization_receipt_digest: Some(hash(b"scope-active")),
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
                billing_scope: "scope-active".into(),
                expected_seq: 0,
                plan,
            },
        )
        .await
        .unwrap();
    session.commit().await.unwrap();

    let mut conn = SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(&db_path))
        .await
        .unwrap();
    sqlx::query(
        "UPDATE root_budgets SET stopped = 1, stop_reason = 'test_stop', stop_committed_at = 1700000010 \
         WHERE billing_scope = 'scope-stopped'",
    )
    .execute(&mut conn)
    .await
    .unwrap();

    let mut tx = ro.begin_read("ns_fq").await.unwrap();
    let page = tx.list_budget_summaries(None, None, 10).await.unwrap();
    tx.close().await.unwrap();
    assert_eq!(page.rows.len(), 2);
    assert_eq!(page.rows[0].billing_scope, "scope-active");
    assert!(!page.rows[0].stopped);
    assert!(page.rows[0].stage_plan.is_some());
    assert_eq!(page.rows[1].billing_scope, "scope-stopped");
    assert!(page.rows[1].stopped);
    assert!(page.rows[1].stage_plan.is_none());

    // Tampering `plan_digest` in `root_budget_stage_plan_bindings` must fail closed with Conflict.
    sqlx::query(
        "UPDATE root_budget_stage_plan_bindings SET plan_digest = ?1 \
         WHERE billing_scope = 'scope-active'",
    )
    .bind("0".repeat(64))
    .execute(&mut conn)
    .await
    .unwrap();
    conn.close().await.unwrap();

    let mut tx = ro.begin_read("ns_fq").await.unwrap();
    let tampered = tx
        .list_budget_summaries(Some("scope-active"), None, 10)
        .await;
    tx.close().await.unwrap();
    assert!(
        matches!(tampered, Err(Error::Conflict(_))),
        "corrupted stage plan digest must return Error::Conflict, got {tampered:?}"
    );

    store.close().await;
}
