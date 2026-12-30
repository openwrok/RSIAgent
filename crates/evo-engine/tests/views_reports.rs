//! Integration tests for `view.reports.list` (`plan2:AM-27`, `plan2:D-69`,
//! `plan2:D-75`, `plan2:H1-03`, `plan2:H1-04`, `plan2:H1-05`, `plan2:H1-06`,
//! `plan2:RV-137`).

use evo_core::evidence::{ExecutionAttestation, Purpose, TaskOrigin};
use evo_core::optimization::{OptimizationTrace, TraceOutcome};
use evo_core::{Context, Error, Role, canonical_fingerprint, fingerprint, hash};
use evo_engine::dispatch::{ManagementDispatcher, ViewContext};
use evo_engine::evidence::{StoredRunRecord, StoredTraceAuthority, store_trace_authority};
use evo_storage::lifecycle::{LifecycleStore, TypedObjectRef};
use evo_storage::views::ReadOnlyStore;
use evo_storage::{Store, sqlx};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::Path;

const NS: &str = "reports-view-ns";
const OTHER_NS: &str = "reports-other-ns";

const TYPED_ARTIFACT_RECORD_KINDS: [&str; 16] = [
    "formal_evaluation_v2",
    "registered_evaluation_control_v41",
    "protected_holdout_v41",
    "exposure_ledger_v1",
    "alpha_claim_reservation_v1",
    "evaluation_ticket_v2",
    "evaluation_ticket_issue_receipt_v1",
    "execution_receipt_v2",
    "independent_grader_receipt_v2",
    "evaluation_execution_output_v1",
    "evaluation_resource_evidence_v1",
    "development_control_v1",
    "development_execution_receipt_v1",
    "development_grader_receipt_v1",
    "development_execution_output_v1",
    "development_run_receipt_v1",
];

fn ctx(actor: &str, role: Role) -> Context {
    Context::new(NS, actor, role).unwrap()
}

fn d(label: &str) -> String {
    hash(label.as_bytes())
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

async fn call_view(dispatcher: &ManagementDispatcher, body: Value) -> Result<Value, Error> {
    let raw = serde_json::to_vec(&body).unwrap();
    let vctx = ViewContext::new(NS).unwrap();
    dispatcher
        .execute_view(&vctx, "view.reports.list", &body, raw.len())
        .await
}

async fn persistent_snapshot(db_path: &Path) -> Vec<(String, i64, String)> {
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}?mode=ro", db_path.display()))
        .await
        .unwrap();
    let mut out = Vec::new();
    for (table, sql) in [
        (
            "objects",
            "SELECT namespace || '|' || kind || '|' || id || '|' || owner || '|' || body FROM objects ORDER BY namespace, kind, id",
        ),
        (
            "view_report_index",
            "SELECT namespace || '|' || CAST(seq AS TEXT) || '|' || report_id || '|' || report_digest || '|' || record_kind || '|' || report_kind || '|' || verdict || '|' || COALESCE(grader_isolation,'') || '|' || applicable_config_json || '|' || CAST(model_unverified AS TEXT) || '|' || state || '|' || CAST(created_at_ms AS TEXT) FROM view_report_index ORDER BY namespace, seq",
        ),
        (
            "audit",
            "SELECT CAST(seq AS TEXT) || '|' || namespace || '|' || payload || '|' || digest FROM audit ORDER BY seq",
        ),
    ] {
        let rows: Vec<String> = sqlx::query_scalar(sql).fetch_all(&pool).await.unwrap();
        let count = rows.len() as i64;
        let digest = hash(rows.join("\n").as_bytes());
        out.push((table.into(), count, digest));
    }
    pool.close().await;
    out
}

async fn data_version(db_path: &Path) -> i64 {
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}?mode=ro", db_path.display()))
        .await
        .unwrap();
    let v: i64 = sqlx::query_scalar("PRAGMA data_version")
        .fetch_one(&pool)
        .await
        .unwrap();
    pool.close().await;
    v
}

#[allow(clippy::too_many_arguments)]
async fn insert_report_row(
    pool: &sqlx::SqlitePool,
    namespace: &str,
    seq: i64,
    report_id: &str,
    report_digest: &str,
    record_kind: &str,
    report_kind: &str,
    verdict: &str,
    grader_isolation: Option<&str>,
    applicable_config_json: &str,
    model_unverified: i64,
    state: &str,
    created_at_ms: i64,
) {
    sqlx::query(
        "INSERT INTO view_report_index(\
         namespace,seq,report_id,report_digest,record_kind,report_kind,verdict,\
         grader_isolation,applicable_config_json,model_unverified,state,created_at_ms\
         ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
    )
    .bind(namespace)
    .bind(seq)
    .bind(report_id)
    .bind(report_digest)
    .bind(record_kind)
    .bind(report_kind)
    .bind(verdict)
    .bind(grader_isolation)
    .bind(applicable_config_json)
    .bind(model_unverified)
    .bind(state)
    .bind(created_at_ms)
    .execute(pool)
    .await
    .unwrap();
}

fn assert_reports_response_schema(resp: &Value) {
    let obj = resp.as_object().expect("response object");
    assert!(obj.contains_key("items"));
    assert!(obj.contains_key("next_cursor"));
    assert!(obj.contains_key("as_of_ms"));
    assert_eq!(obj.len(), 3, "unexpected envelope keys: {obj:?}");
    assert!(obj["as_of_ms"].is_i64());
    assert!(obj["next_cursor"].is_null() || obj["next_cursor"].as_str().unwrap().len() <= 512);

    let items = obj["items"].as_array().expect("items array");
    assert!(items.len() <= 100);
    for item in items {
        let map = item.as_object().expect("item object");
        if map.get("state").and_then(Value::as_str) == Some("revoked") {
            assert_eq!(map.len(), 2, "revoked stub must have exact 2 keys: {map:?}");
            assert!(map["id"].is_string());
            continue;
        }
        for req in [
            "report_id",
            "report_digest",
            "record_kind",
            "report_kind",
            "verdict",
            "created_at_ms",
            "applicable_config",
            "model_unverified",
        ] {
            assert!(map.contains_key(req), "missing {req} in {map:?}");
        }
        assert!(is_hex64(map["report_digest"].as_str().unwrap()));
        assert!(matches!(
            map["report_kind"].as_str(),
            Some("formal" | "descriptive")
        ));
        assert!(map["model_unverified"].is_boolean());
        if map["applicable_config"].is_null() {
            assert_eq!(
                map.get("environment_unrecorded"),
                Some(&Value::Bool(true)),
                "null applicable_config requires environment_unrecorded=true: {map:?}"
            );
        } else {
            let cfg = map["applicable_config"].as_object().unwrap();
            assert_eq!(
                cfg.len(),
                5,
                "applicable_config must have exact 5 keys: {cfg:?}"
            );
            for k in [
                "host_class",
                "host_model",
                "exec_profile_digest",
                "routing_policy_digest",
                "environment_signature_digest",
            ] {
                assert!(cfg.contains_key(k), "missing {k} in {cfg:?}");
            }
            assert!(is_hex64(
                cfg["environment_signature_digest"].as_str().unwrap()
            ));
        }
        if let Some(gi) = map.get("grader_isolation") {
            assert!(
                gi.is_null() || gi.as_str() == Some("distinct_uid"),
                "unexpected grader_isolation: {gi:?}"
            );
        }
    }
}

fn authority(id: &str, body: &str) -> StoredTraceAuthority {
    StoredTraceAuthority {
        schema_version: "rsia.optimization.source.v1".into(),
        record: StoredRunRecord {
            id: id.into(),
            body: body.as_bytes().to_vec(),
            parent_family: format!("family-{id}"),
            task_origin: TaskOrigin::TrustedRun,
            execution_attestation: ExecutionAttestation::TrustedHost,
            purpose: Purpose::Development,
        },
        trace: OptimizationTrace {
            run_id: id.into(),
            parent_family: format!("family-{id}"),
            source_digest: hash(body.as_bytes()),
            purpose: Purpose::Development,
            outcome: TraceOutcome::Success,
            diagnosis: None,
            excerpt: body.into(),
            seed: 1,
        },
        excerpt_start: 0,
        excerpt_end: body.len(),
    }
}

#[tokio::test]
async fn reports_list_paginates_1050_rows_across_16_record_kinds_and_passes_explain_plan() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("reports_1050.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let admin = ctx("admin-1", Role::Admin);
    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin]).unwrap();

    let rw_pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    let mut tx = rw_pool.begin().await.unwrap();
    for i in 1..=1_050i64 {
        let record_kind = TYPED_ARTIFACT_RECORD_KINDS[((i - 1) as usize) % 16];
        let report_kind = if i % 3 == 0 { "descriptive" } else { "formal" };
        // Tie timestamps in buckets of 5 so keyset pagination crosses tied created_at_ms.
        let created_at_ms = 1_700_000_000_000 + ((i - 1) / 5) * 1_000;
        let report_id = format!("rep-{i:04}");
        let digest = d(&report_id);
        let verdict = if i % 2 == 0 { "accept" } else { "reject" };
        let isolation = (report_kind == "formal").then_some("distinct_uid");
        sqlx::query(
            "INSERT INTO view_report_index(\
             namespace,seq,report_id,report_digest,record_kind,report_kind,verdict,\
             grader_isolation,applicable_config_json,model_unverified,state,created_at_ms\
             ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,'null',0,'active',?9)",
        )
        .bind(NS)
        .bind(i)
        .bind(&report_id)
        .bind(&digest)
        .bind(record_kind)
        .bind(report_kind)
        .bind(verdict)
        .bind(isolation)
        .bind(created_at_ms)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    // Seed an isolated namespace row that must never appear.
    sqlx::query(
        "INSERT INTO view_report_index(\
         namespace,seq,report_id,report_digest,record_kind,report_kind,verdict,\
         grader_isolation,applicable_config_json,model_unverified,state,created_at_ms\
         ) VALUES(?1,1,'rep-other',?2,'formal_evaluation_v2','formal','accept','distinct_uid','null',0,'active',1900000000000)",
    )
    .bind(OTHER_NS)
    .bind(d("rep-other"))
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    sqlx::query("ANALYZE").execute(&rw_pool).await.unwrap();
    rw_pool.close().await;

    // Verify EXPLAIN QUERY PLAN hits view_report_index_keyset and view_report_index_kind (plan2:H1-06).
    let ro = ReadOnlyStore::from_store(&store);
    let mut rtx = ro.begin_read(NS).await.unwrap();
    let plans = rtx.explain_reports_plans().await.unwrap();
    rtx.close().await.unwrap();
    assert_eq!(plans.len(), 5);
    let mut hit_keyset = false;
    let mut hit_kind = false;
    for (name, plan) in &plans {
        assert!(
            !plan.contains("SCAN view_report_index")
                && !plan.contains("SCAN objects")
                && !plan.contains("USE TEMP B-TREE")
                && !plan.contains("AUTOMATIC"),
            "{name} bad query plan: {plan}"
        );
        if plan.contains("view_report_index_keyset") {
            hit_keyset = true;
        }
        if plan.contains("view_report_index_kind") {
            hit_kind = true;
        }
    }
    assert!(hit_keyset, "must hit view_report_index_keyset: {plans:?}");
    assert!(hit_kind, "must hit view_report_index_kind: {plans:?}");

    let before_snap = persistent_snapshot(&db_path).await;
    let before_ver = data_version(&db_path).await;

    // Two consecutive unfiltered pages (page_size=25) spanning tied timestamps.
    let p1 = call_view(&dispatcher, json!({"page_size": 25}))
        .await
        .unwrap();
    assert_reports_response_schema(&p1);
    let i1 = p1["items"].as_array().unwrap();
    assert_eq!(i1.len(), 25);
    let c1 = p1["next_cursor"].as_str().unwrap();
    assert!(c1.len() <= 512);

    let p2 = call_view(&dispatcher, json!({"page_size": 25, "cursor": c1}))
        .await
        .unwrap();
    assert_reports_response_schema(&p2);
    let i2 = p2["items"].as_array().unwrap();
    assert_eq!(i2.len(), 25);

    let combined_ids: Vec<String> = i1
        .iter()
        .chain(i2.iter())
        .map(|it| it["report_id"].as_str().unwrap().to_owned())
        .collect();
    let expected_ids: Vec<String> = (1001..=1050).rev().map(|n| format!("rep-{n:04}")).collect();
    assert_eq!(
        combined_ids, expected_ids,
        "descending (created_at_ms, seq) order"
    );
    let unique: BTreeSet<&String> = combined_ids.iter().collect();
    assert_eq!(unique.len(), 50);

    // Filtered paging: kind=formal and kind=descriptive across two consecutive pages.
    let fp1 = call_view(&dispatcher, json!({"kind": "formal", "page_size": 100}))
        .await
        .unwrap();
    assert_reports_response_schema(&fp1);
    let fi1 = fp1["items"].as_array().unwrap();
    assert_eq!(fi1.len(), 100);
    assert!(fi1.iter().all(|it| it["report_kind"] == "formal"));
    let fc1 = fp1["next_cursor"].as_str().unwrap();

    let fp2 = call_view(
        &dispatcher,
        json!({"kind": "formal", "page_size": 100, "cursor": fc1}),
    )
    .await
    .unwrap();
    assert_reports_response_schema(&fp2);
    let fi2 = fp2["items"].as_array().unwrap();
    assert_eq!(fi2.len(), 100);
    assert!(
        fi2.iter().all(|it| it["report_kind"] == "formal"),
        "filtered continuation page must preserve report_kind=formal"
    );
    let formal_seen: BTreeSet<&str> = fi1
        .iter()
        .chain(fi2.iter())
        .map(|it| it["report_id"].as_str().unwrap())
        .collect();
    assert_eq!(formal_seen.len(), 200);

    // Cover all 16 record_kinds across a 100-item page.
    let page100 = call_view(&dispatcher, json!({"page_size": 100}))
        .await
        .unwrap();
    let seen_kinds: BTreeSet<&str> = page100["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|it| it["record_kind"].as_str().unwrap())
        .collect();
    assert_eq!(seen_kinds.len(), 16);

    let dp1 = call_view(&dispatcher, json!({"kind": "descriptive", "page_size": 10}))
        .await
        .unwrap();
    assert_reports_response_schema(&dp1);
    let di1 = dp1["items"].as_array().unwrap();
    assert_eq!(di1.len(), 10);
    assert!(di1.iter().all(|it| it["report_kind"] == "descriptive"));
    let dc1 = dp1["next_cursor"].as_str().unwrap();

    let dp2 = call_view(
        &dispatcher,
        json!({"kind": "descriptive", "page_size": 10, "cursor": dc1}),
    )
    .await
    .unwrap();
    assert_reports_response_schema(&dp2);
    let di2 = dp2["items"].as_array().unwrap();
    assert_eq!(di2.len(), 10);
    assert!(
        di2.iter().all(|it| it["report_kind"] == "descriptive"),
        "filtered continuation page must preserve report_kind=descriptive"
    );
    let desc_seen: BTreeSet<&str> = di1
        .iter()
        .chain(di2.iter())
        .map(|it| it["report_id"].as_str().unwrap())
        .collect();
    assert_eq!(desc_seen.len(), 20);

    // Rejection cases: out-of-domain kind, null kind, unknown key, bounds, filter-mismatch cursor.
    for bad in [
        json!({"kind": "unknown"}),
        json!({"kind": null}),
        json!({"kind": 123}),
        json!({"extra": true}),
    ] {
        assert!(
            matches!(call_view(&dispatcher, bad.clone()).await, Err(Error::Invalid(c)) if c == "invalid_input"),
            "expected invalid_input for {bad}"
        );
    }
    for bound in [
        json!({"page_size": 0}),
        json!({"page_size": 101}),
        json!({"cursor": "a".repeat(513)}),
    ] {
        assert!(
            matches!(call_view(&dispatcher, bound.clone()).await, Err(Error::Invalid(c)) if c == "view_bound_exceeded"),
            "expected view_bound_exceeded for {bound}"
        );
    }
    // Cursor issued without filter must be refused when kind filter is added.
    assert!(matches!(
        call_view(&dispatcher, json!({"kind": "formal", "cursor": c1})).await,
        Err(Error::Invalid(c)) if c == "invalid_cursor"
    ));

    assert_eq!(data_version(&db_path).await, before_ver, "zero writes");
    assert_eq!(
        persistent_snapshot(&db_path).await,
        before_snap,
        "zero writes"
    );
    store.close().await;
}

#[tokio::test]
async fn reports_list_projects_environment_signature_flags_unrecorded_and_model_unverified() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("reports_envsig.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let admin = ctx("admin-1", Role::Admin);
    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin]).unwrap();

    let exec_sha = d("exec-profile-1");
    let routing_sha_1 = d("routing-policy-1");
    let routing_sha_2 = d("routing-policy-2");
    let env_common = |id: &str, subj_id: &str, created_ms: i64, model: &str, routing: &str| {
        json!({
            "schema_version": "test.env_sig.fixture",
            "id": id,
            "created_at_ms": created_ms,
            "subject": {
                "kind": "formal_report",
                "id": subj_id,
                "digest": d(subj_id),
            },
            "host_class": "claude-code",
            "ingress": "mcp_bridge",
            "host_surface_id": "surface-1",
            "host_surface_digest": d("surface-1"),
            "harness": {
                "name": "claude-code",
                "version": "1.2.3",
                "launch_args_sha256": "unknown",
                "hook_config_sha256": Value::Null,
            },
            "host_model": model,
            "effort": "unknown",
            "tool_surface_digest": d("tools-1"),
            "routing_policy_digest": routing,
            "routing_component_sha256": d("routing-comp-1"),
            "routing_model_digest": d("routing-model-1"),
            "memory_policy_sha256": Value::Null,
            "delivery": Value::Null,
            "execution_profile_sha256": exec_sha,
            "grader_isolation": "distinct_uid",
            "evaluation_environment_digest": d("eval-env-1"),
            "delivery_environment_digest": d("deliv-env-1"),
        })
    };

    let sig_a = env_common(
        "envsig-aaaa",
        "rep-env-a",
        1_700_000_001_000,
        "model-alpha-v1",
        &routing_sha_1,
    );
    let sig_b = env_common(
        "envsig-bbbb",
        "rep-env-b",
        1_700_000_009_000,
        "model-alpha-v1",
        &routing_sha_1,
    );
    let sig_diff = env_common(
        "envsig-cccc",
        "rep-env-diff",
        1_700_000_010_000,
        "model-alpha-v1",
        &routing_sha_2,
    );
    let sig_unknown = env_common(
        "envsig-dddd",
        "rep-unknown-model",
        1_700_000_011_000,
        "unknown",
        &routing_sha_1,
    );

    // Independently compute expected environment_signature_digest by stripping id, subject, created_at_ms (plan2:H1-03, plan2:RV-137).
    let mut stripped_a = sig_a.as_object().unwrap().clone();
    stripped_a.remove("id");
    stripped_a.remove("subject");
    stripped_a.remove("created_at_ms");
    let expected_sig_digest = canonical_fingerprint(&Value::Object(stripped_a)).unwrap();

    let preprojected = json!({
        "host_class": "reference-host",
        "host_model": "model-beta-v1",
        "exec_profile_digest": d("exec-pre"),
        "routing_policy_digest": Value::Null,
        "environment_signature_digest": d("preprojected-envsig"),
    });

    let rw_pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    insert_report_row(
        &rw_pool,
        NS,
        1,
        "rep-legacy",
        &d("rep-legacy"),
        "formal_evaluation_v2",
        "formal",
        "accept",
        None,
        "null",
        0,
        "active",
        1_700_000_001_000,
    )
    .await;
    insert_report_row(
        &rw_pool,
        NS,
        2,
        "rep-env-a",
        &d("rep-env-a"),
        "formal_evaluation_v2",
        "formal",
        "accept",
        Some("distinct_uid"),
        &sig_a.to_string(),
        0,
        "active",
        1_700_000_002_000,
    )
    .await;
    insert_report_row(
        &rw_pool,
        NS,
        3,
        "rep-env-b",
        &d("rep-env-b"),
        "formal_evaluation_v2",
        "formal",
        "accept",
        Some("distinct_uid"),
        &sig_b.to_string(),
        0,
        "active",
        1_700_000_003_000,
    )
    .await;
    insert_report_row(
        &rw_pool,
        NS,
        4,
        "rep-env-diff",
        &d("rep-env-diff"),
        "formal_evaluation_v2",
        "formal",
        "reject",
        Some("distinct_uid"),
        &sig_diff.to_string(),
        0,
        "active",
        1_700_000_004_000,
    )
    .await;
    insert_report_row(
        &rw_pool,
        NS,
        5,
        "rep-unknown-model",
        &d("rep-unknown-model"),
        "formal_evaluation_v2",
        "formal",
        "accept",
        Some("distinct_uid"),
        &sig_unknown.to_string(),
        0,
        "active",
        1_700_000_005_000,
    )
    .await;
    insert_report_row(
        &rw_pool,
        NS,
        6,
        "rep-preprojected",
        &d("rep-preprojected"),
        "stored_replay_report_v2",
        "descriptive",
        "pass",
        None,
        &preprojected.to_string(),
        0,
        "active",
        1_700_000_006_000,
    )
    .await;
    insert_report_row(
        &rw_pool,
        NS,
        7,
        "rep-row-unverified",
        &d("rep-row-unverified"),
        "formal_evaluation_v2",
        "formal",
        "accept",
        Some("distinct_uid"),
        &sig_a.to_string(),
        1,
        "active",
        1_700_000_007_000,
    )
    .await;
    rw_pool.close().await;

    let before_snap = persistent_snapshot(&db_path).await;
    let before_ver = data_version(&db_path).await;

    let resp = call_view(&dispatcher, json!({})).await.unwrap();
    assert_reports_response_schema(&resp);
    let items = resp["items"].as_array().unwrap();
    assert_eq!(items.len(), 7);
    let by_id = |id: &str| {
        items
            .iter()
            .find(|it| it["report_id"].as_str() == Some(id))
            .unwrap()
    };

    // Same environment -> identical environment_signature_digest (plan2:H1-03, plan2:RV-137).
    let a = by_id("rep-env-a");
    let b = by_id("rep-env-b");
    assert_eq!(
        a["applicable_config"]["environment_signature_digest"],
        expected_sig_digest
    );
    assert_eq!(
        a["applicable_config"]["environment_signature_digest"],
        b["applicable_config"]["environment_signature_digest"]
    );
    assert_eq!(a["applicable_config"]["host_class"], "claude-code");
    assert_eq!(a["applicable_config"]["host_model"], "model-alpha-v1");
    assert_eq!(a["applicable_config"]["exec_profile_digest"], exec_sha);
    assert_eq!(
        a["applicable_config"]["routing_policy_digest"],
        routing_sha_1
    );
    assert_eq!(a["model_unverified"], false);
    assert_eq!(a["grader_isolation"], "distinct_uid");
    assert!(
        !a.as_object()
            .unwrap()
            .contains_key("environment_unrecorded")
    );

    // Different routing_policy_digest -> different environment_signature_digest.
    let diff = by_id("rep-env-diff");
    assert_ne!(
        diff["applicable_config"]["environment_signature_digest"],
        expected_sig_digest
    );
    assert_eq!(diff["model_unverified"], false);

    // host_model == "unknown" -> model_unverified == true even if column is 0.
    let unk = by_id("rep-unknown-model");
    assert_eq!(unk["applicable_config"]["host_model"], "unknown");
    assert_eq!(unk["model_unverified"], true);

    // Row-level model_unverified == 1 -> model_unverified == true even when host_model is known.
    let row_unv = by_id("rep-row-unverified");
    assert_eq!(row_unv["applicable_config"]["host_model"], "model-alpha-v1");
    assert_eq!(row_unv["model_unverified"], true);

    // Legacy report without environment signature -> applicable_config=null + environment_unrecorded=true.
    let leg = by_id("rep-legacy");
    assert!(leg["applicable_config"].is_null());
    assert_eq!(leg["environment_unrecorded"], true);
    assert_eq!(leg["model_unverified"], false);

    // Pre-projected 5-field applicable_config passes through verbatim.
    let pre = by_id("rep-preprojected");
    assert_eq!(pre["applicable_config"], preprojected);
    assert_eq!(pre["model_unverified"], false);

    assert_eq!(data_version(&db_path).await, before_ver, "zero writes");
    assert_eq!(
        persistent_snapshot(&db_path).await,
        before_snap,
        "zero writes"
    );
    store.close().await;
}

#[tokio::test]
async fn reports_list_redacts_revoked_rows_before_and_after_cleanup_with_zero_sentinel_leak() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("reports_revoked.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let admin = ctx("admin-1", Role::Admin);
    let host = ctx("gateway-host", Role::Host);
    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();

    let sentinel = "SENTINEL_REPORT_REVOKED_ZERO_LEAK_TOKEN";
    let rev_src = authority("run-rep-rev", sentinel);
    let unrel_src = authority("run-rep-unrel", "unrelated source");
    store_trace_authority(&store, &host, &rev_src)
        .await
        .unwrap();
    store_trace_authority(&store, &host, &unrel_src)
        .await
        .unwrap();

    // Create a formal report object linked to rev_src via revocation_edges (physical id e05-<fp>).
    let rev_live_id = "rep-rev-live";
    let rev_live_phys = format!(
        "e05-{}",
        fingerprint(&("formal_evaluation_v2", rev_live_id)).unwrap()
    );
    let mut session = store.session().await.unwrap();
    session
        .put(
            &admin,
            "artifact",
            &rev_live_phys,
            admin.actor(),
            &json!({
                "schema_version": "rsia.typed_artifact_envelope.v1",
                "id": rev_live_phys,
                "record_kind": "formal_evaluation_v2",
                "payload": {"verdict": sentinel}
            }),
        )
        .await
        .unwrap();
    session
        .put_edge(&admin, "artifact", &rev_live_phys, "run", "run-rep-rev")
        .await
        .unwrap();
    session.commit().await.unwrap();

    let sentinel_cfg = json!({
        "host_class": sentinel,
        "host_model": sentinel,
        "exec_profile_digest": d("exec-sent"),
        "routing_policy_digest": sentinel,
        "environment_signature_digest": d("sig-sent"),
    })
    .to_string();

    let rw_pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    insert_report_row(
        &rw_pool,
        NS,
        1,
        "rep-live",
        &d("rep-live"),
        "formal_evaluation_v2",
        "formal",
        "accept",
        Some("distinct_uid"),
        "null",
        0,
        "active",
        1_700_000_001_000,
    )
    .await;
    insert_report_row(
        &rw_pool,
        NS,
        2,
        "rep-proj-revoked",
        &d("rep-proj-revoked"),
        "formal_evaluation_v2",
        "formal",
        sentinel,
        Some("distinct_uid"),
        &sentinel_cfg,
        0,
        "revoked",
        1_700_000_002_000,
    )
    .await;
    // Active in projection, but upstream source run-rep-rev will be revoked!
    insert_report_row(
        &rw_pool,
        NS,
        3,
        rev_live_id,
        &d(rev_live_id),
        "formal_evaluation_v2",
        "formal",
        sentinel,
        Some("distinct_uid"),
        &sentinel_cfg,
        0,
        "active",
        1_700_000_003_000,
    )
    .await;
    rw_pool.close().await;

    // Revoke rev_src and unrel_src (before cleanup).
    let job_rev = LifecycleStore::begin_revoke(
        &admin,
        &store,
        TypedObjectRef {
            kind: "run".into(),
            id: "run-rep-rev".into(),
        },
        "revoke report source",
        1_700_000_100,
    )
    .await
    .unwrap();
    let job_unrel = LifecycleStore::begin_revoke(
        &admin,
        &store,
        TypedObjectRef {
            kind: "run".into(),
            id: "run-rep-unrel".into(),
        },
        "revoke unrelated",
        1_700_000_101,
    )
    .await
    .unwrap();

    // Check BEFORE cleanup (plan2:H1-05): zero sentinel leakage, unrelated revocation keeps rep-live intact.
    let before_snap = persistent_snapshot(&db_path).await;
    let before_ver = data_version(&db_path).await;
    let resp_pre = call_view(&dispatcher, json!({})).await.unwrap();
    assert_reports_response_schema(&resp_pre);
    assert!(
        !resp_pre.to_string().contains(sentinel),
        "sentinel leaked pre-cleanup: {resp_pre}"
    );
    let items_pre = resp_pre["items"].as_array().unwrap();
    assert_eq!(items_pre.len(), 3);
    assert_eq!(items_pre[0], json!({"id": rev_live_id, "state": "revoked"}));
    assert_eq!(
        items_pre[1],
        json!({"id": "rep-proj-revoked", "state": "revoked"})
    );
    assert_eq!(items_pre[2]["report_id"], "rep-live");
    assert_eq!(items_pre[2]["verdict"], "accept");
    assert_eq!(data_version(&db_path).await, before_ver, "zero writes");
    assert_eq!(
        persistent_snapshot(&db_path).await,
        before_snap,
        "zero writes"
    );

    // Advance cleanup (note: synthetic envelope may pause cleanup at unknown scope, still zero leak).
    let _ = LifecycleStore::cleanup_step(&admin, &store, &job_rev.job_id, 64, 1_700_000_200).await;
    let _ =
        LifecycleStore::cleanup_step(&admin, &store, &job_unrel.job_id, 64, 1_700_000_201).await;

    let resp_post = call_view(&dispatcher, json!({})).await.unwrap();
    assert_reports_response_schema(&resp_post);
    assert!(
        !resp_post.to_string().contains(sentinel),
        "sentinel leaked post-cleanup: {resp_post}"
    );
    let items_post = resp_post["items"].as_array().unwrap();
    assert_eq!(
        items_post[0],
        json!({"id": rev_live_id, "state": "revoked"})
    );
    assert_eq!(
        items_post[1],
        json!({"id": "rep-proj-revoked", "state": "revoked"})
    );
    assert_eq!(items_post[2]["report_id"], "rep-live");

    store.close().await;
}

#[tokio::test]
async fn reports_list_redacts_directly_redacted_artifacts_without_any_tombstone() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("reports_direct_redacted.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let admin = ctx("admin-1", Role::Admin);
    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin]).unwrap();

    let sentinel = "SENTINEL_DIRECT_REDACTED_NO_TOMBSTONE";
    let sentinel_cfg = json!({
        "host_class": sentinel,
        "host_model": sentinel,
        "exec_profile_digest": d("exec-direct"),
        "routing_policy_digest": sentinel,
        "environment_signature_digest": d("sig-direct"),
    })
    .to_string();

    let phys_id = format!(
        "e05-{}",
        fingerprint(&("formal_evaluation_v2", "rep-direct-phys")).unwrap()
    );

    let rw_pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    // Direct redacted artifact by report_id (first half of direct check).
    sqlx::query(
        "INSERT INTO objects(namespace,kind,id,owner,body,revision) VALUES(?1,'artifact',?2,'admin-1',?3,1)",
    )
    .bind(NS)
    .bind("rep-direct-id")
    .bind(
        json!({
            "schema_version": "rsia.redacted.v1",
            "id": "rep-direct-id"
        })
        .to_string(),
    )
    .execute(&rw_pool)
    .await
    .unwrap();
    // Direct redacted artifact by formal physical id (second half of direct check).
    sqlx::query(
        "INSERT INTO objects(namespace,kind,id,owner,body,revision) VALUES(?1,'artifact',?2,'admin-1',?3,1)",
    )
    .bind(NS)
    .bind(&phys_id)
    .bind(
        json!({
            "schema_version": "rsia.redacted.v1",
            "id": phys_id
        })
        .to_string(),
    )
    .execute(&rw_pool)
    .await
    .unwrap();

    insert_report_row(
        &rw_pool,
        NS,
        1,
        "rep-live-no-ts",
        &d("rep-live-no-ts"),
        "formal_evaluation_v2",
        "formal",
        "accept",
        Some("distinct_uid"),
        "null",
        0,
        "active",
        1_700_000_001_000,
    )
    .await;
    insert_report_row(
        &rw_pool,
        NS,
        2,
        "rep-direct-id",
        &d("rep-direct-id"),
        "formal_evaluation_v2",
        "formal",
        sentinel,
        Some("distinct_uid"),
        &sentinel_cfg,
        0,
        "active",
        1_700_000_002_000,
    )
    .await;
    insert_report_row(
        &rw_pool,
        NS,
        3,
        "rep-direct-phys",
        &d("rep-direct-phys"),
        "formal_evaluation_v2",
        "formal",
        sentinel,
        Some("distinct_uid"),
        &sentinel_cfg,
        0,
        "active",
        1_700_000_003_000,
    )
    .await;

    let tombstones: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM objects WHERE namespace = ?1 AND kind = 'tombstone'",
    )
    .bind(NS)
    .fetch_one(&rw_pool)
    .await
    .unwrap();
    assert_eq!(tombstones, 0, "namespace must contain zero tombstones");
    rw_pool.close().await;

    let before_snap = persistent_snapshot(&db_path).await;
    let before_ver = data_version(&db_path).await;

    let resp = call_view(&dispatcher, json!({})).await.unwrap();
    assert_reports_response_schema(&resp);
    assert!(
        !resp.to_string().contains(sentinel),
        "sentinel leaked despite direct redacted artifact: {resp}"
    );
    let items = resp["items"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    assert_eq!(
        items[0],
        json!({"id": "rep-direct-phys", "state": "revoked"})
    );
    assert_eq!(items[1], json!({"id": "rep-direct-id", "state": "revoked"}));
    assert_eq!(items[2]["report_id"], "rep-live-no-ts");
    assert_eq!(items[2]["verdict"], "accept");
    assert_eq!(data_version(&db_path).await, before_ver, "zero writes");
    assert_eq!(
        persistent_snapshot(&db_path).await,
        before_snap,
        "zero writes"
    );

    store.close().await;
}

#[tokio::test]
async fn reports_list_fails_closed_to_revoked_stub_when_revocation_check_errors() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("reports_revocation_err.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let admin = ctx("admin-1", Role::Admin);
    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();

    let sentinel = "SENTINEL_REVOCATION_ERROR_FAIL_CLOSED";
    let sentinel_cfg = json!({
        "host_class": sentinel,
        "host_model": sentinel,
        "exec_profile_digest": d("exec-err"),
        "routing_policy_digest": sentinel,
        "environment_signature_digest": d("sig-err"),
    })
    .to_string();

    let err_rep_id = "rep-upstream-corrupt-ts";
    let err_phys_id = format!(
        "e05-{}",
        fingerprint(&("formal_evaluation_v2", err_rep_id)).unwrap()
    );

    let mut session = store.session().await.unwrap();
    session
        .put_edge(&admin, "artifact", &err_phys_id, "run", "run-corrupt-ts")
        .await
        .unwrap();
    session.commit().await.unwrap();

    let rw_pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    // Corrupt tombstone causes check_two_stage_revocation to return Err(Conflict("unreadable upstream revocation state")).
    sqlx::query(
        "INSERT INTO objects(namespace,kind,id,owner,body,revision) VALUES(?1,'tombstone','run-corrupt-ts','admin-1',?2,1)",
    )
    .bind(NS)
    .bind(json!({"id": "run-corrupt-ts", "broken": true}).to_string())
    .execute(&rw_pool)
    .await
    .unwrap();

    insert_report_row(
        &rw_pool,
        NS,
        1,
        "rep-healthy",
        &d("rep-healthy"),
        "formal_evaluation_v2",
        "formal",
        "accept",
        Some("distinct_uid"),
        "null",
        0,
        "active",
        1_700_000_001_000,
    )
    .await;
    insert_report_row(
        &rw_pool,
        NS,
        2,
        err_rep_id,
        &d(err_rep_id),
        "formal_evaluation_v2",
        "formal",
        sentinel,
        Some("distinct_uid"),
        &sentinel_cfg,
        0,
        "active",
        1_700_000_002_000,
    )
    .await;
    rw_pool.close().await;

    let before_snap = persistent_snapshot(&db_path).await;
    let before_ver = data_version(&db_path).await;

    let resp = call_view(&dispatcher, json!({})).await.unwrap();
    assert_reports_response_schema(&resp);
    assert!(
        !resp.to_string().contains(sentinel),
        "sentinel leaked when revocation check errored: {resp}"
    );
    let items = resp["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0], json!({"id": err_rep_id, "state": "revoked"}));
    assert_eq!(items[1]["report_id"], "rep-healthy");
    assert_eq!(items[1]["verdict"], "accept");
    assert_eq!(data_version(&db_path).await, before_ver, "zero writes");
    assert_eq!(
        persistent_snapshot(&db_path).await,
        before_snap,
        "zero writes"
    );

    store.close().await;
}
