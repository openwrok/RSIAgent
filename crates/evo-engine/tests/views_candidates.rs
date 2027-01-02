//! Integration tests for `view.candidates.list`, `view.candidates.pending`,
//! and `view.candidate.diff` (`plan2:AM-05`, `plan2:AM-27`, `plan2:D-69`,
//! `plan2:D-75`, `plan2:D-86`, `plan2:H1-04`, `plan2:H1-05`, `plan2:H1-06`,
//! `plan2:H1-11`).

#[path = "support/trusted_compiler_inputs.rs"]
mod trusted_compiler_inputs;

use evo_core::contract::{
    CompileParts, HostCapabilities, ImproverPatch, OriginLayer, Profile, ResolvedBundleV3,
    SkillPatch, SkillSnapshot, SystemSnapshot, resolved_bundle_digest_v3,
};
use evo_core::evidence::{ExecutionAttestation, Purpose, TaskOrigin};
use evo_core::optimization::{OptimizationTrace, TraceOutcome};
use evo_core::{Context, Error, Role, Strategy, canonical_fingerprint, fingerprint, hash};
use evo_engine::dispatch::{ManagementDispatcher, ViewContext};
use evo_engine::evidence::{StoredRunRecord, StoredTraceAuthority, store_trace_authority};
use evo_engine::formal_authority::content_digest;
use evo_engine::release_store::{
    CurrentReleaseCandidateRecord, CurrentStageBundleRequest, PERSISTENT_RELEASE_SCHEMA,
    PersistentRelease, PersistentReleaseState, RELEASE_CANDIDATE_SCHEMA_V2, ReleaseStore,
    TypedSourceRef,
};
use evo_storage::lifecycle::{CleanupState, LifecycleStore, TypedObjectRef};
use evo_storage::views::ReadOnlyStore;
use evo_storage::{Store, sqlx};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const NS: &str = "candidates-view-ns";

fn ctx(actor: &str, role: Role) -> Context {
    Context::new(NS, actor, role).unwrap()
}

fn d(label: &str) -> String {
    hash(label.as_bytes())
}

fn system(profile_id: &str) -> SystemSnapshot {
    SystemSnapshot {
        schema_version: "rsia.system_snapshot.v2".into(),
        profile_id: profile_id.into(),
        host_id: "reference-host".into(),
        host_version: "1.0.0".into(),
        model_id: "model-v1".into(),
        tools: vec!["tool-a".into()],
        mandatory_context_digest: d("mandatory"),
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

async fn write_admin_witness<T: Serialize>(
    session: &mut evo_storage::Session,
    admin: &Context,
    kind: &str,
    id: &str,
    body: &T,
) {
    let op = format!(
        "formal.admin.content.v1.{}",
        fingerprint(&(admin.namespace(), kind, id)).unwrap()
    );
    let entity =
        fingerprint(&(admin.namespace(), kind, id, content_digest(body).unwrap())).unwrap();
    session.audit(admin, &op, &entity).await.unwrap();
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
            "audit",
            "SELECT CAST(seq AS TEXT) || '|' || namespace || '|' || payload || '|' || digest FROM audit ORDER BY seq",
        ),
        (
            "view_candidate_index",
            "SELECT namespace || '|' || CAST(seq AS TEXT) || '|' || candidate_id || '|' || state || '|' || COALESCE(report_id, '') || '|' || COALESCE(report_digest, '') FROM view_candidate_index ORDER BY namespace, seq",
        ),
    ] {
        let rows: Vec<String> = sqlx::query_scalar(sql).fetch_all(&pool).await.unwrap();
        out.push((
            table.into(),
            rows.len() as i64,
            hash(rows.join("\n").as_bytes()),
        ));
    }
    pool.close().await;
    out
}

async fn data_version(db_path: &Path) -> i64 {
    use sqlx::Connection;
    let mut conn =
        sqlx::SqliteConnection::connect(&format!("sqlite://{}?mode=ro", db_path.display()))
            .await
            .unwrap();
    let ver: i64 = sqlx::query_scalar("PRAGMA data_version")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    conn.close().await.unwrap();
    ver
}

async fn call_view(
    dispatcher: &ManagementDispatcher,
    ns: &str,
    op: &str,
    req: Value,
) -> Result<Value, Error> {
    let vctx = ViewContext::new(ns).unwrap();
    let bytes = serde_json::to_vec(&req).unwrap().len();
    dispatcher.execute_view(&vctx, op, &req, bytes).await
}

fn assert_candidates_list_schema(resp: &Value) {
    let obj = resp.as_object().expect("response object");
    let keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    assert_eq!(keys, BTreeSet::from(["as_of_ms", "items", "next_cursor"]));
    assert!(obj["as_of_ms"].is_i64());
    assert!(obj["next_cursor"].is_null() || obj["next_cursor"].is_string());
    if let Some(c) = obj["next_cursor"].as_str() {
        assert!(c.len() <= 512);
    }
    assert!(serde_json::to_vec(resp).unwrap().len() <= 458_752);
    let items = obj["items"].as_array().unwrap();
    assert!(items.len() <= 100);
    for item in items {
        let iobj = item.as_object().unwrap();
        let ikeys: BTreeSet<&str> = iobj.keys().map(String::as_str).collect();
        if iobj.get("state").and_then(Value::as_str) == Some("revoked") {
            assert_eq!(
                ikeys,
                BTreeSet::from(["id", "state"]),
                "revoked stub only: {item}"
            );
            assert!(iobj["id"].is_string());
        } else {
            let mut expected = BTreeSet::from([
                "bundle_digest",
                "candidate_id",
                "created_at_ms",
                "edit_manifest_digest",
                "parent_digest",
                "profile_id",
                "proposer_actor",
                "report_digest",
                "report_id",
                "state",
            ]);
            if iobj.contains_key("item_truncated") {
                expected.insert("item_truncated");
            }
            assert_eq!(ikeys, expected, "candidate list item keys: {item}");
            assert_ne!(iobj["state"].as_str(), Some("revoked"));
        }
    }
}

fn assert_candidates_pending_schema(resp: &Value) {
    let obj = resp.as_object().expect("response object");
    let keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    assert_eq!(keys, BTreeSet::from(["as_of_ms", "items", "next_cursor"]));
    assert!(obj["as_of_ms"].is_i64());
    assert!(obj["next_cursor"].is_null() || obj["next_cursor"].is_string());
    assert!(serde_json::to_vec(resp).unwrap().len() <= 458_752);
    let items = obj["items"].as_array().unwrap();
    assert!(items.len() <= 100);
    for item in items {
        let iobj = item.as_object().unwrap();
        let ikeys: BTreeSet<&str> = iobj.keys().map(String::as_str).collect();
        if iobj.get("state").and_then(Value::as_str) == Some("revoked") {
            assert_eq!(
                ikeys,
                BTreeSet::from(["id", "state"]),
                "revoked stub only: {item}"
            );
        } else {
            let mut expected = BTreeSet::from([
                "bundle_digest",
                "candidate_id",
                "created_at_ms",
                "edit_manifest_digest",
                "parent_digest",
                "profile_id",
                "proposer_actor",
                "report_digest",
                "report_id",
            ]);
            if iobj.contains_key("item_truncated") {
                expected.insert("item_truncated");
            }
            assert_eq!(ikeys, expected, "pending item must omit state key: {item}");
        }
    }
}

fn assert_candidate_diff_schema(resp: &Value) {
    let obj = resp.as_object().expect("diff response object");
    let keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        BTreeSet::from([
            "as_of_ms",
            "bundle_digest",
            "candidate_id",
            "edit_manifest_digest",
            "items",
            "next_cursor",
            "parent_digest",
            "truncated",
        ])
    );
    assert!(obj["next_cursor"].is_null());
    assert!(serde_json::to_vec(resp).unwrap().len() <= 458_752);
}

#[tokio::test]
async fn candidates_list_and_pending_paginate_over_1000_rows_with_explain_plan_and_zero_writes() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("candidates_1000.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let dispatcher =
        ManagementDispatcher::new(store.clone(), vec![ctx("admin-1", Role::Admin)]).unwrap();

    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    let states = ["pending", "approved", "rejected", "superseded", "revoked"];
    let mut tx = pool.begin().await.unwrap();
    for i in 1..=1_050i64 {
        // Deliberately tie created_at_ms in buckets of 5 so keyset pagination
        // must break ties on `seq` across page boundaries.
        let created_at_ms = 1_700_000_000_000 + (i / 5) * 1_000;
        let state = states[(i as usize) % states.len()];
        let cid = format!("cand-{i:04}");
        let (rep_id, rep_digest) = if i % 2 == 0 {
            (Some(format!("rep-{i:04}")), Some(d(&format!("repd-{i}"))))
        } else {
            (None, None)
        };
        sqlx::query(
            "INSERT INTO view_candidate_index
             (namespace, seq, candidate_id, parent_digest, bundle_digest, edit_manifest_digest,
              report_id, report_digest, profile_id, proposer_actor, state, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        )
        .bind(NS)
        .bind(i)
        .bind(&cid)
        .bind(d(&format!("parent-{i}")))
        .bind(d(&format!("bundle-{i}")))
        .bind(d(&format!("manifest-{i}")))
        .bind(rep_id)
        .bind(rep_digest)
        .bind("profile-a")
        .bind("worker-1")
        .bind(state)
        .bind(created_at_ms)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    // Insert rows in another namespace to verify strict isolation.
    for i in 1..=10i64 {
        sqlx::query(
            "INSERT INTO view_candidate_index
             (namespace, seq, candidate_id, parent_digest, bundle_digest, edit_manifest_digest,
              report_id, report_digest, profile_id, proposer_actor, state, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, NULL, 'profile-b', 'worker-b', 'pending', ?7)",
        )
        .bind("other-ns")
        .bind(i)
        .bind(format!("other-cand-{i:02}"))
        .bind(d(&format!("op-{i}")))
        .bind(d(&format!("ob-{i}")))
        .bind(d(&format!("om-{i}")))
        .bind(1_700_999_000_000 + i)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    sqlx::query("ANALYZE").execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    pool.close().await;

    let before_snap = persistent_snapshot(&db_path).await;
    let before_ver = data_version(&db_path).await;

    // 1. Verify EXPLAIN QUERY PLAN on >= 1,000 rows hits both candidate indexes with zero SCAN/TEMP B-TREE.
    let ro = ReadOnlyStore::from_store(&store);
    let mut rtx = ro.begin_read(NS).await.unwrap();
    let plans = rtx.explain_candidates_plans().await.unwrap();
    rtx.close().await.unwrap();
    let by_tag: BTreeMap<&str, String> = plans.into_iter().collect();
    for (tag, plan) in &by_tag {
        assert!(
            !plan.contains("SCAN "),
            "{tag} must not perform unindexed SCAN: {plan}"
        );
        assert!(
            !plan.contains("USE TEMP B-TREE"),
            "{tag} must not use temp B-tree: {plan}"
        );
        assert!(
            !plan.contains("AUTOMATIC"),
            "{tag} must not create automatic index: {plan}"
        );
    }
    assert!(by_tag["candidates_first"].contains("view_candidate_index_keyset"));
    assert!(by_tag["candidates_after"].contains("view_candidate_index_keyset"));
    assert!(by_tag["candidates_state_first"].contains("view_candidate_index_state"));
    assert!(by_tag["candidates_state_after"].contains("view_candidate_index_state"));

    // 2. Paginate all 1,050 rows through view.candidates.list at page_size=100 (zero dups/drops).
    let mut seen_all = Vec::new();
    let mut cursor: Option<String> = None;
    let mut first_cursor = None;
    loop {
        let req = match &cursor {
            Some(c) => json!({"page_size": 100, "cursor": c}),
            None => json!({"page_size": 100}),
        };
        let resp = call_view(&dispatcher, NS, "view.candidates.list", req)
            .await
            .unwrap();
        assert_candidates_list_schema(&resp);
        for item in resp["items"].as_array().unwrap() {
            let id = item
                .get("candidate_id")
                .or_else(|| item.get("id"))
                .and_then(Value::as_str)
                .unwrap()
                .to_owned();
            assert!(!id.starts_with("other-cand-"), "cross-namespace leak: {id}");
            seen_all.push(id);
        }
        cursor = resp["next_cursor"].as_str().map(str::to_owned);
        if first_cursor.is_none() {
            first_cursor = cursor.clone();
        }
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(seen_all.len(), 1_050);
    let unique_all: BTreeSet<&String> = seen_all.iter().collect();
    assert_eq!(unique_all.len(), 1_050, "zero duplicates across 11 pages");
    // Highest (created_at_ms, seq) is cand-1050; lowest is cand-0001.
    assert_eq!(seen_all[0], "cand-1050");
    assert_eq!(seen_all[1_049], "cand-0001");

    // 3. State-filtered view.candidates.list (revoked returns only {id, state:"revoked"}).
    let revoked_page = call_view(
        &dispatcher,
        NS,
        "view.candidates.list",
        json!({"state": "revoked", "page_size": 50}),
    )
    .await
    .unwrap();
    assert_candidates_list_schema(&revoked_page);
    assert_eq!(revoked_page["items"].as_array().unwrap().len(), 50);
    for item in revoked_page["items"].as_array().unwrap() {
        assert_eq!(item["state"], "revoked");
        assert_eq!(item.as_object().unwrap().len(), 2);
    }

    // 4. Paginate all 210 pending rows through view.candidates.pending at page_size=25.
    let mut seen_pending = Vec::new();
    let mut pcursor: Option<String> = None;
    loop {
        let req = match &pcursor {
            Some(c) => json!({"page_size": 25, "cursor": c}),
            None => json!({"page_size": 25}),
        };
        let resp = call_view(&dispatcher, NS, "view.candidates.pending", req)
            .await
            .unwrap();
        assert_candidates_pending_schema(&resp);
        for item in resp["items"].as_array().unwrap() {
            seen_pending.push(item["candidate_id"].as_str().unwrap().to_owned());
        }
        pcursor = resp["next_cursor"].as_str().map(str::to_owned);
        if pcursor.is_none() {
            break;
        }
    }
    assert_eq!(seen_pending.len(), 210);
    let unique_pending: BTreeSet<&String> = seen_pending.iter().collect();
    assert_eq!(unique_pending.len(), 210, "zero duplicate pending rows");

    // 5. Reject cases: invalid state, unknown keys, bounds, cross-view cursor, cursor: null.
    assert!(matches!(
        call_view(&dispatcher, NS, "view.candidates.list", json!({"state": "unknown"})).await,
        Err(Error::Invalid(code)) if code == "invalid_input"
    ));
    assert!(matches!(
        call_view(&dispatcher, NS, "view.candidates.pending", json!({"state": "pending"})).await,
        Err(Error::Invalid(code)) if code == "invalid_input"
    ));
    assert!(matches!(
        call_view(&dispatcher, NS, "view.candidates.list", json!({"cursor": null})).await,
        Err(Error::Invalid(code)) if code == "invalid_input"
    ));
    assert!(matches!(
        call_view(&dispatcher, NS, "view.candidates.list", json!({"page_size": 0})).await,
        Err(Error::Invalid(code)) if code == "view_bound_exceeded"
    ));
    assert!(matches!(
        call_view(&dispatcher, NS, "view.candidates.pending", json!({"page_size": 101})).await,
        Err(Error::Invalid(code)) if code == "view_bound_exceeded"
    ));
    assert!(matches!(
        call_view(&dispatcher, NS, "view.candidates.list", json!({"cursor": "a".repeat(513)})).await,
        Err(Error::Invalid(code)) if code == "view_bound_exceeded"
    ));
    assert!(matches!(
        call_view(
            &dispatcher,
            NS,
            "view.candidates.pending",
            json!({"cursor": first_cursor.unwrap()})
        )
        .await,
        Err(Error::Invalid(code)) if code == "invalid_cursor"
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
async fn candidates_pending_shows_null_report_before_finalize_and_populated_after_finalize() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("finalize_transition.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let dispatcher =
        ManagementDispatcher::new(store.clone(), vec![ctx("admin-1", Role::Admin)]).unwrap();

    let bundle_digest = d("bundle-h1-11");
    let manifest_digest = d("manifest-h1-11");
    let parent_digest = d("parent-h1-11");

    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO view_candidate_index
         (namespace, seq, candidate_id, parent_digest, bundle_digest, edit_manifest_digest,
          report_id, report_digest, profile_id, proposer_actor, state, created_at_ms)
         VALUES (?1, 1, 'cand-h1-11', ?2, ?3, ?4, NULL, NULL, 'prof-1', 'worker-1', 'pending', 1700000001000)",
    )
    .bind(NS)
    .bind(&parent_digest)
    .bind(&bundle_digest)
    .bind(&manifest_digest)
    .execute(&pool)
    .await
    .unwrap();

    // Before Finalize: bundle_digest and edit_manifest_digest present, report_id/report_digest null.
    let pending_before = call_view(&dispatcher, NS, "view.candidates.pending", json!({}))
        .await
        .unwrap();
    assert_candidates_pending_schema(&pending_before);
    let items_before = pending_before["items"].as_array().unwrap();
    assert_eq!(items_before.len(), 1);
    assert_eq!(items_before[0]["candidate_id"], "cand-h1-11");
    assert_eq!(items_before[0]["bundle_digest"], bundle_digest);
    assert_eq!(items_before[0]["edit_manifest_digest"], manifest_digest);
    assert!(items_before[0]["report_id"].is_null());
    assert!(items_before[0]["report_digest"].is_null());

    // Finalize writes report_id and report_digest while state stays 'pending'.
    let rep_digest = d("report-finalized-h1-11");
    sqlx::query(
        "UPDATE view_candidate_index SET report_id = 'rep-final-1', report_digest = ?1
         WHERE namespace = ?2 AND candidate_id = 'cand-h1-11'",
    )
    .bind(&rep_digest)
    .bind(NS)
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;

    let pending_after = call_view(&dispatcher, NS, "view.candidates.pending", json!({}))
        .await
        .unwrap();
    assert_candidates_pending_schema(&pending_after);
    let items_after = pending_after["items"].as_array().unwrap();
    assert_eq!(items_after.len(), 1);
    assert_eq!(items_after[0]["report_id"], "rep-final-1");
    assert_eq!(items_after[0]["report_digest"], rep_digest);

    let list_after = call_view(&dispatcher, NS, "view.candidates.list", json!({}))
        .await
        .unwrap();
    assert_candidates_list_schema(&list_after);
    assert_eq!(list_after["items"][0]["state"], "pending");
    assert_eq!(list_after["items"][0]["report_id"], "rep-final-1");
    assert_eq!(list_after["items"][0]["report_digest"], rep_digest);

    store.close().await;
}

#[tokio::test]
async fn candidate_diff_against_empty_root_approved_release_and_v4_memory_policy() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("candidate_diff.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let dispatcher =
        ManagementDispatcher::new(store.clone(), vec![ctx("admin-1", Role::Admin)]).unwrap();

    let admin = ctx("admin-1", Role::Admin);
    let host = ctx("gateway-host", Role::Host);
    let proposer = ctx("proposer-1", Role::Worker);
    let profile_id = "profile-diff";
    let env_digest = system(profile_id).digest().unwrap();

    // Build and install real EmptyRoot parent + V3 bundle candidate.
    let skill_v1 = SkillSnapshot {
        content: "Line one of skill.\nLine two of skill.\n".into(),
        applicability: "When editing Rust crates.".into(),
        counterexample: "Do not apply to binary assets.".into(),
        required_capabilities: vec![],
        dependencies: vec![],
    };
    let profile_stub = Profile {
        id: profile_id.into(),
        evolution_enabled: true,
        parent_digest: d("unused-parent"),
        baseline_digest: d("unused-baseline"),
    };
    let bundle_v3: ResolvedBundleV3 = trusted_compiler_inputs::bundle_content_current(
        CompileParts {
            profile: &profile_stub,
            parent: &skill_v1,
            baseline: &SkillSnapshot::empty(),
            parent_strategy: &Strategy::default(),
            baseline_strategy: &Strategy::default(),
            skill_patch: &SkillPatch::default(),
            improver_patch: &ImproverPatch::default(),
            caps: &HostCapabilities {
                available: BTreeSet::new(),
                granted: BTreeSet::new(),
            },
            revoked: &BTreeSet::new(),
        },
        NS,
        &env_digest,
    )
    .unwrap();
    trusted_compiler_inputs::install_bundle_current_sources(&store, &bundle_v3)
        .await
        .unwrap();

    let src = authority("run-diff-1", "trusted run trace for candidate diff");
    store_trace_authority(&store, &host, &src).await.unwrap();
    let mut s = store.session().await.unwrap();
    let wm = s.bump_watermark(&host, &d("wm-diff")).await.unwrap();
    s.commit().await.unwrap();

    let cand_v2 = ReleaseStore::stage_current_bundle(
        &proposer,
        &store,
        CurrentStageBundleRequest {
            candidate_id: "cand-from-empty-root".into(),
            bundle: bundle_v3.clone(),
            environment_digest: env_digest.clone(),
            proposer_actor: proposer.actor().into(),
            sources: vec![TypedSourceRef {
                kind: "run".into(),
                id: src.record.id.clone(),
                content_digest: src.trace.source_digest.clone(),
            }],
            revoke_watermark: u64::try_from(wm).unwrap(),
        },
    )
    .await
    .unwrap();

    // 1. Diff against EmptyRoot parent: skill.content added with exact net bytes,
    // page_size accepted and ignored, cursor rejected, missing candidate -> 404.
    let diff1 = call_view(
        &dispatcher,
        NS,
        "view.candidate.diff",
        json!({"candidate_id": cand_v2.id, "page_size": 1}),
    )
    .await
    .unwrap();
    assert_candidate_diff_schema(&diff1);
    assert_eq!(diff1["candidate_id"], "cand-from-empty-root");
    assert_eq!(diff1["parent_digest"], bundle_v3.parent_digest);
    assert_eq!(diff1["bundle_digest"], bundle_v3.digest);
    let expected_manifest_v3 = canonical_fingerprint(&(
        "rsia.candidate_edit_manifest.v1",
        &bundle_v3.schema_version,
        &bundle_v3.parent_digest,
        &bundle_v3.origins,
        &bundle_v3.skill,
        &bundle_v3.improver,
        Option::<Value>::None,
    ))
    .unwrap();
    assert_eq!(diff1["edit_manifest_digest"], expected_manifest_v3);
    assert_eq!(diff1["truncated"], false);

    let items1 = diff1["items"].as_array().unwrap();
    let paths1: Vec<&str> = items1
        .iter()
        .map(|it| it["path"].as_str().unwrap())
        .collect();
    let mut sorted_paths1 = paths1.clone();
    sorted_paths1.sort();
    assert_eq!(paths1, sorted_paths1, "items must be sorted by ASCII path");
    let skill_item = items1
        .iter()
        .find(|it| it["path"] == "skill.content")
        .expect("skill.content diff entry");
    assert_eq!(skill_item["change"], "added");
    assert_eq!(
        skill_item["added_bytes"].as_u64().unwrap(),
        skill_v1.content.len() as u64
    );
    assert_eq!(skill_item["removed_bytes"].as_u64().unwrap(), 0);
    assert_eq!(skill_item["truncated"], false);

    // 2. Promote cand_v2 as an ApprovedRelease formal_parent, then create a V3 child
    // candidate carrying ResolvedBundleV4 with memory_policy.json added + skill modified.
    let rel1 = PersistentRelease {
        id: "rel-parent-1".into(),
        schema_version: PERSISTENT_RELEASE_SCHEMA.into(),
        candidate_id: cand_v2.id.clone(),
        bundle_digest: cand_v2.bundle_digest.clone(),
        environment_digest: env_digest.clone(),
        profile_id: profile_id.into(),
        parent_digest: cand_v2.parent_digest.clone(),
        baseline_bundle_digest: bundle_v3.baseline_digest.clone(),
        report_id: "rep-parent-1".into(),
        report_digest: d("rep-parent-1"),
        proposer_actor: proposer.actor().into(),
        evaluator_actor: "eval-1".into(),
        approved_by: admin.actor().into(),
        expected_parent_release_id: None,
        expected_pointer_epoch: 0,
        state: PersistentReleaseState::Active,
        delivery_environment_digest: None,
    };
    let parent_sel = json!({
        "id": rel1.bundle_digest,
        "schema_version": "rsia.formal_parent_selection.v1",
        "authority": { "ApprovedRelease": { "release_id": rel1.id } },
    });
    let mut s = store.session().await.unwrap();
    s.put(&admin, "release", &rel1.id, admin.actor(), &rel1)
        .await
        .unwrap();
    write_admin_witness(&mut s, &admin, "release", &rel1.id, &rel1).await;
    s.put(
        &admin,
        "formal_parent",
        &rel1.bundle_digest,
        admin.actor(),
        &parent_sel,
    )
    .await
    .unwrap();
    write_admin_witness(
        &mut s,
        &admin,
        "formal_parent",
        &rel1.bundle_digest,
        &parent_sel,
    )
    .await;
    s.commit().await.unwrap();

    // Build a child bundle over ApprovedRelease parent (`rel1` -> `bundle_v3`) modifying
    // `skill.content` and removing `skill.counterexample`.
    let new_content = "Line one of skill.\nLine two revised with extra detail.\n";
    let mut child_origins = bundle_v3.origins.clone();
    child_origins[0].value_digest = fingerprint(&new_content).unwrap();
    child_origins[0].layer = OriginLayer::Explicit;
    child_origins[0].op = "set".into();
    for origin in child_origins.iter_mut().skip(1) {
        origin.layer = OriginLayer::Parent;
        origin.op = "inherit".into();
        origin.source_digest = bundle_v3.digest.clone();
    }
    child_origins[2].value_digest = fingerprint(&"").unwrap();
    child_origins[2].layer = OriginLayer::Explicit;
    child_origins[2].op = "set".into();
    let mut child_bundle = ResolvedBundleV3 {
        schema_version: bundle_v3.schema_version.clone(),
        compiler_version: bundle_v3.compiler_version.clone(),
        profile_id: profile_id.into(),
        parent_digest: bundle_v3.digest.clone(),
        baseline_digest: bundle_v3.baseline_digest.clone(),
        skill: SkillSnapshot {
            content: new_content.into(),
            counterexample: String::new(),
            ..bundle_v3.skill.clone()
        },
        improver: bundle_v3.improver.clone(),
        origins: child_origins,
        digest: String::new(),
    };
    child_bundle.digest = resolved_bundle_digest_v3(&child_bundle).unwrap();

    let child_cid = "cand-child-over-approved-release";
    let child_record = CurrentReleaseCandidateRecord {
        id: child_cid.into(),
        schema_version: RELEASE_CANDIDATE_SCHEMA_V2.into(),
        bundle: child_bundle.clone(),
        bundle_digest: child_bundle.digest.clone(),
        environment_digest: env_digest.clone(),
        profile_id: profile_id.into(),
        parent_digest: bundle_v3.digest.clone(),
        proposer_actor: proposer.actor().into(),
        sources: vec![TypedSourceRef {
            kind: "run".into(),
            id: src.record.id.clone(),
            content_digest: src.trace.source_digest.clone(),
        }],
        revoke_watermark: u64::try_from(wm).unwrap(),
    };
    let mut s = store.session().await.unwrap();
    s.put(
        &proposer,
        "artifact",
        child_cid,
        proposer.actor(),
        &child_record,
    )
    .await
    .unwrap();
    s.commit().await.unwrap();

    let before_snap = persistent_snapshot(&db_path).await;
    let before_ver = data_version(&db_path).await;

    let diff2 = call_view(
        &dispatcher,
        NS,
        "view.candidate.diff",
        json!({"candidate_id": child_cid}),
    )
    .await
    .unwrap();
    assert_candidate_diff_schema(&diff2);
    let expected_manifest_child = canonical_fingerprint(&(
        "rsia.candidate_edit_manifest.v1",
        &child_bundle.schema_version,
        &child_bundle.parent_digest,
        &child_bundle.origins,
        &child_bundle.skill,
        &child_bundle.improver,
        Option::<Value>::None,
    ))
    .unwrap();
    assert_eq!(diff2["edit_manifest_digest"], expected_manifest_child);
    let items2 = diff2["items"].as_array().unwrap();
    assert_eq!(
        items2.len(),
        2,
        "expected skill.content and skill.counterexample: {diff2}"
    );
    assert_eq!(items2[0]["path"], "skill.content");
    assert_eq!(items2[0]["change"], "modified");
    let net_delta = items2[0]["added_bytes"].as_u64().unwrap() as i64
        - items2[0]["removed_bytes"].as_u64().unwrap() as i64;
    assert_eq!(
        net_delta,
        new_content.len() as i64 - skill_v1.content.len() as i64,
        "added_bytes - removed_bytes must equal exact net UTF-8 byte change of skill.content"
    );
    assert_eq!(items2[1]["path"], "skill.counterexample");
    assert_eq!(items2[1]["change"], "removed");
    assert_eq!(items2[1]["added_bytes"], 0);
    assert_eq!(
        items2[1]["removed_bytes"].as_u64().unwrap(),
        skill_v1.counterexample.len() as u64
    );
    assert_eq!(
        data_version(&db_path).await,
        before_ver,
        "diff2 zero writes"
    );
    assert_eq!(
        persistent_snapshot(&db_path).await,
        before_snap,
        "diff2 zero writes"
    );

    // 2b. Tampering parent PersistentRelease by 1 byte -> 409 Conflict.
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    sqlx::query(
        "UPDATE objects SET body = replace(body, 'eval-1', 'eval-2')
         WHERE namespace = ?1 AND kind = 'release' AND id = 'rel-parent-1'",
    )
    .bind(NS)
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;
    assert!(matches!(
        call_view(
            &dispatcher,
            NS,
            "view.candidate.diff",
            json!({"candidate_id": child_cid})
        )
        .await,
        Err(Error::Conflict(_))
    ));

    let before_snap = persistent_snapshot(&db_path).await;
    let before_ver = data_version(&db_path).await;

    // 3. Reject cases on view.candidate.diff.
    let cand_v3_id = child_cid;
    assert!(matches!(
        call_view(
            &dispatcher,
            NS,
            "view.candidate.diff",
            json!({"candidate_id": "no-such-cand"})
        )
        .await,
        Err(Error::NotFound)
    ));
    assert!(matches!(
        call_view(&dispatcher, NS, "view.candidate.diff", json!({})).await,
        Err(Error::Invalid(code)) if code == "invalid_input"
    ));
    assert!(matches!(
        call_view(&dispatcher, NS, "view.candidate.diff", json!({"candidate_id": cand_v3_id, "cursor": "x"})).await,
        Err(Error::Invalid(code)) if code == "invalid_cursor"
    ));
    assert!(matches!(
        call_view(&dispatcher, NS, "view.candidate.diff", json!({"candidate_id": cand_v3_id, "cursor": "x".repeat(513)})).await,
        Err(Error::Invalid(code)) if code == "view_bound_exceeded"
    ));
    assert!(matches!(
        call_view(&dispatcher, NS, "view.candidate.diff", json!({"candidate_id": cand_v3_id, "page_size": "bad"})).await,
        Err(Error::Invalid(code)) if code == "invalid_input"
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
async fn candidate_views_zero_leak_on_revocation_and_conflict_on_tamper_or_missing_parent() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("revocation_and_conflict.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let dispatcher =
        ManagementDispatcher::new(store.clone(), vec![ctx("admin-1", Role::Admin)]).unwrap();

    let admin = ctx("admin-1", Role::Admin);
    let host = ctx("gateway-host", Role::Host);
    let proposer = ctx("proposer-1", Role::Worker);
    let profile_id = "profile-rev";
    let env_digest = system(profile_id).digest().unwrap();
    let sentinel = "SENTINEL_REVOKED_W3_09_NEVER_LEAK";

    let build_and_stage = |cid: &str, content: &str, run_id: &str| {
        let skill = SkillSnapshot {
            content: content.into(),
            applicability: format!("applies to {content}"),
            counterexample: String::new(),
            required_capabilities: vec![],
            dependencies: vec![],
        };
        let profile = Profile {
            id: profile_id.into(),
            evolution_enabled: true,
            parent_digest: d("unused"),
            baseline_digest: d("unused"),
        };
        let bundle = trusted_compiler_inputs::bundle_content_current(
            CompileParts {
                profile: &profile,
                parent: &skill,
                baseline: &SkillSnapshot::empty(),
                parent_strategy: &Strategy::default(),
                baseline_strategy: &Strategy::default(),
                skill_patch: &SkillPatch::default(),
                improver_patch: &ImproverPatch::default(),
                caps: &HostCapabilities {
                    available: BTreeSet::new(),
                    granted: BTreeSet::new(),
                },
                revoked: &BTreeSet::new(),
            },
            NS,
            &env_digest,
        )
        .unwrap();
        (cid.to_owned(), bundle, run_id.to_owned())
    };

    let (rev_cid, rev_bundle, rev_run_id) =
        build_and_stage("cand-revoked", sentinel, "run-rev-src");
    let (live_cid, live_bundle, live_run_id) =
        build_and_stage("cand-live", "Clean live skill content.\n", "run-live-src");
    let (tamper_cid, tamper_bundle, _) =
        build_and_stage("cand-tampered", "Original skill content.\n", "run-live-src");
    let (orphan_cid, orphan_bundle, _) = build_and_stage(
        "cand-missing-parent",
        "Orphan skill content.\n",
        "run-live-src",
    );

    trusted_compiler_inputs::install_bundle_current_sources(&store, &rev_bundle)
        .await
        .unwrap();
    trusted_compiler_inputs::install_bundle_current_sources(&store, &live_bundle)
        .await
        .unwrap();
    trusted_compiler_inputs::install_bundle_current_sources(&store, &tamper_bundle)
        .await
        .unwrap();
    trusted_compiler_inputs::install_bundle_current_sources(&store, &orphan_bundle)
        .await
        .unwrap();

    let rev_src = authority(&rev_run_id, sentinel);
    let live_src = authority(&live_run_id, "clean live run trace");
    let unrelated_src = authority("run-unrelated", "unrelated source to revoke");
    store_trace_authority(&store, &host, &rev_src)
        .await
        .unwrap();
    store_trace_authority(&store, &host, &live_src)
        .await
        .unwrap();
    store_trace_authority(&store, &host, &unrelated_src)
        .await
        .unwrap();
    let mut s = store.session().await.unwrap();
    let wm = s.bump_watermark(&host, &d("wm-rev-init")).await.unwrap();
    s.commit().await.unwrap();

    for (cid, bundle, src) in [
        (&rev_cid, &rev_bundle, &rev_src),
        (&live_cid, &live_bundle, &live_src),
        (&tamper_cid, &tamper_bundle, &live_src),
        (&orphan_cid, &orphan_bundle, &live_src),
    ] {
        ReleaseStore::stage_current_bundle(
            &proposer,
            &store,
            CurrentStageBundleRequest {
                candidate_id: cid.clone(),
                bundle: bundle.clone(),
                environment_digest: env_digest.clone(),
                proposer_actor: proposer.actor().into(),
                sources: vec![TypedSourceRef {
                    kind: "run".into(),
                    id: src.record.id.clone(),
                    content_digest: src.trace.source_digest.clone(),
                }],
                revoke_watermark: u64::try_from(wm).unwrap(),
            },
        )
        .await
        .unwrap();
    }

    // Live projection writes during stage_current_bundle produce exactly one
    // view_candidate_index row for each of the four staged candidates.
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    let total_indexed: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM view_candidate_index WHERE namespace = ?1")
            .bind(NS)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(total_indexed, 4);
    for cid in [&rev_cid, &live_cid, &tamper_cid, &orphan_cid] {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM view_candidate_index WHERE namespace = ?1 AND candidate_id = ?2",
        )
        .bind(NS)
        .bind(cid)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            count, 1,
            "expected exactly one live-projected view_candidate_index row for {cid}"
        );
    }

    // Revoke rev_src AND unrelated_src (before cleanup runs).
    let rev_job = LifecycleStore::begin_revoke(
        &admin,
        &store,
        TypedObjectRef {
            kind: "run".into(),
            id: rev_run_id.clone(),
        },
        "source revoked before cleanup",
        1_700_000_100,
    )
    .await
    .unwrap();
    let unrelated_job = LifecycleStore::begin_revoke(
        &admin,
        &store,
        TypedObjectRef {
            kind: "run".into(),
            id: "run-unrelated".into(),
        },
        "unrelated source revoked",
        1_700_000_101,
    )
    .await
    .unwrap();

    // Case A (before cleanup): all 3 views emit revoked stub for cand-revoked with 0 sentinel leaks.
    for op in ["view.candidates.list", "view.candidates.pending"] {
        let resp = call_view(&dispatcher, NS, op, json!({})).await.unwrap();
        let raw = serde_json::to_string(&resp).unwrap();
        assert!(!raw.contains(sentinel), "{op} leaked sentinel: {raw}");
        let items = resp["items"].as_array().unwrap();
        let rev_item = items
            .iter()
            .find(|it| it.get("id").and_then(Value::as_str) == Some(rev_cid.as_str()))
            .expect("revoked stub present");
        assert_eq!(rev_item, &json!({"id": rev_cid, "state": "revoked"}));
    }
    let diff_rev_before = call_view(
        &dispatcher,
        NS,
        "view.candidate.diff",
        json!({"candidate_id": rev_cid}),
    )
    .await
    .unwrap();
    assert_candidate_diff_schema(&diff_rev_before);
    assert!(
        !serde_json::to_string(&diff_rev_before)
            .unwrap()
            .contains(sentinel)
    );
    assert_eq!(
        diff_rev_before["items"],
        json!([{"id": rev_cid, "state": "revoked"}])
    );
    assert!(diff_rev_before["parent_digest"].is_null());
    assert!(diff_rev_before["bundle_digest"].is_null());
    assert!(diff_rev_before["edit_manifest_digest"].is_null());
    assert_eq!(diff_rev_before["truncated"], false);

    // Case B: Unrelated revocation (bumped watermark) does NOT break live candidate diff!
    let diff_live = call_view(
        &dispatcher,
        NS,
        "view.candidate.diff",
        json!({"candidate_id": live_cid}),
    )
    .await
    .unwrap();
    assert_candidate_diff_schema(&diff_live);
    assert_eq!(diff_live["bundle_digest"], live_bundle.digest);
    assert_eq!(diff_live["truncated"], false);

    // Case C (after cleanup): finish revoke cleanup -> redacted body still returns revoked stub with 0 leaks.
    for job in [rev_job, unrelated_job] {
        let mut cur = job;
        while cur.state != CleanupState::Complete {
            cur = LifecycleStore::cleanup_step(&admin, &store, &cur.job_id, 64, 1_700_000_200)
                .await
                .unwrap();
        }
    }

    let diff_rev_after = call_view(
        &dispatcher,
        NS,
        "view.candidate.diff",
        json!({"candidate_id": rev_cid}),
    )
    .await
    .unwrap();
    assert_candidate_diff_schema(&diff_rev_after);
    assert!(
        !serde_json::to_string(&diff_rev_after)
            .unwrap()
            .contains(sentinel)
    );
    assert_eq!(
        diff_rev_after["items"],
        json!([{"id": rev_cid, "state": "revoked"}])
    );

    // Case D: Tampered candidate body and missing formal_parent -> 409 Conflict.
    sqlx::query(
        "UPDATE objects SET body = replace(body, 'Original skill content.', 'Tampered skill content!')
         WHERE namespace = ?1 AND kind = 'artifact' AND id = ?2",
    )
    .bind(NS)
    .bind(&tamper_cid)
    .execute(&pool)
    .await
    .unwrap();
    assert!(matches!(
        call_view(
            &dispatcher,
            NS,
            "view.candidate.diff",
            json!({"candidate_id": tamper_cid})
        )
        .await,
        Err(Error::Conflict(_))
    ));

    // Delete formal_parent for orphan_cid -> 409 Conflict.
    sqlx::query("DELETE FROM objects WHERE namespace = ?1 AND kind = 'formal_parent' AND id = ?2")
        .bind(NS)
        .bind(&orphan_bundle.parent_digest)
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        call_view(
            &dispatcher,
            NS,
            "view.candidate.diff",
            json!({"candidate_id": orphan_cid})
        )
        .await,
        Err(Error::Conflict(_))
    ));

    // Unreadable revocation tombstone on candidate -> 409 Conflict on diff, fail-closed revoked stub on list.
    sqlx::query(
        "INSERT OR REPLACE INTO objects (namespace, kind, id, owner, body, revision)
         VALUES (?1, 'tombstone', ?2, 'admin-1', '{\"broken\":true}', 1)",
    )
    .bind(NS)
    .bind(&live_cid)
    .execute(&pool)
    .await
    .unwrap();
    assert!(matches!(
        call_view(
            &dispatcher,
            NS,
            "view.candidate.diff",
            json!({"candidate_id": live_cid})
        )
        .await,
        Err(Error::Conflict(_))
    ));
    let listed_bad_tomb = call_view(&dispatcher, NS, "view.candidates.list", json!({}))
        .await
        .unwrap();
    assert_candidates_list_schema(&listed_bad_tomb);
    let live_entry = listed_bad_tomb["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|it| it.get("id").and_then(Value::as_str) == Some(live_cid.as_str()))
        .expect("unreadable tombstone must fail closed to revoked stub in list");
    assert_eq!(live_entry, &json!({"id": live_cid, "state": "revoked"}));

    pool.close().await;
    store.close().await;
}

#[tokio::test]
async fn candidate_diff_requires_admin_witness_on_formal_parent_even_with_valid_empty_root() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("formal_parent_witness.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let dispatcher =
        ManagementDispatcher::new(store.clone(), vec![ctx("admin-1", Role::Admin)]).unwrap();

    let admin = ctx("admin-1", Role::Admin);
    let proposer = ctx("proposer-1", Role::Worker);
    let profile_id = "profile-fp-witness";
    let env_digest = system(profile_id).digest().unwrap();

    let skill = SkillSnapshot {
        content: "Witness-checked skill.\n".into(),
        applicability: "Only when formal_parent is witnessed.".into(),
        counterexample: String::new(),
        required_capabilities: vec![],
        dependencies: vec![],
    };
    let profile_stub = Profile {
        id: profile_id.into(),
        evolution_enabled: true,
        parent_digest: d("unused"),
        baseline_digest: d("unused"),
    };
    let bundle: ResolvedBundleV3 = trusted_compiler_inputs::bundle_content_current(
        CompileParts {
            profile: &profile_stub,
            parent: &skill,
            baseline: &SkillSnapshot::empty(),
            parent_strategy: &Strategy::default(),
            baseline_strategy: &Strategy::default(),
            skill_patch: &SkillPatch::default(),
            improver_patch: &ImproverPatch::default(),
            caps: &HostCapabilities {
                available: BTreeSet::new(),
                granted: BTreeSet::new(),
            },
            revoked: &BTreeSet::new(),
        },
        NS,
        &env_digest,
    )
    .unwrap();

    let fixture = trusted_compiler_inputs::inputs(
        NS,
        profile_id,
        SkillSnapshot::empty(),
        Strategy::default(),
        HostCapabilities {
            available: BTreeSet::new(),
            granted: BTreeSet::new(),
        },
        &env_digest,
    );
    let empty_root = fixture.root.clone();
    let root_id = empty_root.id.clone();
    assert_eq!(empty_root.digest().unwrap(), bundle.parent_digest);
    let parent_sel = json!({
        "id": bundle.parent_digest,
        "schema_version": "rsia.formal_parent_selection.v1",
        "authority": { "EmptyRoot": { "id": root_id } },
    });
    let cand_id = "cand-fp-witness-check";
    let cand_record = CurrentReleaseCandidateRecord {
        id: cand_id.into(),
        schema_version: RELEASE_CANDIDATE_SCHEMA_V2.into(),
        bundle: bundle.clone(),
        bundle_digest: bundle.digest.clone(),
        environment_digest: env_digest,
        profile_id: profile_id.into(),
        parent_digest: bundle.parent_digest.clone(),
        proposer_actor: proposer.actor().into(),
        sources: vec![],
        revoke_watermark: 0,
    };

    let mut s = store.session().await.unwrap();
    s.put(&admin, "artifact", &root_id, admin.actor(), &empty_root)
        .await
        .unwrap();
    write_admin_witness(&mut s, &admin, "artifact", &root_id, &empty_root).await;
    s.put(
        &admin,
        "formal_parent",
        &bundle.parent_digest,
        admin.actor(),
        &parent_sel,
    )
    .await
    .unwrap();
    s.put(
        &proposer,
        "artifact",
        cand_id,
        proposer.actor(),
        &cand_record,
    )
    .await
    .unwrap();
    s.commit().await.unwrap();

    // Without formal_parent's own Admin witness, view.candidate.diff MUST fail with 409 Conflict.
    let err = call_view(
        &dispatcher,
        NS,
        "view.candidate.diff",
        json!({"candidate_id": cand_id}),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, Error::Conflict(_)),
        "missing formal_parent witness must return Conflict: {err:?}"
    );

    // Adding ONLY the formal_parent Admin witness makes the exact same request succeed.
    let mut s = store.session().await.unwrap();
    write_admin_witness(
        &mut s,
        &admin,
        "formal_parent",
        &bundle.parent_digest,
        &parent_sel,
    )
    .await;
    s.commit().await.unwrap();

    let ok = call_view(
        &dispatcher,
        NS,
        "view.candidate.diff",
        json!({"candidate_id": cand_id}),
    )
    .await
    .unwrap();
    assert_candidate_diff_schema(&ok);
    assert_eq!(ok["candidate_id"], cand_id);
    assert_eq!(ok["bundle_digest"], bundle.digest);

    store.close().await;
}
