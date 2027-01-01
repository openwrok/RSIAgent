//! Integration tests for `view.releases.chain` (`plan2:AM-27`, `plan2:D-49`,
//! `plan2:D-69`, `plan2:D-75`, `plan2:D-121`, `plan2:H1-04`, `plan2:H1-05`,
//! `plan2:H1-06`, `plan2:H1-11`, `plan2:UV-37`, `plan2:UV-42`).

#[path = "support/trusted_compiler_inputs.rs"]
mod trusted_compiler_inputs;

use evo_core::contract::{
    CompileParts, HostCapabilities, ImproverPatch, Profile, ResolvedBundleV3, SkillPatch,
    SkillSnapshot, SystemSnapshot,
};
use evo_core::evidence::{ExecutionAttestation, Purpose, TaskOrigin};
use evo_core::optimization::{OptimizationTrace, TraceOutcome};
use evo_core::{Context, Error, Role, Strategy, canonical_fingerprint, fingerprint, hash};
use evo_engine::dispatch::{ManagementDispatcher, ViewContext};
use evo_engine::evidence::{StoredRunRecord, StoredTraceAuthority, store_trace_authority};
use evo_engine::formal_authority::content_digest;
use evo_engine::release_store::{
    CurrentStageBundleRequest, PERSISTENT_RELEASE_SCHEMA, PROFILE_POINTER_SCHEMA,
    PersistentProfilePointer, PersistentRelease, PersistentReleaseState, ReleaseStore,
    TypedSourceRef,
};
use evo_storage::lifecycle::{CleanupState, LifecycleStore, TypedObjectRef};
use evo_storage::views::ReadOnlyStore;
use evo_storage::{Store, sqlx};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const NS: &str = "releases-chain-ns";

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
    op: &str,
    req: Value,
) -> Result<Value, Error> {
    let vctx = ViewContext::new(NS).unwrap();
    let bytes = serde_json::to_vec(&req).unwrap().len();
    dispatcher.execute_view(&vctx, op, &req, bytes).await
}

fn assert_releases_chain_schema(resp: &Value) {
    let obj = resp.as_object().expect("response object");
    let keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    let expected = BTreeSet::from([
        "as_of_ms",
        "items",
        "memory_policy_enablement",
        "next_cursor",
        "pointer",
        "truncated",
        "uncertified",
    ]);
    assert_eq!(keys, expected, "exact frozen top-level keys: {resp}");
    assert!(obj["next_cursor"].is_null());
    assert!(obj["as_of_ms"].is_i64());
    assert!(obj["truncated"].is_boolean());
    assert!(obj["uncertified"].is_null() || obj["uncertified"].is_boolean());
    assert!(serde_json::to_vec(resp).unwrap().len() <= 458_752);

    let ptr = obj["pointer"].as_object().unwrap();
    let ptr_keys: BTreeSet<&str> = ptr.keys().map(String::as_str).collect();
    assert_eq!(ptr_keys, BTreeSet::from(["active_release_id", "epoch"]));

    let items = obj["items"].as_array().unwrap();
    assert!(items.len() <= 200);
    for item in items {
        let iobj = item.as_object().unwrap();
        let ikeys: BTreeSet<&str> = iobj.keys().map(String::as_str).collect();
        let state = iobj.get("state").and_then(Value::as_str).unwrap();
        if matches!(state, "revoked" | "unreadable") {
            assert_eq!(ikeys, BTreeSet::from(["id", "state"]), "stub only: {item}");
        } else {
            let mut want = BTreeSet::from([
                "activate_presence",
                "approval_presence",
                "approved_by",
                "baseline_bundle_digest",
                "bundle_digest",
                "canary_presence",
                "candidate_id",
                "edit_manifest_digest",
                "environment_digest",
                "evaluator_actor",
                "expected_parent_release_id",
                "expected_pointer_epoch",
                "id",
                "parent_digest",
                "profile_id",
                "proposer_actor",
                "report_digest",
                "report_id",
                "schema_version",
                "state",
            ]);
            if iobj.contains_key("delivery_environment_digest") {
                want.insert("delivery_environment_digest");
            }
            assert_eq!(ikeys, want, "full release item keys: {item}");
            for pfield in ["approval_presence", "canary_presence", "activate_presence"] {
                let pv = iobj[pfield].as_str().unwrap();
                assert!(matches!(pv, "enforced" | "unenforced"), "{pfield}={pv}");
            }
        }
    }
}

fn build_bundle(profile_id: &str, content: &str, env_digest: &str) -> ResolvedBundleV3 {
    let skill = SkillSnapshot {
        content: content.into(),
        applicability: format!("rule for {profile_id}"),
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
    trusted_compiler_inputs::bundle_content_current(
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
        env_digest,
    )
    .unwrap()
}

fn manifest_digest_v3(bundle: &ResolvedBundleV3) -> String {
    canonical_fingerprint(&(
        "rsia.candidate_edit_manifest.v1",
        &bundle.schema_version,
        &bundle.parent_digest,
        &bundle.origins,
        &bundle.skill,
        &bundle.improver,
        Option::<Value>::None,
    ))
    .unwrap()
}

#[tokio::test]
async fn releases_chain_walks_active_rollback_remaining_and_defaults_presence_and_uncertified() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("releases_chain.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let admin = ctx("admin-1", Role::Admin);
    let host = ctx("gateway-host", Role::Host);
    let proposer = ctx("proposer-1", Role::Worker);
    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();

    // 1. Nonexistent plain pointer -> pointer={null, 0}, uncertified=null, memory_policy_enablement=null.
    let empty_plain = call_view(
        &dispatcher,
        "view.releases.chain",
        json!({"profile_id": "plain-prof"}),
    )
    .await
    .unwrap();
    assert_releases_chain_schema(&empty_plain);
    assert_eq!(
        empty_plain["pointer"],
        json!({"active_release_id": null, "epoch": 0})
    );
    assert_eq!(empty_plain["items"], json!([]));
    assert_eq!(empty_plain["truncated"], false);
    assert!(empty_plain["uncertified"].is_null());
    assert!(empty_plain["memory_policy_enablement"].is_null());

    // 2. Suffixed pointer `<base>:<host_class>:<ingress>` (including colon inside `<base>`) -> uncertified=true.
    for suffixed in ["app:claude-code:http", "org:app:claude-code:mcp_bridge"] {
        let resp = call_view(
            &dispatcher,
            "view.releases.chain",
            json!({"profile_id": suffixed}),
        )
        .await
        .unwrap();
        assert_releases_chain_schema(&resp);
        assert_eq!(resp["uncertified"], json!(true), "{suffixed}");
    }
    for non_suffixed in ["app:UPPER:http", "app:claude-code:stdio", "just-base"] {
        let resp = call_view(
            &dispatcher,
            "view.releases.chain",
            json!({"profile_id": non_suffixed}),
        )
        .await
        .unwrap();
        assert_releases_chain_schema(&resp);
        assert!(resp["uncertified"].is_null(), "{non_suffixed}");
    }

    // 3. Real 3-release chain + rollback to rel-2 + unactivated rel-4 + unrelated profile release.
    let profile_id = "prof-chain";
    let env_digest = system(profile_id).digest().unwrap();
    let src = authority("run-chain-1", "trusted run trace for release chain");
    store_trace_authority(&store, &host, &src).await.unwrap();
    let mut s = store.session().await.unwrap();
    let wm = s.bump_watermark(&host, &d("wm-chain")).await.unwrap();
    s.commit().await.unwrap();

    let mut bundles = Vec::new();
    for idx in 1..=4 {
        let b = build_bundle(profile_id, &format!("Skill version {idx}.\n"), &env_digest);
        trusted_compiler_inputs::install_bundle_current_sources(&store, &b)
            .await
            .unwrap();
        ReleaseStore::stage_current_bundle(
            &proposer,
            &store,
            CurrentStageBundleRequest {
                candidate_id: format!("cand-{idx}"),
                bundle: b.clone(),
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
        bundles.push(b);
    }

    let make_rel =
        |id: &str, idx: usize, parent: Option<&str>, epoch: u64, state: PersistentReleaseState| {
            PersistentRelease {
                id: id.into(),
                schema_version: PERSISTENT_RELEASE_SCHEMA.into(),
                candidate_id: format!("cand-{idx}"),
                bundle_digest: bundles[idx - 1].digest.clone(),
                environment_digest: env_digest.clone(),
                profile_id: profile_id.into(),
                parent_digest: bundles[idx - 1].parent_digest.clone(),
                baseline_bundle_digest: bundles[idx - 1].baseline_digest.clone(),
                report_id: format!("rep-{idx}"),
                report_digest: d(&format!("repd-{idx}")),
                proposer_actor: proposer.actor().into(),
                evaluator_actor: "eval-1".into(),
                approved_by: admin.actor().into(),
                expected_parent_release_id: parent.map(str::to_owned),
                expected_pointer_epoch: epoch,
                state,
                delivery_environment_digest: None,
            }
        };

    // Active pointer rolled back from rel-3 to rel-2 (epoch 4); rel-3 is rolled_back at epoch 3;
    // rel-4 is approved at epoch 4 (not on active line).
    let rel1 = make_rel("rel-1", 1, None, 1, PersistentReleaseState::Superseded);
    let rel2 = make_rel("rel-2", 2, Some("rel-1"), 2, PersistentReleaseState::Active);
    let rel3 = make_rel(
        "rel-3",
        3,
        Some("rel-2"),
        3,
        PersistentReleaseState::RolledBack,
    );
    let rel4_val = {
        let mut v = serde_json::to_value(make_rel(
            "rel-4",
            4,
            Some("rel-2"),
            4,
            PersistentReleaseState::Approved,
        ))
        .unwrap();
        v.as_object_mut()
            .unwrap()
            .insert("approval_presence".into(), json!("enforced"));
        v.as_object_mut().unwrap().insert(
            "delivery_environment_digest".into(),
            json!(d("deliv-env-4")),
        );
        v
    };
    let other_rel = PersistentRelease {
        id: "rel-other".into(),
        profile_id: "other-prof".into(),
        ..rel1.clone()
    };
    let pointer = PersistentProfilePointer {
        id: format!("profile-pointer-{profile_id}"),
        schema_version: PROFILE_POINTER_SCHEMA.into(),
        profile_id: profile_id.into(),
        active_release_id: Some("rel-2".into()),
        active_bundle_digest: Some(bundles[1].digest.clone()),
        epoch: 4,
    };

    let mut s = store.session().await.unwrap();
    for rel in [&rel1, &rel2, &rel3, &other_rel] {
        s.put(&admin, "release", &rel.id, admin.actor(), rel)
            .await
            .unwrap();
        write_admin_witness(&mut s, &admin, "release", &rel.id, rel).await;
    }
    s.put(&admin, "release", "rel-4", admin.actor(), &rel4_val)
        .await
        .unwrap();
    write_admin_witness(&mut s, &admin, "release", "rel-4", &rel4_val).await;
    s.put(&admin, "pointer", &pointer.id, admin.actor(), &pointer)
        .await
        .unwrap();
    write_admin_witness(&mut s, &admin, "pointer", &pointer.id, &pointer).await;
    s.commit().await.unwrap();

    let before_snap = persistent_snapshot(&db_path).await;
    let before_ver = data_version(&db_path).await;

    // Passing page_size=1 must still return the full chain (plan2:H1-04).
    let resp = call_view(
        &dispatcher,
        "view.releases.chain",
        json!({"profile_id": profile_id, "page_size": 1}),
    )
    .await
    .unwrap();
    assert_releases_chain_schema(&resp);
    assert_eq!(
        resp["pointer"],
        json!({"active_release_id": "rel-2", "epoch": 4})
    );
    assert_eq!(resp["truncated"], false);
    let items = resp["items"].as_array().unwrap();
    let ids: Vec<&str> = items.iter().map(|it| it["id"].as_str().unwrap()).collect();
    // Active line: rel-2 -> rel-1; then remaining sorted by expected_pointer_epoch DESC, id ASC: rel-4 (4), rel-3 (3).
    assert_eq!(ids, vec!["rel-2", "rel-1", "rel-4", "rel-3"]);
    assert_eq!(
        items[0]["edit_manifest_digest"],
        manifest_digest_v3(&bundles[1])
    );
    assert_eq!(items[0]["approval_presence"], "unenforced");
    assert_eq!(items[0]["canary_presence"], "unenforced");
    assert_eq!(items[0]["activate_presence"], "unenforced");
    assert!(
        !items[0]
            .as_object()
            .unwrap()
            .contains_key("delivery_environment_digest")
    );
    assert_eq!(items[2]["approval_presence"], "enforced");
    assert_eq!(items[2]["canary_presence"], "unenforced");
    assert_eq!(items[2]["delivery_environment_digest"], d("deliv-env-4"));
    assert_eq!(items[3]["state"], "rolled_back");

    // Passing a valid cursor from view.jobs.list -> 400 invalid_cursor; >512 B -> view_bound_exceeded.
    assert!(matches!(
        call_view(&dispatcher, "view.releases.chain", json!({"profile_id": profile_id, "cursor": "eyJ2IjoxfQ"})).await,
        Err(Error::Invalid(code)) if code == "invalid_cursor"
    ));
    assert!(matches!(
        call_view(&dispatcher, "view.releases.chain", json!({"profile_id": profile_id, "cursor": "a".repeat(513)})).await,
        Err(Error::Invalid(code)) if code == "view_bound_exceeded"
    ));
    assert!(matches!(
        call_view(&dispatcher, "view.releases.chain", json!({"profile_id": profile_id, "cursor": null})).await,
        Err(Error::Invalid(code)) if code == "invalid_input"
    ));
    assert!(matches!(
        call_view(&dispatcher, "view.releases.chain", json!({"profile_id": profile_id, "extra": 1})).await,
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
async fn releases_chain_handles_tampered_candidate_tampered_release_tampered_pointer_and_revocation()
 {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("releases_tamper_rev.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let admin = ctx("admin-1", Role::Admin);
    let host = ctx("gateway-host", Role::Host);
    let proposer = ctx("proposer-1", Role::Worker);
    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();

    let profile_id = "prof-tamper";
    let env_digest = system(profile_id).digest().unwrap();
    let sentinel = "SENTINEL_RELEASE_CHAIN_REVOKED_W3_10";

    let live_src = authority("run-rel-live", "clean live trace");
    let rev_src = authority("run-rel-rev", sentinel);
    let unrelated_src = authority("run-rel-unrel", "unrelated trace");
    store_trace_authority(&store, &host, &live_src)
        .await
        .unwrap();
    store_trace_authority(&store, &host, &rev_src)
        .await
        .unwrap();
    store_trace_authority(&store, &host, &unrelated_src)
        .await
        .unwrap();
    let mut s = store.session().await.unwrap();
    let wm = s.bump_watermark(&host, &d("wm-rel-tamper")).await.unwrap();
    s.commit().await.unwrap();

    let mut bundles = Vec::new();
    for (idx, (content, src)) in [
        ("Release 1 body.\n", &live_src),
        ("Release 2 body.\n", &live_src),
        ("Release 3 body.\n", &live_src),
        (sentinel, &rev_src),
    ]
    .into_iter()
    .enumerate()
    {
        let i = idx + 1;
        let b = build_bundle(profile_id, content, &env_digest);
        trusted_compiler_inputs::install_bundle_current_sources(&store, &b)
            .await
            .unwrap();
        ReleaseStore::stage_current_bundle(
            &proposer,
            &store,
            CurrentStageBundleRequest {
                candidate_id: format!("cand-t-{i}"),
                bundle: b.clone(),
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
        bundles.push(b);
    }

    let make_rel =
        |id: &str, idx: usize, parent: Option<&str>, epoch: u64, state: PersistentReleaseState| {
            PersistentRelease {
                id: id.into(),
                schema_version: PERSISTENT_RELEASE_SCHEMA.into(),
                candidate_id: format!("cand-t-{idx}"),
                bundle_digest: bundles[idx - 1].digest.clone(),
                environment_digest: env_digest.clone(),
                profile_id: profile_id.into(),
                parent_digest: bundles[idx - 1].parent_digest.clone(),
                baseline_bundle_digest: bundles[idx - 1].baseline_digest.clone(),
                report_id: format!("rep-t-{idx}"),
                report_digest: d(&format!("repd-t-{idx}")),
                proposer_actor: proposer.actor().into(),
                evaluator_actor: "eval-1".into(),
                approved_by: admin.actor().into(),
                expected_parent_release_id: parent.map(str::to_owned),
                expected_pointer_epoch: epoch,
                state,
                delivery_environment_digest: None,
            }
        };

    let rel1 = make_rel("rel-t-1", 1, None, 1, PersistentReleaseState::Superseded);
    let rel2 = make_rel(
        "rel-t-2",
        2,
        Some("rel-t-1"),
        2,
        PersistentReleaseState::Superseded,
    );
    let rel3 = make_rel(
        "rel-t-3",
        3,
        Some("rel-t-2"),
        3,
        PersistentReleaseState::Active,
    );
    let rel4 = make_rel(
        "rel-t-4-rev",
        4,
        Some("rel-t-2"),
        4,
        PersistentReleaseState::RolledBack,
    );
    let pointer = PersistentProfilePointer {
        id: format!("profile-pointer-{profile_id}"),
        schema_version: PROFILE_POINTER_SCHEMA.into(),
        profile_id: profile_id.into(),
        active_release_id: Some("rel-t-3".into()),
        active_bundle_digest: Some(bundles[2].digest.clone()),
        epoch: 3,
    };

    let mut s = store.session().await.unwrap();
    for rel in [&rel1, &rel2, &rel3, &rel4] {
        s.put(&admin, "release", &rel.id, admin.actor(), rel)
            .await
            .unwrap();
        write_admin_witness(&mut s, &admin, "release", &rel.id, rel).await;
    }
    // Also insert a remaining release whose epoch is unreadable (must sort last as unreadable).
    let bad_epoch_rel = json!({
        "id": "rel-t-bad-epoch",
        "schema_version": PERSISTENT_RELEASE_SCHEMA,
        "profile_id": profile_id,
        "expected_pointer_epoch": "not-a-number"
    });
    s.put(
        &admin,
        "release",
        "rel-t-bad-epoch",
        admin.actor(),
        &bad_epoch_rel,
    )
    .await
    .unwrap();
    s.put(&admin, "pointer", &pointer.id, admin.actor(), &pointer)
        .await
        .unwrap();
    write_admin_witness(&mut s, &admin, "pointer", &pointer.id, &pointer).await;
    s.commit().await.unwrap();

    // Revoke rev_src and unrelated_src (both pre-cleanup and post-cleanup).
    let rev_job = LifecycleStore::begin_revoke(
        &admin,
        &store,
        TypedObjectRef {
            kind: "run".into(),
            id: "run-rel-rev".into(),
        },
        "revoked source",
        1_700_000_100,
    )
    .await
    .unwrap();
    let _ = LifecycleStore::begin_revoke(
        &admin,
        &store,
        TypedObjectRef {
            kind: "run".into(),
            id: "run-rel-unrel".into(),
        },
        "unrelated source",
        1_700_000_101,
    )
    .await
    .unwrap();

    // Pre-cleanup revocation: rel-t-4-rev emits {id, state:"revoked"}, sentinel 0 times, live releases unaffected!
    let pre_rev = call_view(
        &dispatcher,
        "view.releases.chain",
        json!({"profile_id": profile_id}),
    )
    .await
    .unwrap();
    assert_releases_chain_schema(&pre_rev);
    assert!(!serde_json::to_string(&pre_rev).unwrap().contains(sentinel));
    let items_pre = pre_rev["items"].as_array().unwrap();
    assert_eq!(items_pre[0]["id"], "rel-t-3");
    assert_eq!(items_pre[0]["state"], "active");
    assert_eq!(
        items_pre[3],
        json!({"id": "rel-t-4-rev", "state": "revoked"})
    );
    assert_eq!(
        items_pre[4],
        json!({"id": "rel-t-bad-epoch", "state": "unreadable"})
    );

    // Finish cleanup -> still revoked stub with 0 leaks.
    let mut cur = rev_job;
    while cur.state != CleanupState::Complete {
        cur = LifecycleStore::cleanup_step(&admin, &store, &cur.job_id, 64, 1_700_000_200)
            .await
            .unwrap();
    }
    let post_rev = call_view(
        &dispatcher,
        "view.releases.chain",
        json!({"profile_id": profile_id}),
    )
    .await
    .unwrap();
    assert!(!serde_json::to_string(&post_rev).unwrap().contains(sentinel));
    assert_eq!(
        post_rev["items"][3],
        json!({"id": "rel-t-4-rev", "state": "revoked"})
    );

    // Case A (H1-11(4)): Tamper active release's candidate by 1 byte ->
    // rel-t-3 is {"id":"rel-t-3","state":"unreadable"}, rel-t-2 and rel-t-1 + pointer still returned!
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    sqlx::query(
        "UPDATE objects SET body = replace(body, 'Release 3 body.', 'Release 3 bodY.')
         WHERE namespace = ?1 AND kind = 'artifact' AND id = 'cand-t-3'",
    )
    .bind(NS)
    .execute(&pool)
    .await
    .unwrap();

    let after_cand_tamper = call_view(
        &dispatcher,
        "view.releases.chain",
        json!({"profile_id": profile_id}),
    )
    .await
    .unwrap();
    assert_releases_chain_schema(&after_cand_tamper);
    assert_eq!(
        after_cand_tamper["pointer"],
        json!({"active_release_id": "rel-t-3", "epoch": 3})
    );
    assert_eq!(after_cand_tamper["truncated"], false);
    assert_eq!(
        after_cand_tamper["items"][0],
        json!({"id": "rel-t-3", "state": "unreadable"})
    );
    assert_eq!(after_cand_tamper["items"][1]["id"], "rel-t-2");
    assert_eq!(after_cand_tamper["items"][1]["state"], "superseded");
    assert_eq!(after_cand_tamper["items"][2]["id"], "rel-t-1");
    assert_eq!(after_cand_tamper["items"][2]["state"], "superseded");

    // Case B (H1-11(4)): Tamper mid-chain release rel-t-2 by 1 byte ->
    // rel-t-2 is unreadable, chain walk stops -> truncated=true, rel-t-1 still listed in remaining!
    sqlx::query(
        "UPDATE objects SET body = replace(body, 'eval-1', 'eval-2')
         WHERE namespace = ?1 AND kind = 'release' AND id = 'rel-t-2'",
    )
    .bind(NS)
    .execute(&pool)
    .await
    .unwrap();

    let after_rel_tamper = call_view(
        &dispatcher,
        "view.releases.chain",
        json!({"profile_id": profile_id}),
    )
    .await
    .unwrap();
    assert_releases_chain_schema(&after_rel_tamper);
    assert_eq!(after_rel_tamper["truncated"], true);
    assert_eq!(
        after_rel_tamper["pointer"],
        json!({"active_release_id": "rel-t-3", "epoch": 3})
    );
    assert_eq!(
        after_rel_tamper["items"][0],
        json!({"id": "rel-t-3", "state": "unreadable"})
    );
    assert_eq!(
        after_rel_tamper["items"][1],
        json!({"id": "rel-t-2", "state": "unreadable"})
    );
    let rem_ids: Vec<&str> = after_rel_tamper["items"]
        .as_array()
        .unwrap()
        .iter()
        .skip(2)
        .map(|it| it["id"].as_str().unwrap())
        .collect();
    assert_eq!(rem_ids, vec!["rel-t-4-rev", "rel-t-1", "rel-t-bad-epoch"]);

    // Case C (H1-11(4)): Tamper pointer record by 1 byte -> 409 Conflict!
    sqlx::query(
        "UPDATE objects SET body = replace(body, '\"epoch\":3', '\"epoch\":9')
         WHERE namespace = ?1 AND kind = 'pointer' AND id = ?2",
    )
    .bind(NS)
    .bind(&pointer.id)
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;

    assert!(matches!(
        call_view(
            &dispatcher,
            "view.releases.chain",
            json!({"profile_id": profile_id})
        )
        .await,
        Err(Error::Conflict(_))
    ));
    store.close().await;
}

#[tokio::test]
async fn releases_chain_truncates_at_200_nodes_and_1000_rows_and_passes_explain_plan() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("releases_bounds.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let admin = ctx("admin-1", Role::Admin);
    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();

    // Seed 1,005 release objects (210 for prof-200 + 795 for prof-bulk) directly in SQLite.
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    let mut tx = pool.begin().await.unwrap();
    for i in 1..=1_005usize {
        let prof = if i <= 210 { "prof-200" } else { "prof-bulk" };
        let id = format!("rel-b-{i:04}");
        let body = json!({
            "id": id,
            "schema_version": PERSISTENT_RELEASE_SCHEMA,
            "profile_id": prof,
            "expected_pointer_epoch": i,
        })
        .to_string();
        sqlx::query(
            "INSERT INTO objects (namespace, kind, id, owner, body, revision)
             VALUES (?1, 'release', ?2, 'admin-1', ?3, 1)",
        )
        .bind(NS)
        .bind(&id)
        .bind(&body)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    sqlx::query("ANALYZE").execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    pool.close().await;

    // 1. EXPLAIN QUERY PLAN on >= 1,000 release rows: zero SCAN, zero TEMP B-TREE, zero AUTOMATIC.
    let ro = ReadOnlyStore::from_store(&store);
    let mut rtx = ro.begin_read(NS).await.unwrap();
    let plans = rtx.explain_releases_chain_plans().await.unwrap();
    rtx.close().await.unwrap();
    let by_tag: BTreeMap<&str, String> = plans.into_iter().collect();
    for (tag, plan) in &by_tag {
        assert!(!plan.contains("SCAN "), "{tag}: {plan}");
        assert!(!plan.contains("USE TEMP B-TREE"), "{tag}: {plan}");
        assert!(!plan.contains("AUTOMATIC"), "{tag}: {plan}");
    }

    // 2. >200 nodes for prof-200 -> capped at 200 and truncated=true.
    let resp_200 = call_view(
        &dispatcher,
        "view.releases.chain",
        json!({"profile_id": "prof-200"}),
    )
    .await
    .unwrap();
    assert_releases_chain_schema(&resp_200);
    assert_eq!(resp_200["items"].as_array().unwrap().len(), 200);
    assert_eq!(resp_200["truncated"], true);

    // 3. >1,000 release rows in namespace -> even a profile with 0 releases sees truncated=true
    // because unread release rows exist beyond the 1,000-row cap.
    let resp_1000 = call_view(
        &dispatcher,
        "view.releases.chain",
        json!({"profile_id": "prof-after-1000"}),
    )
    .await
    .unwrap();
    assert_releases_chain_schema(&resp_1000);
    assert_eq!(resp_1000["items"].as_array().unwrap().len(), 0);
    assert_eq!(resp_1000["truncated"], true);

    store.close().await;
}

#[tokio::test]
async fn releases_chain_isolates_namespaces_trims_at_448_kib_and_flags_unparseable_releases() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("releases_ns_448k_unparseable.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let admin = ctx("admin-1", Role::Admin);
    let other_ns = "releases-other-ns";
    let admin_other = Context::new(other_ns, "admin-other", Role::Admin).unwrap();
    let dispatcher =
        ManagementDispatcher::new(store.clone(), vec![admin.clone(), admin_other]).unwrap();

    // 1. Namespace isolation on RELEASES_CHAIN_SCAN_SQL: insert a release in other_ns
    // for profile_id="prof-iso" while NS has none.
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    let other_body = json!({
        "id": "rel-other-ns-1",
        "schema_version": PERSISTENT_RELEASE_SCHEMA,
        "profile_id": "prof-iso",
        "expected_pointer_epoch": 7,
    })
    .to_string();
    sqlx::query(
        "INSERT INTO objects (namespace, kind, id, owner, body, revision)
         VALUES (?1, 'release', 'rel-other-ns-1', 'admin-other', ?2, 1)",
    )
    .bind(other_ns)
    .bind(&other_body)
    .execute(&pool)
    .await
    .unwrap();

    let resp_iso = call_view(
        &dispatcher,
        "view.releases.chain",
        json!({"profile_id": "prof-iso"}),
    )
    .await
    .unwrap();
    assert_releases_chain_schema(&resp_iso);
    assert_eq!(
        resp_iso["items"],
        json!([]),
        "other-namespace release must never leak into NS: {resp_iso}"
    );
    assert_eq!(resp_iso["truncated"], false);

    // 2. Unparseable release record (corrupt JSON or persistent_release without string profile_id)
    // is NOT listed as an item, and MUST signal the gap via existing `truncated: true`.
    let clean_body = json!({
        "id": "rel-clean-1",
        "schema_version": PERSISTENT_RELEASE_SCHEMA,
        "profile_id": "prof-unparse",
        "expected_pointer_epoch": 2,
    })
    .to_string();
    let unrelated_body = json!({
        "id": "rel-unrelated-prof",
        "schema_version": PERSISTENT_RELEASE_SCHEMA,
        "profile_id": "prof-different",
        "expected_pointer_epoch": 3,
    })
    .to_string();
    sqlx::query(
        "INSERT INTO objects (namespace, kind, id, owner, body, revision)
         VALUES (?1, 'release', 'rel-clean-1', 'admin-1', ?2, 1),
                (?1, 'release', 'rel-unrelated-prof', 'admin-1', ?3, 1)",
    )
    .bind(NS)
    .bind(&clean_body)
    .bind(&unrelated_body)
    .execute(&pool)
    .await
    .unwrap();

    let before_corrupt = call_view(
        &dispatcher,
        "view.releases.chain",
        json!({"profile_id": "prof-unparse"}),
    )
    .await
    .unwrap();
    assert_releases_chain_schema(&before_corrupt);
    assert_eq!(before_corrupt["items"].as_array().unwrap().len(), 1);
    assert_eq!(before_corrupt["truncated"], false);

    // Duplicate-key JSON row in objects(NS, 'release') passes SQLite json_valid(body)
    // but fails parse_strict_json -> not listed, truncated=true.
    sqlx::query(
        "INSERT INTO objects (namespace, kind, id, owner, body, revision)
         VALUES (?1, 'release', 'rel-corrupt-json', 'admin-1', '{\"id\":\"rel-corrupt-json\",\"id\":\"rel-corrupt-json\",\"schema_version\":\"rsia.persistent_release.v1\",\"profile_id\":\"prof-unparse\"}', 1)",
    )
    .bind(NS)
    .execute(&pool)
    .await
    .unwrap();
    let with_corrupt = call_view(
        &dispatcher,
        "view.releases.chain",
        json!({"profile_id": "prof-unparse"}),
    )
    .await
    .unwrap();
    assert_releases_chain_schema(&with_corrupt);
    assert_eq!(with_corrupt["items"].as_array().unwrap().len(), 1);
    assert_eq!(with_corrupt["items"][0]["id"], "rel-clean-1");
    assert_eq!(
        with_corrupt["truncated"], true,
        "unparseable release body must set truncated=true: {with_corrupt}"
    );

    // Replace corrupt JSON with persistent_release missing profile_id -> still not listed, truncated=true.
    sqlx::query(
        "UPDATE objects SET body = ?2
         WHERE namespace = ?1 AND kind = 'release' AND id = 'rel-corrupt-json'",
    )
    .bind(NS)
    .bind(
        json!({"id": "rel-corrupt-json", "schema_version": PERSISTENT_RELEASE_SCHEMA}).to_string(),
    )
    .execute(&pool)
    .await
    .unwrap();
    let with_missing_prof = call_view(
        &dispatcher,
        "view.releases.chain",
        json!({"profile_id": "prof-unparse"}),
    )
    .await
    .unwrap();
    assert_releases_chain_schema(&with_missing_prof);
    assert_eq!(with_missing_prof["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        with_missing_prof["truncated"], true,
        "persistent_release with missing profile_id must set truncated=true: {with_missing_prof}"
    );
    sqlx::query(
        "DELETE FROM objects WHERE namespace = ?1 AND kind = 'release' AND id = 'rel-corrupt-json'",
    )
    .bind(NS)
    .execute(&pool)
    .await
    .unwrap();

    // 3. 448 KiB response trimming with < 200 items: insert 100 release rows for prof-448k,
    // each with a 5,000-byte id (~503 KiB total > 458,752 B). Must trim trailing items
    // so canonical response fits within 448 KiB and mark truncated=true.
    let mut tx = pool.begin().await.unwrap();
    let pad = "x".repeat(5_000);
    for i in 1..=100usize {
        let id = format!("rel-big-{i:03}-{pad}");
        let body = json!({
            "id": id,
            "schema_version": PERSISTENT_RELEASE_SCHEMA,
            "profile_id": "prof-448k",
            "expected_pointer_epoch": i,
        })
        .to_string();
        sqlx::query(
            "INSERT INTO objects (namespace, kind, id, owner, body, revision)
             VALUES (?1, 'release', ?2, 'admin-1', ?3, 1)",
        )
        .bind(NS)
        .bind(&id)
        .bind(&body)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    pool.close().await;

    let resp_448k = call_view(
        &dispatcher,
        "view.releases.chain",
        json!({"profile_id": "prof-448k"}),
    )
    .await
    .unwrap();
    assert_releases_chain_schema(&resp_448k);
    let trimmed_items = resp_448k["items"].as_array().unwrap();
    assert!(
        trimmed_items.len() < 100 && trimmed_items.len() >= 80,
        "448 KiB cap must trim trailing items (got {})",
        trimmed_items.len()
    );
    assert_eq!(
        resp_448k["truncated"], true,
        "448 KiB trimming must set truncated=true"
    );
    assert!(
        trimmed_items[0]["id"]
            .as_str()
            .unwrap()
            .starts_with("rel-big-100-"),
        "highest epoch must remain first after trimming: {}",
        trimmed_items[0]["id"]
    );

    store.close().await;
}
