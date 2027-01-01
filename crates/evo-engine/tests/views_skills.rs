//! Integration tests for `view.skills.list` and `view.skills.search`
//! (`plan2:D-60`, `plan2:H1-04`, `plan2:H1-05`, `plan2:H1-10`).

#[path = "support/trusted_compiler_inputs.rs"]
mod trusted_compiler_inputs;

use evo_core::contract::{
    CompileParts, HostCapabilities, ImproverPatch, Profile, ResolvedBundleV3, SkillPatch,
    SkillSnapshot, SystemSnapshot, resolved_bundle_digest_v3,
};
use evo_core::evidence::{ExecutionAttestation, Purpose, TaskOrigin};
use evo_core::optimization::{OptimizationTrace, TraceOutcome};
use evo_core::search_tokens::search_token_set;
use evo_core::{Context, Error, Role, Strategy, fingerprint, hash};
use evo_engine::dispatch::{ManagementDispatcher, ViewContext};
use evo_engine::evidence::{StoredRunRecord, StoredTraceAuthority, store_trace_authority};
use evo_engine::formal_authority::content_digest;
use evo_engine::release_store::{
    CurrentStageBundleRequest, PERSISTENT_RELEASE_SCHEMA, PROFILE_POINTER_SCHEMA,
    PersistentProfilePointer, PersistentRelease, PersistentReleaseState, ReleaseStore,
    TypedSourceRef,
};
use evo_storage::lifecycle::{
    CleanupState, LifecycleStore, REVOKE_TOMBSTONE_SCHEMA, TypedObjectRef,
};
use evo_storage::{Store, sqlx};
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::{Connection, Row};
use std::collections::BTreeSet;
use std::path::Path;

const NS: &str = "skills-view-ns";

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

fn build_bundle(profile_id: &str, skill: SkillSnapshot) -> ResolvedBundleV3 {
    let profile = Profile {
        id: profile_id.into(),
        evolution_enabled: true,
        parent_digest: d(&format!("parent-{profile_id}")),
        baseline_digest: d(&format!("baseline-{profile_id}")),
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
        &system(profile_id).digest().unwrap(),
    )
    .unwrap()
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

struct ActiveFixture {
    _dir: tempfile::TempDir,
    db_path: std::path::PathBuf,
    store: Store,
    dispatcher: ManagementDispatcher,
    admin: Context,
    candidate_id: String,
    release_id: String,
    pointer_id: String,
    source_run_id: String,
    unrelated_run_id: String,
}

async fn setup_active_skill(profile_id: &str, skill: SkillSnapshot) -> ActiveFixture {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("skills.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let admin = ctx("admin-1", Role::Admin);
    let host = ctx("gateway-host", Role::Host);
    let proposer = ctx("proposer-1", Role::Worker);

    let bundle = build_bundle(profile_id, skill);
    trusted_compiler_inputs::install_bundle_current_sources(&store, &bundle)
        .await
        .unwrap();

    let src = authority("run-src-1", "trusted source trace one");
    let unrelated = authority("run-unrelated-1", "unrelated trusted trace");
    store_trace_authority(&store, &host, &src).await.unwrap();
    store_trace_authority(&store, &host, &unrelated)
        .await
        .unwrap();
    let mut s = store.session().await.unwrap();
    let wm = s.bump_watermark(&host, &d("init-wm")).await.unwrap();
    s.commit().await.unwrap();

    let environment = system(profile_id).digest().unwrap();
    let candidate = ReleaseStore::stage_current_bundle(
        &proposer,
        &store,
        CurrentStageBundleRequest {
            candidate_id: format!("cand-{profile_id}"),
            bundle: bundle.clone(),
            environment_digest: environment.clone(),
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

    let release_id = format!("rel-{profile_id}-1");
    let release = PersistentRelease {
        id: release_id.clone(),
        schema_version: PERSISTENT_RELEASE_SCHEMA.into(),
        candidate_id: candidate.id.clone(),
        bundle_digest: candidate.bundle_digest.clone(),
        environment_digest: environment,
        profile_id: profile_id.into(),
        parent_digest: candidate.parent_digest.clone(),
        baseline_bundle_digest: d("baseline-bundle"),
        report_id: format!("rep-{profile_id}-1"),
        report_digest: d("report-digest"),
        proposer_actor: proposer.actor().into(),
        evaluator_actor: "eval-1".into(),
        approved_by: admin.actor().into(),
        expected_parent_release_id: None,
        expected_pointer_epoch: 0,
        state: PersistentReleaseState::Active,
        delivery_environment_digest: None,
    };
    let pointer_id = format!("profile-pointer-{profile_id}");
    let pointer = PersistentProfilePointer {
        id: pointer_id.clone(),
        schema_version: PROFILE_POINTER_SCHEMA.into(),
        profile_id: profile_id.into(),
        active_release_id: Some(release_id.clone()),
        active_bundle_digest: Some(candidate.bundle_digest.clone()),
        epoch: 1,
    };

    let mut s = store.session().await.unwrap();
    s.put(&admin, "release", &release.id, admin.actor(), &release)
        .await
        .unwrap();
    write_admin_witness(&mut s, &admin, "release", &release.id, &release).await;
    s.put_edge(&admin, "release", &release.id, "artifact", &candidate.id)
        .await
        .unwrap();
    s.put(&admin, "pointer", &pointer.id, admin.actor(), &pointer)
        .await
        .unwrap();
    write_admin_witness(&mut s, &admin, "pointer", &pointer.id, &pointer).await;
    s.commit().await.unwrap();

    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
    ActiveFixture {
        _dir: dir,
        db_path,
        store,
        dispatcher,
        admin,
        candidate_id: candidate.id,
        release_id,
        pointer_id,
        source_run_id: src.record.id,
        unrelated_run_id: unrelated.record.id,
    }
}

async fn run_view(
    dispatcher: &ManagementDispatcher,
    op: &str,
    payload: Value,
) -> evo_core::Result<Value> {
    let raw = serde_json::to_vec(&payload).unwrap();
    let vctx = ViewContext::new(NS).unwrap();
    dispatcher
        .execute_view(&vctx, op, &payload, raw.len())
        .await
}

/// Full-database zero-write snapshot: captures `skill_fts` row count plus the
/// row count and sorted `quote(...)`-encoded content digest of every
/// non-internal table listed in `sqlite_master` (`plan2:H1-04`).
async fn snapshot_db(db_path: &Path) -> (i64, Vec<(String, i64, String)>) {
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}?mode=ro", db_path.display()))
        .await
        .unwrap();
    let fts_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM skill_fts")
        .fetch_one(&pool)
        .await
        .unwrap();
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master \
         WHERE type = 'table' \
           AND name NOT LIKE 'sqlite_%' \
           AND name NOT LIKE 'skill_fts_%' \
         ORDER BY name",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let mut out = Vec::with_capacity(tables.len());
    for table in tables {
        let quoted_table = format!("\"{}\"", table.replace('"', "\"\""));
        let info = sqlx::query(sqlx::AssertSqlSafe(format!(
            "PRAGMA table_xinfo({quoted_table})"
        )))
        .fetch_all(&pool)
        .await
        .unwrap();
        let cols: Vec<String> = info
            .into_iter()
            .filter(|row| row.get::<i64, _>(6) == 0)
            .map(|row| {
                let name: String = row.get(1);
                format!("quote(\"{}\")", name.replace('"', "\"\""))
            })
            .collect();
        let mut rows: Vec<String> = if cols.is_empty() {
            Vec::new()
        } else {
            let expr = cols.join(" || '|' || ");
            sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT {expr} FROM {quoted_table}"
            )))
            .fetch_all(&pool)
            .await
            .unwrap()
        };
        rows.sort();
        let count = rows.len() as i64;
        let digest = hash(rows.join("\n").as_bytes());
        out.push((table, count, digest));
    }
    pool.close().await;
    (fts_count, out)
}

async fn watch(db_path: &Path) -> sqlx::SqliteConnection {
    sqlx::SqliteConnection::connect(&format!("sqlite://{}?mode=ro", db_path.display()))
        .await
        .unwrap()
}

async fn data_version(conn: &mut sqlx::SqliteConnection) -> i64 {
    sqlx::query_scalar("PRAGMA data_version")
        .fetch_one(conn)
        .await
        .unwrap()
}

#[tokio::test]
async fn skills_views_return_empty_when_pointer_missing_inactive_or_zero_skill_bundle() {
    let fx = setup_active_skill("zero-prof", SkillSnapshot::empty()).await;

    // Also create a pointer with active_release_id = None.
    let empty_ptr_id = "profile-pointer-inactive-prof";
    let empty_ptr = PersistentProfilePointer {
        id: empty_ptr_id.into(),
        schema_version: PROFILE_POINTER_SCHEMA.into(),
        profile_id: "inactive-prof".into(),
        active_release_id: None,
        active_bundle_digest: None,
        epoch: 0,
    };
    let mut s = fx.store.session().await.unwrap();
    s.put(
        &fx.admin,
        "pointer",
        empty_ptr_id,
        fx.admin.actor(),
        &empty_ptr,
    )
    .await
    .unwrap();
    write_admin_witness(&mut s, &fx.admin, "pointer", empty_ptr_id, &empty_ptr).await;
    s.commit().await.unwrap();

    let before = snapshot_db(&fx.db_path).await;
    assert_eq!(before.0, 0, "skill_fts must remain empty");

    for profile_id in ["missing-prof", "inactive-prof", "zero-prof"] {
        let listed = run_view(
            &fx.dispatcher,
            "view.skills.list",
            json!({"profile_id": profile_id}),
        )
        .await
        .unwrap();
        assert_eq!(listed["items"], json!([]), "{profile_id}");
        assert!(listed["next_cursor"].is_null(), "{profile_id}");
        assert!(listed["as_of_ms"].is_i64(), "{profile_id}");

        let searched = run_view(
            &fx.dispatcher,
            "view.skills.search",
            json!({"profile_id": profile_id, "query": "anything"}),
        )
        .await
        .unwrap();
        assert_eq!(searched["items"], json!([]), "{profile_id}");
        assert!(searched["next_cursor"].is_null(), "{profile_id}");
        assert!(searched["as_of_ms"].is_i64(), "{profile_id}");
    }

    assert_eq!(snapshot_db(&fx.db_path).await, before, "zero writes");
    fx.store.close().await;
}

#[tokio::test]
async fn skills_views_project_one_skill_truncate_utf8_score_and_enforce_bounds() {
    // >256 bytes of multi-byte CJK + ASCII in both content and applicability.
    let content = format!("预算告警检查规则 Budget_Alert {}", "中".repeat(100));
    let applicability = format!("适用范围专属词ONLYAPP {}", "界".repeat(100));
    assert!(content.len() > 300);
    assert!(applicability.len() > 300);

    let skill = SkillSnapshot {
        content: content.clone(),
        applicability: applicability.clone(),
        counterexample: "do not apply when dry run".into(),
        required_capabilities: vec![],
        dependencies: vec![],
    };
    let fx = setup_active_skill("one-prof", skill).await;
    let before = snapshot_db(&fx.db_path).await;
    assert_eq!(before.0, 0, "skill_fts must remain empty");

    // 1. view.skills.list returns exact 5-key item with UTF-8 char-boundary <= 256 B prefixes.
    let listed = run_view(
        &fx.dispatcher,
        "view.skills.list",
        json!({"profile_id": "one-prof"}),
    )
    .await
    .unwrap();
    let items = listed["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    let obj = items[0].as_object().unwrap();
    let keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        BTreeSet::from([
            "skill_id",
            "digest",
            "content_bytes",
            "content_prefix",
            "applicability_prefix",
        ])
    );
    assert_eq!(obj["skill_id"], fx.candidate_id);
    assert_eq!(obj["digest"], hash(content.as_bytes()));
    assert_eq!(obj["content_bytes"], content.len());
    let cp = obj["content_prefix"].as_str().unwrap();
    let ap = obj["applicability_prefix"].as_str().unwrap();
    assert!(
        cp.len() <= 256 && cp.len() >= 253,
        "content_prefix len={}",
        cp.len()
    );
    assert!(
        ap.len() <= 256 && ap.len() >= 253,
        "applicability_prefix len={}",
        ap.len()
    );
    assert!(content.starts_with(cp));
    assert!(applicability.starts_with(ap));
    assert!(listed["next_cursor"].is_null());

    // 2. view.skills.search matches content with exact score = |search_token_set(q) ∩ search_token_set(content)|.
    let q = "预算告警 budget_alert";
    let expected_score = search_token_set(q)
        .intersection(&search_token_set(&content))
        .count();
    assert!(expected_score > 1);
    let searched = run_view(
        &fx.dispatcher,
        "view.skills.search",
        json!({"profile_id": "one-prof", "query": q}),
    )
    .await
    .unwrap();
    let s_items = searched["items"].as_array().unwrap();
    assert_eq!(s_items.len(), 1);
    let s_obj = s_items[0].as_object().unwrap();
    let s_keys: BTreeSet<&str> = s_obj.keys().map(String::as_str).collect();
    assert_eq!(
        s_keys,
        BTreeSet::from([
            "skill_id",
            "digest",
            "content_bytes",
            "content_prefix",
            "applicability_prefix",
            "score",
        ])
    );
    assert_eq!(s_obj["skill_id"], fx.candidate_id);
    assert_eq!(s_obj["score"], expected_score);
    assert_eq!(s_obj["content_prefix"], cp);
    assert_eq!(s_obj["applicability_prefix"], ap);
    assert!(searched["next_cursor"].is_null());

    // 3. Query matching ONLY applicability (never content) returns empty page.
    let only_app = run_view(
        &fx.dispatcher,
        "view.skills.search",
        json!({"profile_id": "one-prof", "query": "ONLYAPP"}),
    )
    .await
    .unwrap();
    assert_eq!(only_app["items"], json!([]));

    // 4. Non-matching query and tokenless query return empty page without error.
    for q_empty in ["totally_unmatched_token", "   ---!!!   "] {
        let res = run_view(
            &fx.dispatcher,
            "view.skills.search",
            json!({"profile_id": "one-prof", "query": q_empty}),
        )
        .await
        .unwrap();
        assert_eq!(res["items"], json!([]), "{q_empty:?}");
        assert!(res["next_cursor"].is_null());
    }

    // 5. Request validation & bounds.
    for (op, bad_req, expected_code) in [
        ("view.skills.list", json!({}), "invalid_input"),
        (
            "view.skills.list",
            json!({"profile_id": ""}),
            "invalid_input",
        ),
        (
            "view.skills.list",
            json!({"profile_id": "one-prof", "extra": 1}),
            "invalid_input",
        ),
        (
            "view.skills.list",
            json!({"profile_id": "one-prof", "cursor": null}),
            "invalid_input",
        ),
        (
            "view.skills.list",
            json!({"profile_id": "one-prof", "page_size": 0}),
            "view_bound_exceeded",
        ),
        (
            "view.skills.list",
            json!({"profile_id": "one-prof", "page_size": 51}),
            "view_bound_exceeded",
        ),
        (
            "view.skills.list",
            json!({"profile_id": "one-prof", "cursor": "bad!"}),
            "invalid_cursor",
        ),
        (
            "view.skills.search",
            json!({"profile_id": "one-prof"}),
            "invalid_input",
        ),
        (
            "view.skills.search",
            json!({"profile_id": "one-prof", "query": ""}),
            "invalid_input",
        ),
        (
            "view.skills.search",
            json!({"profile_id": "one-prof", "query": "a".repeat(257)}),
            "view_bound_exceeded",
        ),
        (
            "view.skills.search",
            json!({"profile_id": "one-prof", "query": "a", "page_size": 51}),
            "view_bound_exceeded",
        ),
        (
            "view.skills.search",
            json!({"profile_id": "one-prof", "query": "a", "cursor": "bad!"}),
            "invalid_cursor",
        ),
    ] {
        let err = run_view(&fx.dispatcher, op, bad_req.clone())
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::Invalid(code) if code == expected_code),
            "{op} {bad_req}: expected {expected_code}, got {err:?}"
        );
    }

    // 6. Exact 256-byte query succeeds.
    let at_256 = run_view(
        &fx.dispatcher,
        "view.skills.search",
        json!({"profile_id": "one-prof", "query": "a".repeat(256)}),
    )
    .await
    .unwrap();
    assert_eq!(at_256["items"], json!([]));

    // 7. Positive-score cursor advances cleanly past the matching skill in (score DESC, skill_id ASC) order.
    let filter_sha =
        evo_core::canonical_fingerprint(&json!({"profile_id": "one-prof", "query": q})).unwrap();
    let b64url = |raw: &[u8]| -> String {
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in raw.chunks(3) {
            let mut b = [0u8; 3];
            b[..chunk.len()].copy_from_slice(chunk);
            let bits = u32::from_be_bytes([0, b[0], b[1], b[2]]);
            for i in 0..=chunk.len() {
                out.push(char::from(A[((bits >> (18 - 6 * i)) & 63) as usize]));
            }
        }
        out
    };
    let cursor_after_same = b64url(
        &serde_json::to_vec(&json!({
            "v": "rsia.view_cursor.v1",
            "view": "view.skills.search",
            "filter_sha256": filter_sha,
            "last_key": [expected_score, fx.candidate_id],
        }))
        .unwrap(),
    );
    let after_same = run_view(
        &fx.dispatcher,
        "view.skills.search",
        json!({"profile_id": "one-prof", "query": q, "cursor": cursor_after_same}),
    )
    .await
    .unwrap();
    assert_eq!(after_same["items"], json!([]));

    let cursor_higher_score = b64url(
        &serde_json::to_vec(&json!({
            "v": "rsia.view_cursor.v1",
            "view": "view.skills.search",
            "filter_sha256": filter_sha,
            "last_key": [expected_score + 1, "zzz"],
        }))
        .unwrap(),
    );
    let after_higher = run_view(
        &fx.dispatcher,
        "view.skills.search",
        json!({"profile_id": "one-prof", "query": q, "cursor": cursor_higher_score}),
    )
    .await
    .unwrap();
    assert_eq!(after_higher["items"].as_array().unwrap().len(), 1);
    assert_eq!(after_higher["items"][0]["score"], expected_score);

    assert_eq!(
        snapshot_db(&fx.db_path).await,
        before,
        "zero writes and skill_fts untouched"
    );
    fx.store.close().await;
}

#[tokio::test]
async fn skills_views_emit_revoked_stub_and_empty_search_before_and_after_cleanup() {
    let sentinel = "SENTINEL-REVOKED-SKILL-9f3c1a7e";
    let skill = SkillSnapshot {
        content: format!("skill rule containing {sentinel} token"),
        applicability: format!("applies with {sentinel}"),
        counterexample: "none".into(),
        required_capabilities: vec![],
        dependencies: vec![],
    };
    let fx = setup_active_skill("rev-prof", skill).await;

    // Confirm visible before revocation.
    let pre = run_view(
        &fx.dispatcher,
        "view.skills.list",
        json!({"profile_id": "rev-prof"}),
    )
    .await
    .unwrap();
    assert!(pre.to_string().contains(sentinel));

    // 1. Revoke candidate's source run (pre-cleanup: tombstone written, candidate still live in objects).
    let status = LifecycleStore::begin_revoke(
        &fx.admin,
        &fx.store,
        TypedObjectRef {
            kind: "run".into(),
            id: fx.source_run_id.clone(),
        },
        "source withdrawn",
        1_700_000_100,
    )
    .await
    .unwrap();

    for stage in ["pre_cleanup", "post_cleanup"] {
        if stage == "post_cleanup" {
            let mut cur = status.clone();
            while cur.state != CleanupState::Complete {
                cur = LifecycleStore::cleanup_step(
                    &fx.admin,
                    &fx.store,
                    &cur.job_id,
                    64,
                    1_700_000_200,
                )
                .await
                .unwrap();
            }
        }
        let before = snapshot_db(&fx.db_path).await;
        let listed = run_view(
            &fx.dispatcher,
            "view.skills.list",
            json!({"profile_id": "rev-prof"}),
        )
        .await
        .unwrap();
        assert_eq!(
            listed["items"],
            json!([{"id": fx.candidate_id, "state": "revoked"}]),
            "{stage}"
        );
        assert!(listed["next_cursor"].is_null(), "{stage}");
        assert!(
            !listed.to_string().contains(sentinel),
            "{stage} leaked sentinel in list"
        );

        let searched = run_view(
            &fx.dispatcher,
            "view.skills.search",
            json!({"profile_id": "rev-prof", "query": "skill rule"}),
        )
        .await
        .unwrap();
        assert_eq!(searched["items"], json!([]), "{stage}");
        assert!(searched["next_cursor"].is_null(), "{stage}");
        assert!(
            !searched.to_string().contains(sentinel),
            "{stage} leaked sentinel in search"
        );

        assert_eq!(
            snapshot_db(&fx.db_path).await,
            before,
            "{stage} zero writes"
        );
    }

    fx.store.close().await;
}

#[tokio::test]
async fn skills_views_return_conflict_on_unrelated_revocation_and_record_tamper() {
    // Case A: unrelated source revoked -> watermark changed -> 409 conflict on both views.
    {
        let fx = setup_active_skill(
            "unrel-prof",
            SkillSnapshot {
                content: "alpha beta rule".into(),
                applicability: "always".into(),
                counterexample: "never".into(),
                required_capabilities: vec![],
                dependencies: vec![],
            },
        )
        .await;
        LifecycleStore::begin_revoke(
            &fx.admin,
            &fx.store,
            TypedObjectRef {
                kind: "run".into(),
                id: fx.unrelated_run_id.clone(),
            },
            "unrelated source revoked",
            1_700_000_100,
        )
        .await
        .unwrap();

        for (op, req) in [
            ("view.skills.list", json!({"profile_id": "unrel-prof"})),
            (
                "view.skills.search",
                json!({"profile_id": "unrel-prof", "query": "alpha"}),
            ),
        ] {
            let err = run_view(&fx.dispatcher, op, req).await.unwrap_err();
            assert!(
                matches!(err, Error::Conflict(_)),
                "unrelated revocation on {op} must return Conflict, got {err:?}"
            );
        }
        fx.store.close().await;
    }

    // Case B: candidate record altered by 1 byte -> 409 conflict on both views.
    {
        let fx = setup_active_skill(
            "tamper-cand",
            SkillSnapshot {
                content: "alpha beta rule".into(),
                applicability: "always".into(),
                counterexample: "never".into(),
                required_capabilities: vec![],
                dependencies: vec![],
            },
        )
        .await;
        let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}?mode=rw", fx.db_path.display()))
            .await
            .unwrap();
        let body: String = sqlx::query_scalar(
            "SELECT body FROM objects WHERE namespace = ?1 AND kind = 'artifact' AND id = ?2",
        )
        .bind(NS)
        .bind(&fx.candidate_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        let tampered = body.replacen("alpha beta rule", "Alpha beta rule", 1);
        assert_ne!(body, tampered);
        sqlx::query(
            "UPDATE objects SET body = ?1 WHERE namespace = ?2 AND kind = 'artifact' AND id = ?3",
        )
        .bind(&tampered)
        .bind(NS)
        .bind(&fx.candidate_id)
        .execute(&pool)
        .await
        .unwrap();
        pool.close().await;

        for (op, req) in [
            ("view.skills.list", json!({"profile_id": "tamper-cand"})),
            (
                "view.skills.search",
                json!({"profile_id": "tamper-cand", "query": "beta"}),
            ),
        ] {
            let err = run_view(&fx.dispatcher, op, req).await.unwrap_err();
            assert!(
                matches!(err, Error::Conflict(_)),
                "tampered candidate on {op} must return Conflict, got {err:?}"
            );
        }
        fx.store.close().await;
    }

    // Case C: pointer altered by 1 byte (breaks Admin content witness) -> 409 conflict.
    {
        let fx = setup_active_skill(
            "tamper-ptr",
            SkillSnapshot {
                content: "alpha beta rule".into(),
                applicability: "always".into(),
                counterexample: "never".into(),
                required_capabilities: vec![],
                dependencies: vec![],
            },
        )
        .await;
        let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}?mode=rw", fx.db_path.display()))
            .await
            .unwrap();
        let body: String = sqlx::query_scalar(
            "SELECT body FROM objects WHERE namespace = ?1 AND kind = 'pointer' AND id = ?2",
        )
        .bind(NS)
        .bind(&fx.pointer_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        let tampered = body.replacen("\"epoch\":1", "\"epoch\":2", 1);
        assert_ne!(body, tampered);
        sqlx::query(
            "UPDATE objects SET body = ?1 WHERE namespace = ?2 AND kind = 'pointer' AND id = ?3",
        )
        .bind(&tampered)
        .bind(NS)
        .bind(&fx.pointer_id)
        .execute(&pool)
        .await
        .unwrap();
        pool.close().await;

        for (op, req) in [
            ("view.skills.list", json!({"profile_id": "tamper-ptr"})),
            (
                "view.skills.search",
                json!({"profile_id": "tamper-ptr", "query": "alpha"}),
            ),
        ] {
            let err = run_view(&fx.dispatcher, op, req).await.unwrap_err();
            assert!(
                matches!(err, Error::Conflict(_)),
                "tampered pointer on {op} must return Conflict, got {err:?}"
            );
        }
        fx.store.close().await;
    }

    // Case D: release not Active (tampered to Superseded or bad witness) -> 409 conflict.
    {
        let fx = setup_active_skill(
            "tamper-rel",
            SkillSnapshot {
                content: "alpha beta rule".into(),
                applicability: "always".into(),
                counterexample: "never".into(),
                required_capabilities: vec![],
                dependencies: vec![],
            },
        )
        .await;
        let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}?mode=rw", fx.db_path.display()))
            .await
            .unwrap();
        let body: String = sqlx::query_scalar(
            "SELECT body FROM objects WHERE namespace = ?1 AND kind = 'release' AND id = ?2",
        )
        .bind(NS)
        .bind(&fx.release_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        let tampered = body.replacen("\"active\"", "\"superseded\"", 1);
        assert_ne!(body, tampered);
        sqlx::query(
            "UPDATE objects SET body = ?1 WHERE namespace = ?2 AND kind = 'release' AND id = ?3",
        )
        .bind(&tampered)
        .bind(NS)
        .bind(&fx.release_id)
        .execute(&pool)
        .await
        .unwrap();
        pool.close().await;

        for (op, req) in [
            ("view.skills.list", json!({"profile_id": "tamper-rel"})),
            (
                "view.skills.search",
                json!({"profile_id": "tamper-rel", "query": "alpha"}),
            ),
        ] {
            let err = run_view(&fx.dispatcher, op, req).await.unwrap_err();
            assert!(
                matches!(err, Error::Conflict(_)),
                "tampered release on {op} must return Conflict, got {err:?}"
            );
        }
        fx.store.close().await;
    }

    // Case D1b: validly Admin-witnessed release whose state is Superseded (not Active) -> 409 conflict.
    {
        let fx = setup_active_skill(
            "non-active-rel",
            SkillSnapshot {
                content: "alpha beta rule".into(),
                applicability: "always".into(),
                counterexample: "never".into(),
                required_capabilities: vec![],
                dependencies: vec![],
            },
        )
        .await;
        let mut s = fx.store.session().await.unwrap();
        let mut rel: PersistentRelease =
            s.need(&fx.admin, "release", &fx.release_id).await.unwrap();
        rel.state = PersistentReleaseState::Superseded;
        s.put(&fx.admin, "release", &rel.id, fx.admin.actor(), &rel)
            .await
            .unwrap();
        write_admin_witness(&mut s, &fx.admin, "release", &rel.id, &rel).await;
        s.commit().await.unwrap();

        for (op, req) in [
            ("view.skills.list", json!({"profile_id": "non-active-rel"})),
            (
                "view.skills.search",
                json!({"profile_id": "non-active-rel", "query": "alpha"}),
            ),
        ] {
            let err = run_view(&fx.dispatcher, op, req).await.unwrap_err();
            assert!(
                matches!(err, Error::Conflict(_)),
                "witnessed non-active release on {op} must return Conflict, got {err:?}"
            );
        }
        fx.store.close().await;
    }

    // Case D2: unreadable tombstone written for candidate -> 409 conflict.
    {
        let fx = setup_active_skill(
            "bad-tombstone",
            SkillSnapshot {
                content: "alpha beta rule".into(),
                applicability: "always".into(),
                counterexample: "never".into(),
                required_capabilities: vec![],
                dependencies: vec![],
            },
        )
        .await;
        let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}?mode=rw", fx.db_path.display()))
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO objects (namespace, kind, id, owner, body) \
             VALUES (?1, 'tombstone', ?2, 'admin-1', ?3)",
        )
        .bind(NS)
        .bind(&fx.candidate_id)
        .bind(json!({"id": fx.candidate_id, "schema_version": "rsia.bad_tombstone.v0"}).to_string())
        .execute(&pool)
        .await
        .unwrap();
        pool.close().await;

        for (op, req) in [
            ("view.skills.list", json!({"profile_id": "bad-tombstone"})),
            (
                "view.skills.search",
                json!({"profile_id": "bad-tombstone", "query": "alpha"}),
            ),
        ] {
            let err = run_view(&fx.dispatcher, op, req).await.unwrap_err();
            assert!(
                matches!(err, Error::Conflict(_)),
                "unreadable tombstone on {op} must return Conflict, got {err:?}"
            );
        }
        fx.store.close().await;
    }

    // Case E: production views code never touches skill_fts or replace_search_index.
    let views_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/dispatch/views");
    for entry in std::fs::read_dir(&views_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let src = std::fs::read_to_string(&path).unwrap();
            let prod = src.split("#[cfg(test)]").next().unwrap_or(&src);
            assert!(
                !prod.contains("skill_fts") && !prod.contains("replace_search_index"),
                "production view file {} must never reference skill_fts/replace_search_index",
                path.display()
            );
        }
    }
}

async fn read_object_json(db_path: &Path, kind: &str, id: &str) -> Value {
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}?mode=ro", db_path.display()))
        .await
        .unwrap();
    let body: String = sqlx::query_scalar(
        "SELECT body FROM objects WHERE namespace = ?1 AND kind = ?2 AND id = ?3",
    )
    .bind(NS)
    .bind(kind)
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    pool.close().await;
    serde_json::from_str(&body).unwrap()
}

async fn write_object_json_raw(
    db_path: &Path,
    kind: &str,
    id: &str,
    body: &Value,
    ignore_checks: bool,
) {
    let mut conn =
        sqlx::SqliteConnection::connect(&format!("sqlite://{}?mode=rw", db_path.display()))
            .await
            .unwrap();
    if ignore_checks {
        sqlx::query("PRAGMA ignore_check_constraints = ON")
            .execute(&mut conn)
            .await
            .unwrap();
    }
    let affected =
        sqlx::query("UPDATE objects SET body = ?1 WHERE namespace = ?2 AND kind = ?3 AND id = ?4")
            .bind(serde_json::to_string(body).unwrap())
            .bind(NS)
            .bind(kind)
            .bind(id)
            .execute(&mut conn)
            .await
            .unwrap()
            .rows_affected();
    assert_eq!(affected, 1, "expected 1 updated row for ({kind}, {id})");
    conn.close().await.unwrap();
}

async fn resign_pointer_witness(store: &Store, admin: &Context, id: &str, body: &Value) {
    let typed: PersistentProfilePointer = serde_json::from_value(body.clone()).unwrap();
    let mut s = store.session().await.unwrap();
    write_admin_witness(&mut s, admin, "pointer", id, &typed).await;
    s.commit().await.unwrap();
}

async fn resign_release_witness(store: &Store, admin: &Context, id: &str, body: &Value) {
    let typed: PersistentRelease = serde_json::from_value(body.clone()).unwrap();
    let mut s = store.session().await.unwrap();
    write_admin_witness(&mut s, admin, "release", id, &typed).await;
    s.commit().await.unwrap();
}

#[derive(Clone, Copy, Debug)]
enum SkillCorruption {
    // Pointer checks (re-signed so field checks are tested independently of witness)
    PointerIdMismatch,
    PointerProfileIdMismatch,
    PointerSchemaVersionMismatch,
    InactivePointerWithBundleDigest,
    ActivePointerMissingBundleDigest,
    // Release checks
    ReleaseMissing,
    ReleaseWitnessTamperedReportId,
    ReleaseIdMismatch,
    ReleaseSchemaVersionMismatch,
    ReleaseProfileIdMismatch,
    ReleaseBundleDigestMismatch,
    // Candidate checks
    CandidateMissing,
    CandidateIdMismatch,
    CandidateBundleDigestMismatch,
    CandidateProfileIdMismatch,
    CandidateNonBuiltinImproverStrategy,
    // Watermark & source-closure checks
    MissingRevokeWatermark,
    SourceClosureRevokedOnlyNotCandidateClosure,
    // Source run authority checks
    SourceRunBodyTamperedDigestUnchanged,
    SourceRunValidRebuiltDigestChanged,
    SourceRunMissing,
    SourceRunWrongSchemaVersion,
    // Bundle identity & digest checks
    BundleContentTamperedBreaksValidateIdentity,
    BundleValidDigestDiffersFromPointer,
}

/// Table-driven verification of every `load_active_profile_skill` invariant:
/// corrupts exactly ONE stored field/row at a time and asserts that both
/// `view.skills.list` and `view.skills.search` fail closed with `409 Conflict`
/// and leave the entire SQLite database and `PRAGMA data_version` unchanged.
#[tokio::test]
async fn load_active_profile_skill_corruption_table_returns_409_with_zero_writes() {
    let cases = [
        SkillCorruption::PointerIdMismatch,
        SkillCorruption::PointerProfileIdMismatch,
        SkillCorruption::PointerSchemaVersionMismatch,
        SkillCorruption::InactivePointerWithBundleDigest,
        SkillCorruption::ActivePointerMissingBundleDigest,
        SkillCorruption::ReleaseMissing,
        SkillCorruption::ReleaseWitnessTamperedReportId,
        SkillCorruption::ReleaseIdMismatch,
        SkillCorruption::ReleaseSchemaVersionMismatch,
        SkillCorruption::ReleaseProfileIdMismatch,
        SkillCorruption::ReleaseBundleDigestMismatch,
        SkillCorruption::CandidateMissing,
        SkillCorruption::CandidateIdMismatch,
        SkillCorruption::CandidateBundleDigestMismatch,
        SkillCorruption::CandidateProfileIdMismatch,
        SkillCorruption::CandidateNonBuiltinImproverStrategy,
        SkillCorruption::MissingRevokeWatermark,
        SkillCorruption::SourceClosureRevokedOnlyNotCandidateClosure,
        SkillCorruption::SourceRunBodyTamperedDigestUnchanged,
        SkillCorruption::SourceRunValidRebuiltDigestChanged,
        SkillCorruption::SourceRunMissing,
        SkillCorruption::SourceRunWrongSchemaVersion,
        SkillCorruption::BundleContentTamperedBreaksValidateIdentity,
        SkillCorruption::BundleValidDigestDiffersFromPointer,
    ];

    for (idx, case) in cases.into_iter().enumerate() {
        let profile_id = format!("corrupt-prof-{idx:02}");
        let fx = setup_active_skill(
            &profile_id,
            SkillSnapshot {
                content: "alpha beta verified skill rule".into(),
                applicability: "always apply".into(),
                counterexample: "never in dry run".into(),
                required_capabilities: vec![],
                dependencies: vec![],
            },
        )
        .await;

        // Sanity check: healthy fixture serves both views before the single corruption.
        let healthy = run_view(
            &fx.dispatcher,
            "view.skills.list",
            json!({"profile_id": profile_id}),
        )
        .await
        .unwrap();
        assert_eq!(healthy["items"].as_array().unwrap().len(), 1, "{case:?}");

        match case {
            SkillCorruption::PointerIdMismatch => {
                let mut ptr = read_object_json(&fx.db_path, "pointer", &fx.pointer_id).await;
                ptr["id"] = json!("profile-pointer-other");
                write_object_json_raw(&fx.db_path, "pointer", &fx.pointer_id, &ptr, true).await;
                resign_pointer_witness(&fx.store, &fx.admin, &fx.pointer_id, &ptr).await;
            }
            SkillCorruption::PointerProfileIdMismatch => {
                let mut ptr = read_object_json(&fx.db_path, "pointer", &fx.pointer_id).await;
                ptr["profile_id"] = json!("other-profile");
                write_object_json_raw(&fx.db_path, "pointer", &fx.pointer_id, &ptr, false).await;
                resign_pointer_witness(&fx.store, &fx.admin, &fx.pointer_id, &ptr).await;
            }
            SkillCorruption::PointerSchemaVersionMismatch => {
                let mut ptr = read_object_json(&fx.db_path, "pointer", &fx.pointer_id).await;
                ptr["schema_version"] = json!("wrong.profile_pointer.schema");
                write_object_json_raw(&fx.db_path, "pointer", &fx.pointer_id, &ptr, false).await;
                resign_pointer_witness(&fx.store, &fx.admin, &fx.pointer_id, &ptr).await;
            }
            SkillCorruption::InactivePointerWithBundleDigest => {
                let mut ptr = read_object_json(&fx.db_path, "pointer", &fx.pointer_id).await;
                ptr["active_release_id"] = Value::Null;
                assert!(ptr["active_bundle_digest"].is_string());
                write_object_json_raw(&fx.db_path, "pointer", &fx.pointer_id, &ptr, false).await;
                resign_pointer_witness(&fx.store, &fx.admin, &fx.pointer_id, &ptr).await;
            }
            SkillCorruption::ActivePointerMissingBundleDigest => {
                let mut ptr = read_object_json(&fx.db_path, "pointer", &fx.pointer_id).await;
                assert!(ptr["active_release_id"].is_string());
                ptr["active_bundle_digest"] = Value::Null;
                write_object_json_raw(&fx.db_path, "pointer", &fx.pointer_id, &ptr, false).await;
                resign_pointer_witness(&fx.store, &fx.admin, &fx.pointer_id, &ptr).await;
            }
            SkillCorruption::ReleaseMissing => {
                let pool = sqlx::SqlitePool::connect(&format!(
                    "sqlite://{}?mode=rw",
                    fx.db_path.display()
                ))
                .await
                .unwrap();
                sqlx::query(
                    "DELETE FROM objects WHERE namespace = ?1 AND kind = 'release' AND id = ?2",
                )
                .bind(NS)
                .bind(&fx.release_id)
                .execute(&pool)
                .await
                .unwrap();
                pool.close().await;
            }
            SkillCorruption::ReleaseWitnessTamperedReportId => {
                // Alter only `report_id` (not checked by release field comparisons)
                // without re-signing the Admin content witness: caught solely by
                // `require_admin_content_witness(tx, "release", ...)`.
                let mut rel = read_object_json(&fx.db_path, "release", &fx.release_id).await;
                rel["report_id"] = json!("rep-tampered-without-witness");
                write_object_json_raw(&fx.db_path, "release", &fx.release_id, &rel, false).await;
            }
            SkillCorruption::ReleaseIdMismatch => {
                let mut rel = read_object_json(&fx.db_path, "release", &fx.release_id).await;
                rel["id"] = json!("rel-other-id");
                write_object_json_raw(&fx.db_path, "release", &fx.release_id, &rel, true).await;
                resign_release_witness(&fx.store, &fx.admin, &fx.release_id, &rel).await;
            }
            SkillCorruption::ReleaseSchemaVersionMismatch => {
                let mut rel = read_object_json(&fx.db_path, "release", &fx.release_id).await;
                rel["schema_version"] = json!("wrong.persistent_release.schema");
                write_object_json_raw(&fx.db_path, "release", &fx.release_id, &rel, false).await;
                resign_release_witness(&fx.store, &fx.admin, &fx.release_id, &rel).await;
            }
            SkillCorruption::ReleaseProfileIdMismatch => {
                let mut rel = read_object_json(&fx.db_path, "release", &fx.release_id).await;
                rel["profile_id"] = json!("other-profile");
                write_object_json_raw(&fx.db_path, "release", &fx.release_id, &rel, false).await;
                resign_release_witness(&fx.store, &fx.admin, &fx.release_id, &rel).await;
            }
            SkillCorruption::ReleaseBundleDigestMismatch => {
                let mut rel = read_object_json(&fx.db_path, "release", &fx.release_id).await;
                rel["bundle_digest"] = json!(d("mismatched-release-bundle-digest"));
                write_object_json_raw(&fx.db_path, "release", &fx.release_id, &rel, false).await;
                resign_release_witness(&fx.store, &fx.admin, &fx.release_id, &rel).await;
            }
            SkillCorruption::CandidateMissing => {
                let pool = sqlx::SqlitePool::connect(&format!(
                    "sqlite://{}?mode=rw",
                    fx.db_path.display()
                ))
                .await
                .unwrap();
                sqlx::query(
                    "DELETE FROM objects WHERE namespace = ?1 AND kind = 'artifact' AND id = ?2",
                )
                .bind(NS)
                .bind(&fx.candidate_id)
                .execute(&pool)
                .await
                .unwrap();
                pool.close().await;
            }
            SkillCorruption::CandidateIdMismatch => {
                let mut cand = read_object_json(&fx.db_path, "artifact", &fx.candidate_id).await;
                cand["id"] = json!("cand-other-id");
                write_object_json_raw(&fx.db_path, "artifact", &fx.candidate_id, &cand, true).await;
            }
            SkillCorruption::CandidateBundleDigestMismatch => {
                // Replace both `candidate.bundle` and `candidate.bundle_digest`
                // with a valid second bundle for the same profile so
                // `candidate.current()` / `validate_content()` succeeds, and
                // only the active-pointer bundle_digest comparison catches it.
                let second_bundle = build_bundle(
                    &profile_id,
                    SkillSnapshot {
                        content: "second valid skill bundle".into(),
                        applicability: "always apply".into(),
                        counterexample: "never in dry run".into(),
                        required_capabilities: vec![],
                        dependencies: vec![],
                    },
                );
                let mut cand = read_object_json(&fx.db_path, "artifact", &fx.candidate_id).await;
                assert_ne!(
                    cand["bundle_digest"].as_str().unwrap(),
                    second_bundle.digest
                );
                cand["bundle_digest"] = json!(second_bundle.digest);
                cand["parent_digest"] = json!(second_bundle.parent_digest);
                cand["bundle"] = serde_json::to_value(&second_bundle).unwrap();
                write_object_json_raw(&fx.db_path, "artifact", &fx.candidate_id, &cand, false)
                    .await;
            }
            SkillCorruption::CandidateProfileIdMismatch => {
                // Build a valid bundle for `"other-profile"` and align
                // candidate/release/pointer bundle digests (with valid Admin
                // witnesses) so `candidate.current()` and bundle_digest checks
                // both pass and only `current.profile_id != profile_id` rejects it.
                let other_bundle = build_bundle(
                    "other-profile",
                    SkillSnapshot {
                        content: "alpha beta verified skill rule".into(),
                        applicability: "always apply".into(),
                        counterexample: "never in dry run".into(),
                        required_capabilities: vec![],
                        dependencies: vec![],
                    },
                );
                let mut cand = read_object_json(&fx.db_path, "artifact", &fx.candidate_id).await;
                cand["profile_id"] = json!("other-profile");
                cand["bundle_digest"] = json!(other_bundle.digest);
                cand["parent_digest"] = json!(other_bundle.parent_digest);
                cand["bundle"] = serde_json::to_value(&other_bundle).unwrap();
                write_object_json_raw(&fx.db_path, "artifact", &fx.candidate_id, &cand, false)
                    .await;

                let mut rel = read_object_json(&fx.db_path, "release", &fx.release_id).await;
                rel["bundle_digest"] = json!(other_bundle.digest);
                write_object_json_raw(&fx.db_path, "release", &fx.release_id, &rel, false).await;
                resign_release_witness(&fx.store, &fx.admin, &fx.release_id, &rel).await;

                let mut ptr = read_object_json(&fx.db_path, "pointer", &fx.pointer_id).await;
                ptr["active_bundle_digest"] = json!(other_bundle.digest);
                write_object_json_raw(&fx.db_path, "pointer", &fx.pointer_id, &ptr, false).await;
                resign_pointer_witness(&fx.store, &fx.admin, &fx.pointer_id, &ptr).await;
            }
            SkillCorruption::CandidateNonBuiltinImproverStrategy => {
                // Mutate `bundle.improver` to a valid non-builtin strategy and
                // recompute `bundle.digest` + update pointer/release/candidate
                // digests & Admin witnesses so `validate_identity()` would pass
                // and only `require_builtin_parent_strategy` rejects it.
                let mut cand = read_object_json(&fx.db_path, "artifact", &fx.candidate_id).await;
                let mut bundle: ResolvedBundleV3 =
                    serde_json::from_value(cand["bundle"].clone()).unwrap();
                bundle.improver.instruction = "Non-builtin custom improver strategy.".into();
                let new_digest = resolved_bundle_digest_v3(&bundle).unwrap();
                bundle.digest = new_digest.clone();
                cand["bundle"] = serde_json::to_value(&bundle).unwrap();
                cand["bundle_digest"] = json!(new_digest);
                write_object_json_raw(&fx.db_path, "artifact", &fx.candidate_id, &cand, false)
                    .await;

                let mut rel = read_object_json(&fx.db_path, "release", &fx.release_id).await;
                rel["bundle_digest"] = json!(new_digest);
                write_object_json_raw(&fx.db_path, "release", &fx.release_id, &rel, false).await;
                resign_release_witness(&fx.store, &fx.admin, &fx.release_id, &rel).await;

                let mut ptr = read_object_json(&fx.db_path, "pointer", &fx.pointer_id).await;
                ptr["active_bundle_digest"] = json!(new_digest);
                write_object_json_raw(&fx.db_path, "pointer", &fx.pointer_id, &ptr, false).await;
                resign_pointer_witness(&fx.store, &fx.admin, &fx.pointer_id, &ptr).await;
            }
            SkillCorruption::MissingRevokeWatermark => {
                let pool = sqlx::SqlitePool::connect(&format!(
                    "sqlite://{}?mode=rw",
                    fx.db_path.display()
                ))
                .await
                .unwrap();
                sqlx::query("DELETE FROM revoke_watermark WHERE namespace = ?1")
                    .bind(NS)
                    .execute(&pool)
                    .await
                    .unwrap();
                pool.close().await;
            }
            SkillCorruption::SourceClosureRevokedOnlyNotCandidateClosure => {
                // Drop candidate's dependency edges so candidate-closure upstream
                // scan sees nothing, leave watermark equal to candidate's watermark
                // and leave the `run` object intact, and plant a valid run tombstone
                // for `source_run_id`: only the source-roots closure check catches it.
                let pool = sqlx::SqlitePool::connect(&format!(
                    "sqlite://{}?mode=rw",
                    fx.db_path.display()
                ))
                .await
                .unwrap();
                sqlx::query(
                    "DELETE FROM dependencies WHERE namespace = ?1 AND (src_id = ?2 OR dst_id = ?2)",
                )
                .bind(NS)
                .bind(&fx.candidate_id)
                .execute(&pool)
                .await
                .unwrap();
                let tombstone = json!({
                    "id": fx.source_run_id,
                    "schema_version": REVOKE_TOMBSTONE_SCHEMA,
                    "source_kind": "run",
                    "reason": "source-only closure test",
                    "watermark_seq": 1,
                    "watermark_digest": d("wm"),
                    "created_at": 1_700_000_050,
                });
                sqlx::query(
                    "INSERT INTO objects (namespace, kind, id, owner, body) \
                     VALUES (?1, 'tombstone', ?2, 'admin-1', ?3)",
                )
                .bind(NS)
                .bind(&fx.source_run_id)
                .bind(tombstone.to_string())
                .execute(&pool)
                .await
                .unwrap();
                pool.close().await;
            }
            SkillCorruption::SourceRunBodyTamperedDigestUnchanged => {
                // Tamper `record.body` bytes while keeping `trace.source_digest`
                // identical to `source.content_digest`: caught solely by
                // `StoredTraceAuthority::validate()`.
                let mut run = read_object_json(&fx.db_path, "run", &fx.source_run_id).await;
                let body = run["record"]["body"].as_array_mut().unwrap();
                let first = body[0].as_u64().unwrap();
                body[0] = json!((first + 1) % 128);
                write_object_json_raw(&fx.db_path, "run", &fx.source_run_id, &run, false).await;
            }
            SkillCorruption::SourceRunValidRebuiltDigestChanged => {
                // Replace stored source run with a DIFFERENT valid `StoredTraceAuthority`
                // (so `authority.validate()` passes), whose `trace.source_digest`
                // differs from `candidate.sources[0].content_digest`: caught solely
                // by the `authority.trace.source_digest != source.content_digest` check.
                let replacement = authority(
                    &fx.source_run_id,
                    "different valid trusted source trace body",
                );
                replacement.validate().unwrap();
                let val = serde_json::to_value(&replacement).unwrap();
                write_object_json_raw(&fx.db_path, "run", &fx.source_run_id, &val, false).await;
            }
            SkillCorruption::SourceRunMissing => {
                let pool = sqlx::SqlitePool::connect(&format!(
                    "sqlite://{}?mode=rw",
                    fx.db_path.display()
                ))
                .await
                .unwrap();
                sqlx::query(
                    "DELETE FROM objects WHERE namespace = ?1 AND kind = 'run' AND id = ?2",
                )
                .bind(NS)
                .bind(&fx.source_run_id)
                .execute(&pool)
                .await
                .unwrap();
                pool.close().await;
            }
            SkillCorruption::SourceRunWrongSchemaVersion => {
                let mut run = read_object_json(&fx.db_path, "run", &fx.source_run_id).await;
                run["schema_version"] = json!("wrong.optimization_source.schema");
                write_object_json_raw(&fx.db_path, "run", &fx.source_run_id, &run, false).await;
            }
            SkillCorruption::BundleContentTamperedBreaksValidateIdentity => {
                let mut cand = read_object_json(&fx.db_path, "artifact", &fx.candidate_id).await;
                cand["bundle"]["skill"]["content"] = json!("tampered skill content");
                write_object_json_raw(&fx.db_path, "artifact", &fx.candidate_id, &cand, false)
                    .await;
            }
            SkillCorruption::BundleValidDigestDiffersFromPointer => {
                // Replace `candidate.bundle` with a valid second bundle whose own
                // `bundle.digest` passes `validate_identity()`, while leaving
                // `candidate.bundle_digest`, release, and pointer on the original
                // digest: caught solely by `current.bundle.digest != expected_bundle_digest`.
                let second_bundle = build_bundle(
                    &profile_id,
                    SkillSnapshot {
                        content: "second valid skill bundle".into(),
                        applicability: "always apply".into(),
                        counterexample: "never in dry run".into(),
                        required_capabilities: vec![],
                        dependencies: vec![],
                    },
                );
                let mut cand = read_object_json(&fx.db_path, "artifact", &fx.candidate_id).await;
                assert_ne!(
                    cand["bundle_digest"].as_str().unwrap(),
                    second_bundle.digest
                );
                cand["bundle"] = serde_json::to_value(&second_bundle).unwrap();
                write_object_json_raw(&fx.db_path, "artifact", &fx.candidate_id, &cand, false)
                    .await;
            }
        }

        let before = snapshot_db(&fx.db_path).await;
        assert_eq!(before.0, 0, "{case:?}: skill_fts must remain empty");
        let mut watcher = watch(&fx.db_path).await;
        let dv_before = data_version(&mut watcher).await;

        for (op, req) in [
            ("view.skills.list", json!({"profile_id": profile_id})),
            (
                "view.skills.search",
                json!({"profile_id": profile_id, "query": "alpha"}),
            ),
        ] {
            let err = run_view(&fx.dispatcher, op, req).await.unwrap_err();
            assert!(
                matches!(err, Error::Conflict(_)),
                "{case:?} on {op} must return 409 Conflict, got {err:?}"
            );
        }

        assert_eq!(
            data_version(&mut watcher).await,
            dv_before,
            "{case:?}: PRAGMA data_version must not advance"
        );
        assert_eq!(
            snapshot_db(&fx.db_path).await,
            before,
            "{case:?}: full-database snapshot must remain unchanged"
        );
        watcher.close().await.unwrap();
        fx.store.close().await;
    }
}
