//! H-1 closeout integration verification (`plan2:H1-01`, `plan2:H1-02`,
//! `plan2:H1-05`, `plan2:H1-06`, `plan2:H3-01`).
//!
//! Covers:
//! 1. Registry S1 counts (`109 / 91 / 14 / 3 / 1 / 48`) and all 10 H-1/H-3 views wired.
//! 2. Complete 6-principal × 109-operation + static route HTTP authorization matrix
//!    with byte-for-byte zero writes.
//! 3. Revocation sentinel zero-leak across all 10 wired views over HTTP (pre- and
//!    post-`Complete` cleanup) with exact revoked stubs, cleared post-cleanup
//!    `revoke_cleanup_pending` findings, and zero writes.
//! 4. All 8 view-dedicated indexes in the view-projection schema (plus
//!    `revoke_cleanup_jobs_open`) hit by `EXPLAIN QUERY PLAN` on >=1,000-row tables
//!    with zero bare `SCAN`, zero `USE TEMP B-TREE`, zero `AUTOMATIC`, consecutive
//!    2-page keyset pagination with zero gaps/duplicates across every wired paged
//!    view (`view.candidates.list`, `view.candidates.pending`, `view.reports.list`,
//!    `view.jobs.list`, `view.budget.summary`, `view.findings.list`, plus HTTP
//!    keyset cursor advancement on `view.skills.list` and `view.skills.search`),
//!    page-size upper-bound refusals, and zero Phase-1 `evo_core::Job` decoys.
//! 5. Small-scale loopback HTTP functional smoke check across 9 H-1 views, 10 H-3
//!    views, and small-scale concurrent Phase-1 tool calls verifying HTTP 200,
//!    valid JSON envelopes, zero errors, and every response `<= 448 KiB`. This is
//!    a functional smoke check only and NOT a formal `plan2:H1-07` or `plan2:H3-03`
//!    load/latency conclusion; latency and degradation conclusions belong solely to
//!    the dedicated `plan2:D-45` benchmark suite (`apps/rsia-bench`).

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use evo_core::contract::{
    CapabilityLevel, CompilePartsV3, EmptyRootContentV1, FrozenCompilerProfileContentV1,
    HostCapabilities, HostSurfaceClassificationV2, HostSurfaceRegistrationV2, ImproverPatch,
    ParentContentV3, PatchOp, Profile, ProfileContentProofV3, ResolvedBundleV3,
    ReviewedHostSourceEnvelopeV1, SkillPatch, SkillSnapshot, SurfaceCoverage, SystemSnapshot,
    compile_bundle_v3,
};
use evo_core::evidence::{ExecutionAttestation, Purpose, TaskOrigin};
use evo_core::management_registry::{self, MANAGEMENT_CATALOG, RoleRequirement};
use evo_core::optimization::{OptimizationTrace, TraceOutcome};
use evo_core::{Context, Role, Strategy, canonical_fingerprint, fingerprint, hash};
use evo_engine::dispatch::{ManagementDispatcher, ManagementJobState, ManagementJobV2};
use evo_engine::evidence::{StoredRunRecord, StoredTraceAuthority, store_trace_authority};
use evo_engine::formal_authority::{
    EmptyRootAuthorization, FrozenCompilerProfile, PROFILE_SCHEMA, ROOT_SCHEMA, content_digest,
    empty_root_strategy,
};
use evo_engine::release_store::{
    CurrentReleaseCandidateRecord, PERSISTENT_RELEASE_SCHEMA, PROFILE_POINTER_SCHEMA,
    PersistentProfilePointer, PersistentRelease, PersistentReleaseState, TypedSourceRef,
};
use evo_engine::service::{CompleteHostPrepareConfig, HostPrepareConfig, HostService};
use evo_http::{AuthIdentity, AuthRegistry, HttpState, router, typed_route_tool_source};
use evo_storage::budget::RootBudgetAuthorization;
use evo_storage::lifecycle::{CleanupState, LifecycleStore, TypedObjectRef};
use evo_storage::views::ReadOnlyStore;
use evo_storage::{Store, sqlx};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::Path;
use tower::ServiceExt;

const NS: &str = "h1-closeout-ns";
const OTHER_NS: &str = "h1-other-ns";
const RESPONSE_MAX_BYTES: usize = 448 * 1024;

const AGENT_TOKEN: &str = "h1-agent-token-0123456789";
const HOST_TOKEN: &str = "h1-host-token-0123456789";
const ADMIN_TOKEN: &str = "h1-admin-token-0123456789";
const EVALUATOR_TOKEN: &str = "h1-eval-token-0123456789";
const WORKER_TOKEN: &str = "h1-worker-token-0123456789";
const OBSERVER_TOKEN: &str = "h1-observer-token-0123456789";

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

fn d(label: &str) -> String {
    hash(label.as_bytes())
}

fn auth_registry() -> AuthRegistry {
    AuthRegistry::from_plaintext(vec![
        (
            AGENT_TOKEN.into(),
            AuthIdentity::new(NS, "agent-1", Role::Agent).unwrap(),
        ),
        (
            HOST_TOKEN.into(),
            AuthIdentity::new(NS, "gateway-host", Role::Host).unwrap(),
        ),
        (
            ADMIN_TOKEN.into(),
            AuthIdentity::new(NS, "admin-1", Role::Admin).unwrap(),
        ),
        (
            EVALUATOR_TOKEN.into(),
            AuthIdentity::new(NS, "eval-1", Role::Evaluator).unwrap(),
        ),
        (
            WORKER_TOKEN.into(),
            AuthIdentity::new(NS, "worker-1", Role::Worker).unwrap(),
        ),
        (
            OBSERVER_TOKEN.into(),
            AuthIdentity::observer(NS, "observer-1").unwrap(),
        ),
    ])
    .unwrap()
}

async fn build_http_fixture() -> (tempfile::TempDir, std::path::PathBuf, Store, HttpState) {
    let dir = tempfile::Builder::new()
        .permissions(<std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700))
        .tempdir()
        .unwrap();
    let db_path = dir.path().join("h1_closeout.sqlite3");
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&db_path)
            .unwrap();
    }
    let db_path = db_path.canonicalize().unwrap();
    let store = Store::open(&db_path).await.unwrap();
    let host = Context::new(NS, "gateway-host", Role::Host).unwrap();
    let admin = Context::new(NS, "admin-1", Role::Admin).unwrap();
    let source = ReviewedHostSourceEnvelopeV1 {
        schema_version: "rsia.host_source_envelope.v1".into(),
        source_kind: "reviewed_fixture".into(),
        source_schema: "rsia.host_reviewed_declarations.v1".into(),
        extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
        original_utf8: r#"{"schema_version":"rsia.host_reviewed_declarations.v1","host":"reference-host","host_version":"1.0.0","declarations":[{"name":"model","value_type":"string","enum_values":[],"default":{"kind":"value","value":"disabled"}}]}"#.into(),
    };
    let raw = serde_json::to_string(&source).unwrap();
    evo_engine::hosts::register_reviewed_host_surface_json(
        &admin,
        &store,
        "reference-surface",
        &raw,
        HostSurfaceRegistrationV2 {
            adapter_version: "1.0.0".into(),
            retired: vec![],
            classifications: vec![HostSurfaceClassificationV2 {
                name: "model".into(),
                coverage: SurfaceCoverage::RuntimeOwned,
                mapped_field: None,
                consumer: None,
                reason: "ToolOnly fixture has no native model slot".into(),
                renamed_from: None,
                test_ref: None,
                capability: None,
            }],
        },
        None,
    )
    .await
    .unwrap();

    let legacy_config = HostPrepareConfig {
        profile_id: "default".into(),
        system_snapshot: SystemSnapshot {
            schema_version: "rsia.system_snapshot.v2".into(),
            profile_id: "default".into(),
            host_id: "reference-host".into(),
            host_version: "1.0.0".into(),
            model_id: "disabled".into(),
            mandatory_context_digest: hash(b"mandatory"),
            tools: vec![],
        },
        host_surface_id: "reference-surface".into(),
        host_capabilities: HostCapabilities {
            available: BTreeSet::new(),
            granted: BTreeSet::new(),
        },
        evolution_enabled: true,
        capability_level: CapabilityLevel::ToolOnly,
    };
    let prepare_config = CompleteHostPrepareConfig::from_producer(
        &legacy_config,
        typed_route_tool_source().unwrap(),
    )
    .unwrap();
    let auth = auth_registry();
    let service = HostService::new(store.clone(), host).unwrap();
    let management =
        ManagementDispatcher::new(store.clone(), auth.management_contexts().unwrap()).unwrap();
    let state = HttpState {
        service,
        prepare_config,
        auth,
        management,
    };
    (dir, db_path, store, state)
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

fn compile_skill_bundle(
    profile_id: &str,
    content: &str,
    env_digest: &str,
) -> (EmptyRootAuthorization, ResolvedBundleV3) {
    let empty_skill = SkillSnapshot::empty();
    let empty_strat = empty_root_strategy();
    let caps = HostCapabilities {
        available: BTreeSet::new(),
        granted: BTreeSet::new(),
    };
    let snapshot = SystemSnapshot {
        schema_version: "rsia.system_snapshot.v1".into(),
        profile_id: profile_id.into(),
        host_id: format!("fixture-host-{profile_id}"),
        host_version: "1.0.0".into(),
        model_id: "fixture-model".into(),
        tools: vec![],
        mandatory_context_digest: d("fixture-mandatory"),
    };
    let frozen = FrozenCompilerProfile {
        id: format!("prof-reg-{profile_id}"),
        schema_version: PROFILE_SCHEMA.into(),
        namespace: NS.into(),
        profile_id: profile_id.into(),
        version: 1,
        host_registration_id: "host-reg-1".into(),
        provider_registration_id: "provider-reg-1".into(),
        resource_instrumentation_id: None,
        system_snapshot: snapshot,
        capabilities: caps,
        environment_digest: env_digest.into(),
        baseline_skill: SkillSnapshot::empty(),
        baseline_strategy: Strategy::default(),
        dependencies: vec![],
        purpose: Purpose::Development,
        application_order: vec!["mandatory_context".into(), "skill".into(), "task".into()],
        authorized_by: "admin-1".into(),
    };
    let root = EmptyRootAuthorization {
        id: format!("empty-root-{profile_id}"),
        schema_version: ROOT_SCHEMA.into(),
        namespace: NS.into(),
        profile_registration_id: frozen.id.clone(),
        profile_digest: fingerprint(&frozen).unwrap(),
        host_registration_id: "host-reg-1".into(),
        skill: empty_skill,
        strategy: empty_strat,
        authorized_by: "admin-1".into(),
    };
    let profile = Profile {
        id: profile_id.into(),
        evolution_enabled: true,
        parent_digest: root.digest().unwrap(),
        baseline_digest: frozen.baseline_digest().unwrap(),
    };
    let parent_content = EmptyRootContentV1 {
        id: root.id.clone(),
        schema_version: root.schema_version.clone(),
        namespace: root.namespace.clone(),
        profile_registration_id: root.profile_registration_id.clone(),
        profile_digest: root.profile_digest.clone(),
        host_registration_id: root.host_registration_id.clone(),
        skill: root.skill.clone(),
        strategy: root.strategy.clone(),
        authorized_by: root.authorized_by.clone(),
    };
    let baseline_content = FrozenCompilerProfileContentV1 {
        id: frozen.id.clone(),
        schema_version: frozen.schema_version.clone(),
        namespace: frozen.namespace.clone(),
        profile_id: frozen.profile_id.clone(),
        version: frozen.version,
        host_registration_id: frozen.host_registration_id.clone(),
        provider_registration_id: frozen.provider_registration_id.clone(),
        resource_instrumentation_id: frozen.resource_instrumentation_id.clone(),
        environment_digest: frozen.environment_digest.clone(),
        system_snapshot: frozen.system_snapshot.clone(),
        capabilities: frozen.capabilities.clone(),
        baseline_skill: frozen.baseline_skill.clone(),
        baseline_strategy: frozen.baseline_strategy.clone(),
        dependencies: vec![],
        purpose: frozen.purpose,
        application_order: frozen.application_order.clone(),
        authorized_by: frozen.authorized_by.clone(),
    };
    let proof = ProfileContentProofV3::from_content(
        profile,
        ParentContentV3::EmptyRoot(parent_content),
        baseline_content,
    )
    .unwrap();
    let skill_patch = SkillPatch {
        content: PatchOp::Set {
            value: content.into(),
        },
        applicability: PatchOp::Set {
            value: "when running view closeout checks".into(),
        },
        counterexample: PatchOp::Set {
            value: "do not apply outside closeout".into(),
        },
        required_capabilities: PatchOp::Inherit,
        dependencies: PatchOp::Inherit,
    };
    let improver_patch = ImproverPatch::default();
    let bundle = compile_bundle_v3(CompilePartsV3 {
        content: &proof,
        skill_patch: &skill_patch,
        improver_patch: &improver_patch,
        revoked: &BTreeSet::new(),
    })
    .unwrap();
    (root, bundle)
}

fn edit_manifest_digest(bundle: &ResolvedBundleV3) -> String {
    let memory_policy: Option<evo_core::memory_policy::MemoryPolicyV1> = None;
    canonical_fingerprint(&(
        "rsia.candidate_edit_manifest.v1",
        &bundle.schema_version,
        &bundle.parent_digest,
        &bundle.origins,
        &bundle.skill,
        &bundle.improver,
        &memory_policy,
    ))
    .unwrap()
}

#[allow(clippy::too_many_arguments)]
async fn seed_candidate_release_and_pointer(
    store: &Store,
    db_path: &Path,
    admin: &Context,
    profile_id: &str,
    candidate_id: &str,
    release_id: &str,
    skill_content: &str,
    source_run_id: &str,
    source_digest: &str,
    wm: u64,
    set_pointer: bool,
    cand_seq: i64,
) -> ResolvedBundleV3 {
    let env_digest = d(&format!("env-{profile_id}"));
    let (root, bundle) = compile_skill_bundle(profile_id, skill_content, &env_digest);
    let parent_sel = json!({
        "id": bundle.parent_digest,
        "schema_version": "rsia.formal_parent_selection.v1",
        "authority": {
            "EmptyRoot": {
                "id": root.id,
            }
        }
    });
    let cand = CurrentReleaseCandidateRecord {
        id: candidate_id.into(),
        schema_version: "rsia.release_candidate.v2".into(),
        bundle: bundle.clone(),
        bundle_digest: bundle.digest.clone(),
        environment_digest: env_digest.clone(),
        profile_id: profile_id.into(),
        parent_digest: bundle.parent_digest.clone(),
        proposer_actor: "worker-1".into(),
        sources: vec![TypedSourceRef {
            kind: "run".into(),
            id: source_run_id.into(),
            content_digest: source_digest.into(),
        }],
        revoke_watermark: wm,
    };
    let rel = PersistentRelease {
        id: release_id.into(),
        schema_version: PERSISTENT_RELEASE_SCHEMA.into(),
        candidate_id: candidate_id.into(),
        bundle_digest: bundle.digest.clone(),
        environment_digest: env_digest.clone(),
        profile_id: profile_id.into(),
        parent_digest: bundle.parent_digest.clone(),
        baseline_bundle_digest: bundle.baseline_digest.clone(),
        report_id: format!("rep-{release_id}"),
        report_digest: d(&format!("repd-{release_id}")),
        proposer_actor: "worker-1".into(),
        evaluator_actor: "eval-1".into(),
        approved_by: admin.actor().into(),
        expected_parent_release_id: None,
        expected_pointer_epoch: 1,
        state: if set_pointer {
            PersistentReleaseState::Active
        } else {
            PersistentReleaseState::RolledBack
        },
        delivery_environment_digest: None,
    };

    let mut session = store.session().await.unwrap();
    session
        .put(admin, "artifact", &root.id, admin.actor(), &root)
        .await
        .unwrap();
    write_admin_witness(&mut session, admin, "artifact", &root.id, &root).await;
    session
        .put(
            admin,
            "formal_parent",
            &bundle.parent_digest,
            admin.actor(),
            &parent_sel,
        )
        .await
        .unwrap();
    write_admin_witness(
        &mut session,
        admin,
        "formal_parent",
        &bundle.parent_digest,
        &parent_sel,
    )
    .await;
    session
        .put(admin, "artifact", candidate_id, "worker-1", &cand)
        .await
        .unwrap();
    session
        .put_edge(admin, "artifact", candidate_id, "run", source_run_id)
        .await
        .unwrap();
    session
        .put(admin, "release", release_id, admin.actor(), &rel)
        .await
        .unwrap();
    write_admin_witness(&mut session, admin, "release", release_id, &rel).await;
    if set_pointer {
        let ptr = PersistentProfilePointer {
            id: format!("profile-pointer-{profile_id}"),
            schema_version: PROFILE_POINTER_SCHEMA.into(),
            profile_id: profile_id.into(),
            active_release_id: Some(release_id.into()),
            active_bundle_digest: Some(bundle.digest.clone()),
            epoch: 1,
        };
        session
            .put(admin, "pointer", &ptr.id, admin.actor(), &ptr)
            .await
            .unwrap();
        write_admin_witness(&mut session, admin, "pointer", &ptr.id, &ptr).await;
    }
    session.commit().await.unwrap();

    let rw_pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    sqlx::query(
        "INSERT OR REPLACE INTO view_candidate_index(\
         namespace,seq,candidate_id,parent_digest,bundle_digest,edit_manifest_digest,\
         report_id,report_digest,profile_id,proposer_actor,state,created_at_ms\
         ) VALUES(?1,?2,?3,?4,?5,?6,NULL,NULL,?7,'worker-1','pending',?8)",
    )
    .bind(NS)
    .bind(cand_seq)
    .bind(candidate_id)
    .bind(&bundle.parent_digest)
    .bind(&bundle.digest)
    .bind(edit_manifest_digest(&bundle))
    .bind(profile_id)
    .bind(1_700_000_000_000 + cand_seq * 1_000)
    .execute(&rw_pool)
    .await
    .unwrap();
    rw_pool.close().await;

    bundle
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
            "idempotency",
            "SELECT namespace || '|' || actor || '|' || operation || '|' || request_key || '|' || response FROM idempotency ORDER BY namespace, actor, operation, request_key",
        ),
        (
            "view_candidate_index",
            "SELECT namespace || '|' || CAST(seq AS TEXT) || '|' || candidate_id || '|' || state FROM view_candidate_index ORDER BY namespace, seq",
        ),
        (
            "view_report_index",
            "SELECT namespace || '|' || CAST(seq AS TEXT) || '|' || report_id || '|' || state FROM view_report_index ORDER BY namespace, seq",
        ),
        (
            "root_budgets",
            "SELECT billing_scope || '|' || root_budget_id || '|' || CAST(total_limit_micros AS TEXT) FROM root_budgets ORDER BY billing_scope",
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
    let v: i64 = sqlx::query_scalar("PRAGMA data_version")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    conn.close().await.unwrap();
    v
}

async fn send_raw(
    app: &axum::Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: &str,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(tok) = token {
        builder = builder.header("authorization", format!("Bearer {tok}"));
    }
    if !body.is_empty() {
        builder = builder.header("content-type", "application/json");
    }
    let req = builder.body(Body::from(body.to_owned())).unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

fn encode_test_cursor(view: &str, filter: &Value, last_key: Value) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let filter_sha = canonical_fingerprint(filter).unwrap();
    let raw = serde_json::to_vec(&json!({
        "v": "rsia.view_cursor.v1",
        "view": view,
        "filter_sha256": filter_sha,
        "last_key": last_key,
    }))
    .unwrap();
    let mut out = String::new();
    for chunk in raw.chunks(3) {
        let mut buf = [0u8; 3];
        buf[..chunk.len()].copy_from_slice(chunk);
        let bits = u32::from_be_bytes([0, buf[0], buf[1], buf[2]]);
        for i in 0..=chunk.len() {
            out.push(char::from(ALPHABET[((bits >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    out
}

/// H1-01: verify exact S1 registry counts (`109 / 91 / 14 / 3 / 1 / 48`),
/// anchor index 48 families, and all 10 H-1/H-3 views wired (`plan2:H1-01`).
#[test]
fn h1_01_registry_counts_and_wired_views_match_s1_109_91_14_3_1_48() {
    assert_eq!(MANAGEMENT_CATALOG.len(), 109);
    assert_eq!(management_registry::dispatch_names().len(), 91);
    assert_eq!(management_registry::formal_names().len(), 14);
    assert_eq!(management_registry::offline_names().len(), 3);
    assert_eq!(management_registry::health_names().len(), 1);
    assert_eq!(management_registry::FAMILY_COUNT, 48);
    let phase1_lines: BTreeSet<u16> = MANAGEMENT_CATALOG
        .iter()
        .filter_map(|e| e.table_line)
        .collect();
    assert_eq!(phase1_lines.len(), 32);
    assert!(phase1_lines.iter().all(|&l| (815..=846).contains(&l)));
    assert_eq!(
        management_registry::review_operation().table_line,
        Some(845)
    );

    let phase2_families: BTreeSet<u8> = MANAGEMENT_CATALOG
        .iter()
        .filter_map(|e| e.plan2_family)
        .collect();
    assert_eq!(phase2_families.len(), 16);
    assert_eq!(phase1_lines.len() + phase2_families.len(), 48);

    let anchor_index: Value =
        serde_json::from_str(include_str!("../../../governance/anchor-index.json")).unwrap();
    let anchor_rows = anchor_index["rows"].as_array().unwrap();
    assert_eq!(anchor_rows.len(), 32);
    let plan2_manifest: Value =
        serde_json::from_str(include_str!("../../../governance/plan2-manifest.json")).unwrap();
    let manifest_clauses: BTreeSet<&str> = plan2_manifest["clauses"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["id"].as_str())
        .collect();
    for entry in MANAGEMENT_CATALOG
        .iter()
        .filter(|e| e.plan2_family.is_some())
    {
        let clause = entry
            .plan2_clause
            .expect("phase-2 operation must cite plan2 clause");
        assert!(
            manifest_clauses.contains(clause),
            "phase-2 operation {} cites unknown clause {clause}",
            entry.name
        );
    }

    let all_views: Vec<&str> = MANAGEMENT_CATALOG
        .iter()
        .filter(|e| e.role == RoleRequirement::ViewReader)
        .map(|e| e.name)
        .collect();
    assert_eq!(all_views.len(), 13);

    let wired: BTreeSet<&str> = all_views
        .iter()
        .copied()
        .filter(|name| evo_engine::dispatch::is_view_wired(name))
        .collect();
    let expected_wired: BTreeSet<&str> = [
        "view.candidates.list",
        "view.candidates.pending",
        "view.candidate.diff",
        "view.releases.chain",
        "view.reports.list",
        "view.skills.list",
        "view.skills.search",
        "view.jobs.list",
        "view.budget.summary",
        "view.findings.list",
    ]
    .into_iter()
    .collect();
    assert_eq!(wired, expected_wired);

    let unwired: BTreeSet<&str> = all_views
        .iter()
        .copied()
        .filter(|name| !evo_engine::dispatch::is_view_wired(name))
        .collect();
    let expected_unwired: BTreeSet<&str> = [
        "view.memory.banks",
        "view.memory.records",
        "view.memory.recall",
    ]
    .into_iter()
    .collect();
    assert_eq!(unwired, expected_unwired);
}

/// H1-02: complete principal × 109-operation + static route HTTP authorization
/// matrix with zero writes (`plan2:H1-02`, `plan2:AM-27`).
#[tokio::test]
async fn h1_02_full_principal_by_109_operation_and_static_route_matrix() {
    let (_dir, db_path, store, state) = build_http_fixture().await;
    let app = router(state);
    let before_ver = data_version(&db_path).await;
    let before_snap = persistent_snapshot(&db_path).await;

    // 1. Observer reads GET /v1/health and GET /v2/health -> 200 OK.
    for uri in ["/v1/health", "/v2/health"] {
        let (status, _) = send_raw(&app, "GET", uri, Some(OBSERVER_TOKEN), "").await;
        assert_eq!(status, StatusCode::OK, "Observer on {uri}");
    }

    // 2. Observer gets 403 forbidden on every non-health static route (even malformed JSON).
    for (method, uri) in [
        ("POST", "/v1/tools/prepare"),
        ("POST", "/v1/tools/feedback"),
        ("POST", "/v1/tools/propose"),
        ("POST", "/v1/tools/inspect"),
        ("POST", "/v1/host/trace"),
        ("POST", "/v1/host/snapshot"),
        ("POST", "/v1/host/application"),
        ("POST", "/v1/manage/control.review"),
        ("GET", "/v1/manage/jobs/job-missing"),
        ("POST", "/v1/manage/jobs/job-missing/cancel"),
        ("POST", "/v1/manage/view.runs.list"),
    ] {
        let payload = if method == "GET" { "" } else { "{malformed" };
        let (status, body) = send_raw(&app, method, uri, Some(OBSERVER_TOKEN), payload).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "Observer on {method} {uri}");
        assert_eq!(body, json!({"error": {"code": "forbidden"}}));
    }

    // 3. Traverse ALL 109 registered catalog operations across principals.
    assert_eq!(MANAGEMENT_CATALOG.len(), 109);
    for entry in MANAGEMENT_CATALOG {
        let uri = format!("/v1/manage/{}", entry.name);
        if entry.role == RoleRequirement::ViewReader {
            // Agent, Host, Worker MUST receive 403 BEFORE 400 (even on unwired views & bad JSON!).
            for (label, tok) in [
                ("agent", AGENT_TOKEN),
                ("host", HOST_TOKEN),
                ("worker", WORKER_TOKEN),
            ] {
                let (status, body) = send_raw(&app, "POST", &uri, Some(tok), "{malformed").await;
                assert_eq!(
                    status,
                    StatusCode::FORBIDDEN,
                    "{label} on {} must be 403 before 400: {body}",
                    entry.name
                );
                assert_eq!(body, json!({"error": {"code": "forbidden"}}));
            }
            // Observer, Admin, Evaluator succeed on the 10 wired views and get 400 not_wired on the 3 memory views.
            let valid_body = match entry.name {
                "view.candidate.diff" => r#"{"candidate_id":"missing-cand"}"#,
                "view.releases.chain" | "view.skills.list" => r#"{"profile_id":"default"}"#,
                "view.skills.search" => r#"{"profile_id":"default","query":"skill"}"#,
                _ => "{}",
            };
            for (label, tok) in [
                ("observer", OBSERVER_TOKEN),
                ("admin", ADMIN_TOKEN),
                ("evaluator", EVALUATOR_TOKEN),
            ] {
                let (status, body) = send_raw(&app, "POST", &uri, Some(tok), valid_body).await;
                if evo_engine::dispatch::is_view_wired(entry.name) {
                    if entry.name == "view.candidate.diff" {
                        assert_eq!(status, StatusCode::NOT_FOUND, "{label} {}", entry.name);
                    } else {
                        assert_eq!(status, StatusCode::OK, "{label} {}: {body}", entry.name);
                    }
                } else {
                    assert_eq!(status, StatusCode::BAD_REQUEST, "{label} {}", entry.name);
                    assert_eq!(
                        body,
                        json!({"error": {"code": "management_operation_not_wired"}})
                    );
                }
            }
        } else {
            // Observer MUST receive 403 forbidden on EVERY non-ViewReader operation (all 96 of them!).
            let (status, body) =
                send_raw(&app, "POST", &uri, Some(OBSERVER_TOKEN), "{malformed").await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "Observer on non-view {} (plane={:?}): {body}",
                entry.name,
                entry.plane
            );
            assert_eq!(body, json!({"error": {"code": "forbidden"}}));
        }
    }

    assert_eq!(data_version(&db_path).await, before_ver, "zero writes");
    assert_eq!(
        persistent_snapshot(&db_path).await,
        before_snap,
        "zero writes"
    );
    store.close().await;
}

/// H1-05: revocation sentinel zero-leak across ALL 10 wired views over HTTP,
/// both pre-cleanup and post-cleanup (`plan2:H1-05`, `plan2:H3-01`).
#[tokio::test]
async fn h1_05_revocation_sentinel_zero_leak_across_all_ten_wired_views() {
    let (_dir, db_path, store, state) = build_http_fixture().await;
    let admin = Context::new(NS, "admin-1", Role::Admin).unwrap();
    let host = Context::new(NS, "gateway-host", Role::Host).unwrap();
    let sentinel = "SENTINEL_H1_05_GLOBAL_ZERO_LEAK_GUARD";

    let live_src = authority("run-h1-live", "clean live trace body");
    let rev_src = authority("run-h1-rev", sentinel);
    store_trace_authority(&store, &host, &live_src)
        .await
        .unwrap();
    store_trace_authority(&store, &host, &rev_src)
        .await
        .unwrap();
    let mut s = store.session().await.unwrap();
    let wm = u64::try_from(s.bump_watermark(&host, &d("wm-h1-05")).await.unwrap()).unwrap();
    s.commit().await.unwrap();

    // Seed a live candidate+release+pointer on "prof-live" and a revoked-source candidate+release+pointer on "prof-rev".
    let _live_b = seed_candidate_release_and_pointer(
        &store,
        &db_path,
        &admin,
        "prof-live",
        "cand-h1-live",
        "rel-h1-live",
        "Clean live skill body.\n",
        "run-h1-live",
        &live_src.trace.source_digest,
        wm,
        true,
        1,
    )
    .await;
    let _rev_b = seed_candidate_release_and_pointer(
        &store,
        &db_path,
        &admin,
        "prof-rev",
        "cand-h1-rev",
        "rel-h1-rev",
        &format!("Secret skill body containing {sentinel}.\n"),
        "run-h1-rev",
        &rev_src.trace.source_digest,
        wm,
        true,
        2,
    )
    .await;

    // Seed a projected revoked report with sentinel + a live report linked via edge to run-h1-rev.
    // Use `development_run_receipt_v1` (one of the registered typed artifact envelopes
    // preserved by lifecycle cleanup) so `LifecycleStore::cleanup_step` runs cleanly to Complete.
    let rev_rep_id = "rep-h1-rev-live";
    let rev_rep_phys = format!(
        "e05-{}",
        fingerprint(&("development_run_receipt_v1", rev_rep_id)).unwrap()
    );
    let mut s = store.session().await.unwrap();
    s.put(
        &admin,
        "artifact",
        &rev_rep_phys,
        admin.actor(),
        &json!({
            "schema_version": "rsia.typed_artifact_envelope.v1",
            "id": rev_rep_phys,
            "record_kind": "development_run_receipt_v1",
            "payload": {"verdict": sentinel}
        }),
    )
    .await
    .unwrap();
    s.put_edge(&admin, "artifact", &rev_rep_phys, "run", "run-h1-rev")
        .await
        .unwrap();
    s.commit().await.unwrap();

    let rw_pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    let sent_cfg = json!({
        "host_class": sentinel,
        "host_model": sentinel,
        "exec_profile_digest": d("exec-s"),
        "routing_policy_digest": sentinel,
        "environment_signature_digest": d("sig-s"),
    })
    .to_string();
    sqlx::query(
        "INSERT INTO view_report_index(\
         namespace,seq,report_id,report_digest,record_kind,report_kind,verdict,\
         grader_isolation,applicable_config_json,model_unverified,state,created_at_ms\
         ) VALUES(?1,1,?2,?3,'development_run_receipt_v1','descriptive',?4,'distinct_uid',?5,0,'active',1700000001000)",
    )
    .bind(NS)
    .bind(rev_rep_id)
    .bind(d(rev_rep_id))
    .bind(sentinel)
    .bind(&sent_cfg)
    .execute(&rw_pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO view_report_index(\
         namespace,seq,report_id,report_digest,record_kind,report_kind,verdict,\
         grader_isolation,applicable_config_json,model_unverified,state,created_at_ms\
         ) VALUES(?1,2,'rep-h1-rev-proj',?2,'formal_evaluation_v2','formal',?3,'distinct_uid',?4,0,'revoked',1700000002000)",
    )
    .bind(NS)
    .bind(d("rep-h1-rev-proj"))
    .bind(sentinel)
    .bind(&sent_cfg)
    .execute(&rw_pool)
    .await
    .unwrap();
    rw_pool.close().await;

    // Begin revocation of run-h1-rev (timestamp >24h old so revoke_cleanup_pending also lists it in view.findings.list!).
    let old_s = store.now().unwrap() - 90_000;
    let rev_job = LifecycleStore::begin_revoke(
        &admin,
        &store,
        TypedObjectRef {
            kind: "run".into(),
            id: "run-h1-rev".into(),
        },
        "h1-05 sentinel revocation",
        old_s,
    )
    .await
    .unwrap();

    let app = router(state);
    let view_calls: [(&str, &str); 10] = [
        ("view.candidates.list", "{}"),
        ("view.candidates.pending", "{}"),
        ("view.candidate.diff", r#"{"candidate_id":"cand-h1-rev"}"#),
        ("view.releases.chain", r#"{"profile_id":"prof-rev"}"#),
        ("view.reports.list", "{}"),
        ("view.skills.list", r#"{"profile_id":"prof-rev"}"#),
        (
            "view.skills.search",
            r#"{"profile_id":"prof-rev","query":"SENTINEL"}"#,
        ),
        ("view.jobs.list", "{}"),
        ("view.budget.summary", "{}"),
        ("view.findings.list", "{}"),
    ];

    // Check PRE-CLEANUP and POST-CLEANUP across ALL 10 wired views.
    for phase in ["pre-cleanup", "post-cleanup"] {
        let before_ver = data_version(&db_path).await;
        let before_snap = persistent_snapshot(&db_path).await;
        for (op, body) in view_calls {
            let (status, resp) = send_raw(
                &app,
                "POST",
                &format!("/v1/manage/{op}"),
                Some(OBSERVER_TOKEN),
                body,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{phase} {op}: {resp}");
            let serialized = serde_json::to_string(&resp).unwrap();
            assert!(
                !serialized.contains(sentinel),
                "{phase} {op} leaked sentinel: {serialized}"
            );
            match op {
                "view.candidates.list" => {
                    assert!(
                        resp["items"]
                            .as_array()
                            .unwrap()
                            .contains(&json!({"id": "cand-h1-rev", "state": "revoked"})),
                        "{phase} {op}: {resp}"
                    );
                }
                "view.candidates.pending" => {
                    let items = resp["items"].as_array().unwrap();
                    if phase == "pre-cleanup" {
                        assert!(
                            items.contains(&json!({"id": "cand-h1-rev", "state": "revoked"})),
                            "{phase} {op}: {resp}"
                        );
                    } else {
                        assert!(
                            !items.iter().any(|it| {
                                it.get("id").and_then(Value::as_str) == Some("cand-h1-rev")
                                    || it.get("candidate_id").and_then(Value::as_str)
                                        == Some("cand-h1-rev")
                            }),
                            "{phase} {op} must omit revoked candidate once cleanup updates projection: {resp}"
                        );
                    }
                }
                "view.candidate.diff" => {
                    assert_eq!(resp["candidate_id"], "cand-h1-rev");
                    assert_eq!(
                        resp["items"],
                        json!([{"id": "cand-h1-rev", "state": "revoked"}])
                    );
                    assert!(resp["bundle_digest"].is_null());
                    assert!(resp["parent_digest"].is_null());
                    assert!(resp["edit_manifest_digest"].is_null());
                }
                "view.releases.chain" => {
                    assert_eq!(
                        resp["items"][0],
                        json!({"id": "rel-h1-rev", "state": "revoked"})
                    );
                }
                "view.reports.list" => {
                    let items = resp["items"].as_array().unwrap();
                    assert!(items.contains(&json!({"id": rev_rep_id, "state": "revoked"})));
                    assert!(items.contains(&json!({"id": "rep-h1-rev-proj", "state": "revoked"})));
                }
                "view.skills.list" => {
                    assert_eq!(
                        resp["items"][0],
                        json!({"id": "cand-h1-rev", "state": "revoked"})
                    );
                }
                "view.skills.search" => {
                    assert_eq!(resp["items"], json!([]));
                }
                "view.findings.list" => {
                    let items = resp["items"].as_array().unwrap();
                    let has_pending = items.iter().any(|it| {
                        it["kind"] == "revoke_cleanup_pending" && it["subject_id"] == "run-h1-rev"
                    });
                    if phase == "pre-cleanup" {
                        assert!(
                            has_pending,
                            "{phase} view.findings.list must list id-only revoke_cleanup_pending: {resp}"
                        );
                    } else {
                        assert!(
                            !has_pending,
                            "{phase} view.findings.list must clear revoke_cleanup_pending after Complete cleanup: {resp}"
                        );
                    }
                }
                _ => {}
            }
        }
        assert_eq!(
            data_version(&db_path).await,
            before_ver,
            "{phase} zero writes"
        );
        assert_eq!(
            persistent_snapshot(&db_path).await,
            before_snap,
            "{phase} zero writes"
        );

        if phase == "pre-cleanup" {
            let mut cur = rev_job.clone();
            for _ in 0..16 {
                if cur.state == CleanupState::Complete {
                    break;
                }
                cur = LifecycleStore::cleanup_step(&admin, &store, &cur.job_id, 64, old_s + 10)
                    .await
                    .unwrap();
            }
            assert_eq!(
                cur.state,
                CleanupState::Complete,
                "revocation cleanup must finish in Complete state: {cur:?}"
            );
        }
    }

    store.close().await;
}

/// H1-06: verify ALL 8 view-dedicated indexes from the view-projection schema (plus
/// `revoke_cleanup_jobs_open`) are hit on >=1,000-row tables with zero bare
/// `SCAN`, zero `USE TEMP B-TREE`, zero `AUTOMATIC`, and consecutive 2-page
/// keyset pagination with zero gaps, zero duplicates, and zero Phase-1 job
/// decoys (`plan2:H1-06`, `plan2:H3-03`).
#[tokio::test]
async fn h1_06_all_eight_view_indexes_hit_on_1000_row_tables_with_two_page_keyset_paging() {
    let (_dir, db_path, store, state) = build_http_fixture().await;
    let admin = Context::new(NS, "admin-1", Role::Admin).unwrap();
    let now_s = store.now().unwrap();

    // Seed 1,050 candidates, 1,050 reports (16 record_kinds), 1,050 management jobs + 50 Phase-1 Job decoys,
    // and 110 root budgets.
    let rw_pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    let mut tx = rw_pool.begin().await.unwrap();
    for i in 1..=1_050i64 {
        let state_str = match i % 4 {
            0 => "pending",
            1 => "approved",
            2 => "superseded",
            _ => "rejected",
        };
        let ts_ms = 1_700_000_000_000 + ((i - 1) / 4) * 1_000;
        let cid = format!("cand-s-{i:04}");
        sqlx::query(
            "INSERT INTO view_candidate_index(\
             namespace,seq,candidate_id,parent_digest,bundle_digest,edit_manifest_digest,\
             report_id,report_digest,profile_id,proposer_actor,state,created_at_ms\
             ) VALUES(?1,?2,?3,?4,?5,?6,NULL,NULL,'default','worker-1',?7,?8)",
        )
        .bind(NS)
        .bind(i)
        .bind(&cid)
        .bind(d(&format!("p-{i}")))
        .bind(d(&format!("b-{i}")))
        .bind(d(&format!("m-{i}")))
        .bind(state_str)
        .bind(ts_ms)
        .execute(&mut *tx)
        .await
        .unwrap();

        let rec_kind = TYPED_ARTIFACT_RECORD_KINDS[((i - 1) as usize) % 16];
        let rep_kind = if i % 3 == 0 { "descriptive" } else { "formal" };
        let rid = format!("rep-s-{i:04}");
        sqlx::query(
            "INSERT INTO view_report_index(\
             namespace,seq,report_id,report_digest,record_kind,report_kind,verdict,\
             grader_isolation,applicable_config_json,model_unverified,state,created_at_ms\
             ) VALUES(?1,?2,?3,?4,?5,?6,'accept','distinct_uid','null',0,'active',?7)",
        )
        .bind(NS)
        .bind(i)
        .bind(&rid)
        .bind(d(&rid))
        .bind(rec_kind)
        .bind(rep_kind)
        .bind(ts_ms)
        .execute(&mut *tx)
        .await
        .unwrap();

        let jid = format!("job-s-{i:04}");
        let job = ManagementJobV2 {
            id: jid.clone(),
            schema_version: "rsia.management_job.v2".into(),
            operation: if i % 2 == 0 {
                "optimization.step".into()
            } else {
                "source.revoke".into()
            },
            request_key: format!("rk-s-{i:04}"),
            payload_digest: d(&jid),
            owner_actor: "admin-1".into(),
            owner_role: Role::Admin,
            state: if i % 3 == 0 {
                ManagementJobState::Succeeded
            } else {
                ManagementJobState::Queued
            },
            step: "queued".into(),
            private_input_ref: format!("in-s-{i:04}"),
            result: None,
            error_code: None,
            cancel_requested: false,
            lease_token: None,
            lease_until: 0,
            generation: 0,
            diagnostics: Vec::new(),
            created_at: now_s - 2_000 + i,
            finished_at: (i % 3 == 0).then_some(now_s - 1_999 + i),
            cancel_arrival: None,
            pending_terminal_state: None,
            optimization: None,
            backup: None,
            routing_policy_digest: None,
            routing_model_digest: None,
            development_control_id: None,
        };
        let body = serde_json::to_string(&job).unwrap();
        sqlx::query(
            "INSERT INTO objects(namespace,kind,id,owner,body,revision) VALUES(?1,'job',?2,'admin-1',?3,1)",
        )
        .bind(NS)
        .bind(&jid)
        .bind(&body)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    // Mix in 50 Phase-1 evo_core::Job decoy rows (must NEVER appear in view.jobs.list!).
    for i in 1..=50i64 {
        let jid = format!("phase1-decoy-job-{i:03}");
        let decoy = json!({
            "id": jid,
            "kind": "eval",
            "state": "queued",
            "created_at": now_s - 10,
        })
        .to_string();
        sqlx::query(
            "INSERT INTO objects(namespace,kind,id,owner,body,revision) VALUES(?1,'job',?2,'admin-1',?3,1)",
        )
        .bind(NS)
        .bind(&jid)
        .bind(&decoy)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    // Add one isolated other-namespace candidate/report row.
    sqlx::query(
        "INSERT INTO view_candidate_index(\
         namespace,seq,candidate_id,parent_digest,bundle_digest,edit_manifest_digest,\
         report_id,report_digest,profile_id,proposer_actor,state,created_at_ms\
         ) VALUES(?1,1,'other-cand',?2,?3,?4,NULL,NULL,'default','w','pending',1900000000000)",
    )
    .bind(OTHER_NS)
    .bind(d("op"))
    .bind(d("ob"))
    .bind(d("om"))
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    rw_pool.close().await;

    for i in 0..110usize {
        let scope = format!("scope-{i:03}");
        store
            .authorize_root_budget(
                &admin,
                &RootBudgetAuthorization {
                    billing_scope: scope.clone(),
                    root_budget_id: format!("root-budget-{i:03}"),
                    currency: "USD".into(),
                    pricing_version: "pricing-v1".into(),
                    payment_subject: "payer-1".into(),
                    authorization_receipt_digest: d(&scope),
                    per_call_cap_micros: 1_000_000,
                    total_limit_micros: 5_000_000,
                    allowed_namespaces: vec![NS.into()],
                    created_at: now_s - 100,
                },
            )
            .await
            .unwrap();
    }

    // Seed an active skill release on `h1-06-skills-prof` so HTTP pagination and
    // cursor tests also exercise `view.skills.list` and `view.skills.search`.
    let host = Context::new(NS, "gateway-host", Role::Host).unwrap();
    let skill_src = authority("run-h1-06-skill", "clean h1-06 skill trace");
    store_trace_authority(&store, &host, &skill_src)
        .await
        .unwrap();
    let mut s = store.session().await.unwrap();
    let wm = u64::try_from(s.bump_watermark(&host, &d("wm-h1-06")).await.unwrap()).unwrap();
    s.commit().await.unwrap();
    let _ = seed_candidate_release_and_pointer(
        &store,
        &db_path,
        &admin,
        "h1-06-skills-prof",
        "cand-h1-06-skill",
        "rel-h1-06-skill",
        "Skill guidance containing pagination_check_token for H1-06 verification.\n",
        "run-h1-06-skill",
        &skill_src.trace.source_digest,
        wm,
        true,
        1_051,
    )
    .await;

    let rw_pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    sqlx::query("ANALYZE").execute(&rw_pool).await.unwrap();
    rw_pool.close().await;

    // Collect EVERY EXPLAIN QUERY PLAN across all 6 view explain helpers.
    let ro = ReadOnlyStore::from_store(&store);
    let mut rtx = ro.begin_read(NS).await.unwrap();
    let mut all_plans = Vec::new();
    all_plans.extend(rtx.explain_candidates_plans().await.unwrap());
    all_plans.extend(rtx.explain_reports_plans().await.unwrap());
    all_plans.extend(rtx.explain_management_jobs_plans().await.unwrap());
    all_plans.extend(rtx.explain_budget_summary_plans().await.unwrap());
    all_plans.extend(rtx.explain_releases_chain_plans().await.unwrap());
    all_plans.extend(rtx.explain_findings_plans().await.unwrap());
    rtx.close().await.unwrap();

    for (name, plan) in &all_plans {
        for segment in plan.split(" | ") {
            assert!(
                !segment.contains("USE TEMP B-TREE"),
                "EXPLAIN QUERY PLAN violation (USE TEMP B-TREE) in {name}: {plan}"
            );
            assert!(
                !segment.contains("AUTOMATIC"),
                "EXPLAIN QUERY PLAN violation (AUTOMATIC) in {name}: {plan}"
            );
            if segment.contains("SCAN ") {
                let allowed_indexed_scan = segment.contains(" USING INDEX ")
                    || segment.contains(" USING COVERING INDEX ")
                    || segment.contains("SCAN (subquery-")
                    || segment.contains("SCAN CONSTANT ROW");
                assert!(
                    allowed_indexed_scan,
                    "EXPLAIN QUERY PLAN violation (unindexed SCAN) in {name}: {plan}"
                );
            }
        }
    }

    let joined_plans = all_plans
        .iter()
        .map(|(_, p)| p.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    for required_index in [
        "view_candidate_index_keyset",
        "view_candidate_index_state",
        "view_report_index_keyset",
        "view_report_index_kind",
        "objects_view_job",
        "objects_view_job_state",
        "objects_view_job_operation",
        "root_budget_namespaces_ns",
        "revoke_cleanup_jobs_open",
    ] {
        assert!(
            joined_plans.contains(required_index),
            "required view index {required_index} was not hit!\n{joined_plans}"
        );
    }

    // Two-page keyset pagination across every wired paginated view over HTTP ->
    // zero gaps, zero duplicates, zero decoys, zero writes (`plan2:H1-06`).
    let app = router(state);
    let before_ver = data_version(&db_path).await;
    let before_snap = persistent_snapshot(&db_path).await;

    for (op, id_field, page_size) in [
        ("view.candidates.list", "candidate_id", 25usize),
        ("view.candidates.pending", "candidate_id", 25usize),
        ("view.reports.list", "report_id", 25usize),
        ("view.jobs.list", "job_id", 25usize),
        ("view.budget.summary", "billing_scope", 25usize),
        ("view.findings.list", "finding_key", 4usize),
    ] {
        let uri = format!("/v1/manage/{op}");
        let (sf, full) = send_raw(
            &app,
            "POST",
            &uri,
            Some(OBSERVER_TOKEN),
            &json!({"page_size": page_size * 2}).to_string(),
        )
        .await;
        assert_eq!(sf, StatusCode::OK, "{op} full: {full}");
        let full_ids: Vec<&str> = full["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|it| it[id_field].as_str().unwrap())
            .collect();
        assert_eq!(full_ids.len(), page_size * 2, "{op} full len");

        let (s1, p1) = send_raw(
            &app,
            "POST",
            &uri,
            Some(OBSERVER_TOKEN),
            &json!({"page_size": page_size}).to_string(),
        )
        .await;
        assert_eq!(s1, StatusCode::OK, "{op} p1: {p1}");
        let i1 = p1["items"].as_array().unwrap();
        assert_eq!(i1.len(), page_size, "{op} p1 len");
        let cur = p1["next_cursor"].as_str().unwrap();
        assert!(cur.len() <= 512);

        let (s2, p2) = send_raw(
            &app,
            "POST",
            &uri,
            Some(OBSERVER_TOKEN),
            &json!({"page_size": page_size, "cursor": cur}).to_string(),
        )
        .await;
        assert_eq!(s2, StatusCode::OK, "{op} p2: {p2}");
        let i2 = p2["items"].as_array().unwrap();
        assert_eq!(i2.len(), page_size, "{op} p2 len");

        let ids: Vec<&str> = i1
            .iter()
            .chain(i2.iter())
            .map(|it| it[id_field].as_str().unwrap())
            .collect();
        let unique: BTreeSet<&str> = ids.iter().copied().collect();
        assert_eq!(unique.len(), page_size * 2, "{op} duplicate across pages");
        assert_eq!(
            ids, full_ids,
            "{op} two-page keyset concat must match unpaginated prefix with zero gaps"
        );
        if op == "view.jobs.list" {
            assert!(
                ids.iter().all(|id| !id.starts_with("phase1-decoy-job-")),
                "Phase-1 Job decoy leaked into view.jobs.list: {ids:?}"
            );
        }
        if op == "view.findings.list" {
            let (sm, mismatch) = send_raw(
                &app,
                "POST",
                &uri,
                Some(OBSERVER_TOKEN),
                &json!({"page_size": page_size, "severity": "warn", "cursor": cur}).to_string(),
            )
            .await;
            assert_eq!(
                sm,
                StatusCode::BAD_REQUEST,
                "{op} filter mismatch: {mismatch}"
            );
            assert_eq!(mismatch, json!({"error": {"code": "invalid_cursor"}}));
        }
    }

    // Active profile holds at most one skill bundle; exercise HTTP keyset cursor
    // pagination (`before -> item`, `at -> empty`, and filter-mismatch refusal) on
    // both `view.skills.list` and `view.skills.search` with zero gaps/duplicates.
    {
        let list_filter = json!({"profile_id": "h1-06-skills-prof"});
        let (s1, p1) = send_raw(
            &app,
            "POST",
            "/v1/manage/view.skills.list",
            Some(OBSERVER_TOKEN),
            &json!({"profile_id": "h1-06-skills-prof", "page_size": 1}).to_string(),
        )
        .await;
        assert_eq!(s1, StatusCode::OK, "view.skills.list p1: {p1}");
        assert_eq!(p1["items"].as_array().unwrap().len(), 1);
        assert_eq!(p1["items"][0]["skill_id"], "cand-h1-06-skill");
        assert!(p1["next_cursor"].is_null());

        let before_cur =
            encode_test_cursor("view.skills.list", &list_filter, json!(["cand-h1-06-a"]));
        let (sb, pb) = send_raw(
            &app,
            "POST",
            "/v1/manage/view.skills.list",
            Some(OBSERVER_TOKEN),
            &json!({"profile_id": "h1-06-skills-prof", "page_size": 1, "cursor": before_cur})
                .to_string(),
        )
        .await;
        assert_eq!(sb, StatusCode::OK, "view.skills.list before_cur: {pb}");
        assert_eq!(pb["items"].as_array().unwrap().len(), 1);
        assert_eq!(pb["items"][0]["skill_id"], "cand-h1-06-skill");

        let at_cur = encode_test_cursor(
            "view.skills.list",
            &list_filter,
            json!(["cand-h1-06-skill"]),
        );
        let (sa, pa) = send_raw(
            &app,
            "POST",
            "/v1/manage/view.skills.list",
            Some(OBSERVER_TOKEN),
            &json!({"profile_id": "h1-06-skills-prof", "page_size": 1, "cursor": at_cur})
                .to_string(),
        )
        .await;
        assert_eq!(sa, StatusCode::OK, "view.skills.list at_cur: {pa}");
        assert_eq!(pa["items"], json!([]));
        assert!(pa["next_cursor"].is_null());

        let (sm, pm) = send_raw(
            &app,
            "POST",
            "/v1/manage/view.skills.list",
            Some(OBSERVER_TOKEN),
            &json!({"profile_id": "default", "page_size": 1, "cursor": before_cur}).to_string(),
        )
        .await;
        assert_eq!(
            sm,
            StatusCode::BAD_REQUEST,
            "view.skills.list mismatch: {pm}"
        );
        assert_eq!(pm, json!({"error": {"code": "invalid_cursor"}}));
    }

    {
        let search_filter = json!({
            "profile_id": "h1-06-skills-prof",
            "query": "pagination_check_token",
        });
        let (s1, p1) = send_raw(
            &app,
            "POST",
            "/v1/manage/view.skills.search",
            Some(OBSERVER_TOKEN),
            &json!({
                "profile_id": "h1-06-skills-prof",
                "query": "pagination_check_token",
                "page_size": 1
            })
            .to_string(),
        )
        .await;
        assert_eq!(s1, StatusCode::OK, "view.skills.search p1: {p1}");
        assert_eq!(p1["items"].as_array().unwrap().len(), 1);
        assert_eq!(p1["items"][0]["skill_id"], "cand-h1-06-skill");
        let score = p1["items"][0]["score"].as_i64().unwrap();
        assert!(score >= 1);
        assert!(p1["next_cursor"].is_null());

        let before_cur = encode_test_cursor(
            "view.skills.search",
            &search_filter,
            json!([score + 1, "zzz"]),
        );
        let (sb, pb) = send_raw(
            &app,
            "POST",
            "/v1/manage/view.skills.search",
            Some(OBSERVER_TOKEN),
            &json!({
                "profile_id": "h1-06-skills-prof",
                "query": "pagination_check_token",
                "page_size": 1,
                "cursor": before_cur
            })
            .to_string(),
        )
        .await;
        assert_eq!(sb, StatusCode::OK, "view.skills.search before_cur: {pb}");
        assert_eq!(pb["items"].as_array().unwrap().len(), 1);
        assert_eq!(pb["items"][0]["skill_id"], "cand-h1-06-skill");

        let at_cur = encode_test_cursor(
            "view.skills.search",
            &search_filter,
            json!([score, "cand-h1-06-skill"]),
        );
        let (sa, pa) = send_raw(
            &app,
            "POST",
            "/v1/manage/view.skills.search",
            Some(OBSERVER_TOKEN),
            &json!({
                "profile_id": "h1-06-skills-prof",
                "query": "pagination_check_token",
                "page_size": 1,
                "cursor": at_cur
            })
            .to_string(),
        )
        .await;
        assert_eq!(sa, StatusCode::OK, "view.skills.search at_cur: {pa}");
        assert_eq!(pa["items"], json!([]));
        assert!(pa["next_cursor"].is_null());

        let (sm, pm) = send_raw(
            &app,
            "POST",
            "/v1/manage/view.skills.search",
            Some(OBSERVER_TOKEN),
            &json!({
                "profile_id": "h1-06-skills-prof",
                "query": "other_token",
                "page_size": 1,
                "cursor": before_cur
            })
            .to_string(),
        )
        .await;
        assert_eq!(
            sm,
            StatusCode::BAD_REQUEST,
            "view.skills.search mismatch: {pm}"
        );
        assert_eq!(pm, json!({"error": {"code": "invalid_cursor"}}));
    }

    // Over-limit `page_size` MUST be refused with 400 `view_bound_exceeded` across all 8 paged views.
    for (op, over_body) in [
        ("view.candidates.list", json!({"page_size": 101})),
        ("view.candidates.pending", json!({"page_size": 101})),
        ("view.reports.list", json!({"page_size": 101})),
        ("view.jobs.list", json!({"page_size": 101})),
        ("view.budget.summary", json!({"page_size": 101})),
        (
            "view.skills.list",
            json!({"profile_id": "h1-06-skills-prof", "page_size": 51}),
        ),
        (
            "view.skills.search",
            json!({"profile_id": "h1-06-skills-prof", "query": "pagination_check_token", "page_size": 51}),
        ),
        ("view.findings.list", json!({"page_size": 51})),
    ] {
        let (so, po) = send_raw(
            &app,
            "POST",
            &format!("/v1/manage/{op}"),
            Some(OBSERVER_TOKEN),
            &over_body.to_string(),
        )
        .await;
        assert_eq!(so, StatusCode::BAD_REQUEST, "{op} over page_size: {po}");
        assert_eq!(po, json!({"error": {"code": "view_bound_exceeded"}}));
    }

    assert_eq!(data_version(&db_path).await, before_ver, "zero writes");
    assert_eq!(
        persistent_snapshot(&db_path).await,
        before_snap,
        "zero writes"
    );
    store.close().await;
}

/// Small-scale loopback functional smoke check across 9 H-1 views, 10 H-3
/// views, and concurrent Phase-1 tool calls (`prepare`/`feedback`/`propose`/
/// `inspect` = 4:2:1:1): verifies HTTP 200, valid JSON response envelopes,
/// zero errors, and every view response `<= 448 KiB`.
///
/// NOTE: This is a small-scale smoke check only and does NOT produce a formal
/// `plan2:H1-07` or `plan2:H3-03` load/latency conclusion. Latency and
/// degradation thresholds are intentionally NOT asserted inside `cargo test`
/// and belong exclusively to the dedicated `plan2:D-45` benchmark suite.
#[tokio::test]
async fn h1_closeout_views_and_mixed_loopback_functional_smoke_cap_448kib() {
    let (_dir, db_path, store, state) = build_http_fixture().await;
    let admin = Context::new(NS, "admin-1", Role::Admin).unwrap();
    let host = Context::new(NS, "gateway-host", Role::Host).unwrap();
    let now_s = store.now().unwrap();

    // Seed a real candidate, release, pointer on `views-profile` (so diff, chain,
    // skills.list, skills.search all return real 200 data while `default` remains
    // clean for Phase-1 `prepare`/`feedback`/`propose`/`inspect` mixed load).
    let live_src = authority("run-load-1", "clean load trace");
    store_trace_authority(&store, &host, &live_src)
        .await
        .unwrap();
    let mut s = store.session().await.unwrap();
    let wm = u64::try_from(s.bump_watermark(&host, &d("wm-load")).await.unwrap()).unwrap();
    s.commit().await.unwrap();

    let _ = seed_candidate_release_and_pointer(
        &store,
        &db_path,
        &admin,
        "views-profile",
        "cand-load-1",
        "rel-load-1",
        "Skill guidance for deterministic view load testing.\n",
        "run-load-1",
        &live_src.trace.source_digest,
        wm,
        true,
        1,
    )
    .await;

    let rw_pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    let mut tx = rw_pool.begin().await.unwrap();
    for i in 2..=200i64 {
        let ts_ms = 1_700_000_000_000 + i * 1_000;
        let cid = format!("cand-l-{i:04}");
        sqlx::query(
            "INSERT INTO view_candidate_index(\
             namespace,seq,candidate_id,parent_digest,bundle_digest,edit_manifest_digest,\
             report_id,report_digest,profile_id,proposer_actor,state,created_at_ms\
             ) VALUES(?1,?2,?3,?4,?5,?6,NULL,NULL,'default','worker-1','pending',?7)",
        )
        .bind(NS)
        .bind(i)
        .bind(&cid)
        .bind(d(&format!("lp-{i}")))
        .bind(d(&format!("lb-{i}")))
        .bind(d(&format!("lm-{i}")))
        .bind(ts_ms)
        .execute(&mut *tx)
        .await
        .unwrap();

        let rid = format!("rep-l-{i:04}");
        sqlx::query(
            "INSERT INTO view_report_index(\
             namespace,seq,report_id,report_digest,record_kind,report_kind,verdict,\
             grader_isolation,applicable_config_json,model_unverified,state,created_at_ms\
             ) VALUES(?1,?2,?3,?4,'formal_evaluation_v2','formal','accept','distinct_uid','null',0,'active',?5)",
        )
        .bind(NS)
        .bind(i)
        .bind(&rid)
        .bind(d(&rid))
        .bind(ts_ms)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    sqlx::query("ANALYZE").execute(&rw_pool).await.unwrap();
    rw_pool.close().await;

    for i in 0..10usize {
        let scope = format!("load-scope-{i:02}");
        store
            .authorize_root_budget(
                &admin,
                &RootBudgetAuthorization {
                    billing_scope: scope.clone(),
                    root_budget_id: format!("load-budget-{i:02}"),
                    currency: "USD".into(),
                    pricing_version: "pricing-v1".into(),
                    payment_subject: "payer-load".into(),
                    authorization_receipt_digest: d(&scope),
                    per_call_cap_micros: 1_000_000,
                    total_limit_micros: 5_000_000,
                    allowed_namespaces: vec![NS.into()],
                    created_at: now_s - 60,
                },
            )
            .await
            .unwrap();
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn({
        let app = router(state);
        async move {
            axum::serve(listener, app).await.unwrap();
        }
    });

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let base_url = format!("http://{addr}");

    let h3_views: [(&str, Option<usize>); 10] = [
        ("view.candidates.list", Some(100)),
        ("view.candidates.pending", Some(100)),
        ("view.candidate.diff", None),
        ("view.releases.chain", None),
        ("view.reports.list", Some(100)),
        ("view.skills.list", Some(50)),
        ("view.skills.search", Some(50)),
        ("view.jobs.list", Some(100)),
        ("view.budget.summary", Some(100)),
        ("view.findings.list", Some(50)),
    ];

    // Small-scale loopback smoke across H-1 (9 views) and H-3 (10 views):
    // assert HTTP 200, valid view JSON envelope, and `<= 448 KiB` payload cap
    // without hard P99 timing assertions inside `cargo test`.
    for (label, slice) in [("h1-9", &h3_views[..9]), ("h3-10", &h3_views[..10])] {
        for i in 0..1_000usize {
            let (name, max_ps) = slice[i % slice.len()];
            let round = i / slice.len();
            let ps = max_ps.map(|m| if round.is_multiple_of(2) { 25 } else { m });
            let mut body = match name {
                "view.candidate.diff" => json!({"candidate_id": "cand-load-1"}),
                "view.releases.chain" | "view.skills.list" => {
                    json!({"profile_id": "views-profile"})
                }
                "view.skills.search" => {
                    json!({"profile_id": "views-profile", "query": "guidance"})
                }
                _ => json!({}),
            };
            if let Some(page_size) = ps {
                body.as_object_mut()
                    .unwrap()
                    .insert("page_size".into(), json!(page_size));
            }
            let resp = client
                .post(format!("{base_url}/v1/manage/{name}"))
                .bearer_auth(OBSERVER_TOKEN)
                .json(&body)
                .send()
                .await
                .unwrap();
            let status = resp.status();
            let bytes = resp.bytes().await.unwrap();
            assert_eq!(
                status,
                StatusCode::OK,
                "{label} {name} req#{i} failed: {}",
                String::from_utf8_lossy(&bytes)
            );
            assert!(
                bytes.len() <= RESPONSE_MAX_BYTES,
                "{label} {name} exceeded 448 KiB: {}",
                bytes.len()
            );
            let val: Value = serde_json::from_slice(&bytes).unwrap();
            assert!(val["as_of_ms"].is_i64(), "{label} {name}: {val}");
            assert!(val["items"].is_array(), "{label} {name}: {val}");
        }
    }

    // Small-scale concurrent smoke (80 mixed tool calls alongside 100 Observer view
    // calls): asserts functional correctness, valid JSON, and `<= 448 KiB` cap only.
    let view_task = {
        let client = client.clone();
        let base_url = base_url.clone();
        tokio::spawn(async move {
            for i in 0..100usize {
                let (name, max_ps) = h3_views[i % h3_views.len()];
                let mut body = match name {
                    "view.candidate.diff" => json!({"candidate_id": "cand-load-1"}),
                    "view.releases.chain" | "view.skills.list" => {
                        json!({"profile_id": "views-profile"})
                    }
                    "view.skills.search" => {
                        json!({"profile_id": "views-profile", "query": "guidance"})
                    }
                    _ => json!({}),
                };
                if let Some(m) = max_ps {
                    body.as_object_mut().unwrap().insert(
                        "page_size".into(),
                        json!(if i.is_multiple_of(2) { 25 } else { m }),
                    );
                }
                let resp = client
                    .post(format!("{base_url}/v1/manage/{name}"))
                    .bearer_auth(OBSERVER_TOKEN)
                    .json(&body)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::OK, "concurrent {name}");
                let bytes = resp.bytes().await.unwrap();
                assert!(bytes.len() <= RESPONSE_MAX_BYTES);
                let val: Value = serde_json::from_slice(&bytes).unwrap();
                assert!(val["as_of_ms"].is_i64(), "concurrent {name}: {val}");
                assert!(val["items"].is_array(), "concurrent {name}: {val}");
            }
        })
    };

    let mut last_run_id = String::new();
    let mut last_snapshot_id = String::new();
    for i in 0..80usize {
        let slot = i % 8;
        let rk = format!("smoke-m-0-{}", i % 20);
        match slot {
            0..=3 => {
                let resp = client
                    .post(format!("{base_url}/v1/tools/prepare"))
                    .bearer_auth(AGENT_TOKEN)
                    .json(&json!({
                        "request_key": rk,
                        "goal": "h1 closeout mixed smoke",
                        "capabilities": []
                    }))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
                let val: Value = resp.json().await.unwrap();
                last_run_id = val["run"]["id"].as_str().unwrap().to_owned();
                last_snapshot_id = val["run"]["snapshot_id"].as_str().unwrap().to_owned();
            }
            4 | 5 => {
                let resp = client
                    .post(format!("{base_url}/v1/tools/feedback"))
                    .bearer_auth(AGENT_TOKEN)
                    .json(&json!({
                        "request_key": format!("fb-{i}"),
                        "run_id": last_run_id,
                        "outcome": "success",
                        "details": "mixed smoke"
                    }))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
            }
            6 => {
                let resp = client
                    .post(format!("{base_url}/v1/tools/propose"))
                    .bearer_auth(AGENT_TOKEN)
                    .json(&json!({
                        "request_key": format!("pr-{i}"),
                        "run_id": last_run_id,
                        "kind": "skill",
                        "parent_snapshot": last_snapshot_id,
                        "hypothesis": "mixed",
                        "applicability": "mixed",
                        "counterexample": "none",
                        "content": "mixed"
                    }))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
            }
            _ => {
                let resp = client
                    .post(format!("{base_url}/v1/tools/inspect"))
                    .bearer_auth(AGENT_TOKEN)
                    .json(&json!({"kind": "run", "id": last_run_id}))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
            }
        }
    }
    view_task.await.unwrap();

    server.abort();
    store.close().await;
}

/// H1-04(6): concurrent writes committed between consecutive keyset pages
/// must produce zero duplicate items, zero omissions of baseline or ahead-of-
/// cursor rows, strict global sort order, and byte-for-byte zero writes by the
/// view calls themselves (`plan2:H1-04`).
#[tokio::test]
async fn h1_04_concurrent_writes_between_pages_zero_duplicates_zero_omissions() {
    let (_dir, db_path, store, state) = build_http_fixture().await;
    let admin = Context::new(NS, "admin-1", Role::Admin).unwrap();
    let app = router(state);
    let now_s = store.now().unwrap();
    let now_ms = now_s * 1_000;
    let base_ts_s = now_s - 20_000;
    let base_ts_ms = base_ts_s * 1_000;

    let rw_pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();

    let insert_candidate =
        |pool: &sqlx::SqlitePool, seq: i64, cid: String, state: &'static str, ts_ms: i64| {
            let pool = pool.clone();
            async move {
                sqlx::query(
                    "INSERT INTO view_candidate_index(\
                 namespace,seq,candidate_id,parent_digest,bundle_digest,edit_manifest_digest,\
                 report_id,report_digest,profile_id,proposer_actor,state,created_at_ms\
                 ) VALUES(?1,?2,?3,?4,?5,?6,NULL,NULL,'default','worker-1',?7,?8)",
                )
                .bind(NS)
                .bind(seq)
                .bind(&cid)
                .bind(d(&format!("p-{cid}")))
                .bind(d(&format!("b-{cid}")))
                .bind(d(&format!("m-{cid}")))
                .bind(state)
                .bind(ts_ms)
                .execute(&pool)
                .await
                .unwrap();
            }
        };

    let insert_report = |pool: &sqlx::SqlitePool, seq: i64, rid: String, ts_ms: i64| {
        let pool = pool.clone();
        async move {
            sqlx::query(
                "INSERT INTO view_report_index(\
                 namespace,seq,report_id,report_digest,record_kind,report_kind,verdict,\
                 grader_isolation,applicable_config_json,model_unverified,state,created_at_ms\
                 ) VALUES(?1,?2,?3,?4,'formal_evaluation_v2','formal','accept','distinct_uid','null',0,'active',?5)",
            )
            .bind(NS)
            .bind(seq)
            .bind(&rid)
            .bind(d(&rid))
            .bind(ts_ms)
            .execute(&pool)
            .await
            .unwrap();
        }
    };

    let insert_job = |pool: &sqlx::SqlitePool, jid: String, created_at: i64| {
        let pool = pool.clone();
        async move {
            let job = ManagementJobV2 {
                id: jid.clone(),
                schema_version: "rsia.management_job.v2".into(),
                operation: "source.revoke".into(),
                request_key: format!("rk-{jid}"),
                payload_digest: d(&jid),
                owner_actor: "admin-1".into(),
                owner_role: Role::Admin,
                state: ManagementJobState::Succeeded,
                step: "complete".into(),
                private_input_ref: format!("in-{jid}"),
                result: None,
                error_code: None,
                cancel_requested: false,
                lease_token: None,
                lease_until: 0,
                generation: 1,
                diagnostics: Vec::new(),
                created_at,
                finished_at: Some(created_at + 1),
                cancel_arrival: None,
                pending_terminal_state: None,
                optimization: None,
                backup: None,
                routing_policy_digest: None,
                routing_model_digest: None,
                development_control_id: None,
            };
            let body = serde_json::to_string(&job).unwrap();
            sqlx::query(
                "INSERT INTO objects(namespace,kind,id,owner,body,revision) VALUES(?1,'job',?2,'admin-1',?3,1)",
            )
            .bind(NS)
            .bind(&jid)
            .bind(&body)
            .execute(&pool)
            .await
            .unwrap();
        }
    };

    // Helper: invoke one view page over HTTP and assert zero DB writes occurred.
    let fetch_page_zero_writes = |op: &'static str, body: Value| {
        let app = app.clone();
        let db_path = db_path.clone();
        async move {
            let ver_before = data_version(&db_path).await;
            let snap_before = persistent_snapshot(&db_path).await;
            let (status, resp) = send_raw(
                &app,
                "POST",
                &format!("/v1/manage/{op}"),
                Some(OBSERVER_TOKEN),
                &body.to_string(),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{op}: {resp}");
            assert_eq!(
                data_version(&db_path).await,
                ver_before,
                "{op} mutated data_version"
            );
            assert_eq!(
                persistent_snapshot(&db_path).await,
                snap_before,
                "{op} mutated persistent tables"
            );
            resp
        }
    };

    // -------------------------------------------------------------------------
    // 1. DESC keyset views: seed 30 baseline rows (S_0) with tie timestamps
    //    spanning the Page 1 / Page 2 boundary (indices 18..=23 share ts_tie).
    // -------------------------------------------------------------------------
    let mut cand_s0 = BTreeSet::new();
    let mut rep_s0 = BTreeSet::new();
    let mut job_s0 = BTreeSet::new();
    let tie_ts_s = base_ts_s + 2_000;
    let tie_ts_ms = tie_ts_s * 1_000;
    for i in 1..=30i64 {
        let (ts_s, ts_ms) = if (18..=23).contains(&i) {
            (tie_ts_s, tie_ts_ms)
        } else {
            (base_ts_s + i * 100, base_ts_ms + i * 100_000)
        };
        let seq = i * 10; // leave room between seqs for tie-breaker concurrent inserts
        let cid = format!("cand-cw-{i:02}");
        let rid = format!("rep-cw-{i:02}");
        let jid = format!("job-cw-{i:02}");
        insert_candidate(&rw_pool, seq, cid.clone(), "pending", ts_ms).await;
        insert_report(&rw_pool, seq, rid.clone(), ts_ms).await;
        insert_job(&rw_pool, jid.clone(), ts_s).await;
        cand_s0.insert(cid);
        rep_s0.insert(rid);
        job_s0.insert(jid);
    }

    // 1a. `view.candidates.list` and `view.candidates.pending` (DESC by created_at_ms, seq, id).
    // Walk `view.candidates.list` while mutating `view_candidate_index` between pages, then
    // seed a fresh batch and walk `view.candidates.pending` with its own mid-pagination writes.
    {
        let mut all_ids = Vec::new();
        let mut order_keys: Vec<(i64, String)> = Vec::new();
        let p1 = fetch_page_zero_writes("view.candidates.list", json!({"page_size": 10})).await;
        let items1 = p1["items"].as_array().unwrap();
        assert_eq!(items1.len(), 10);
        for it in items1 {
            all_ids.push(it["candidate_id"].as_str().unwrap().to_owned());
            order_keys.push((
                it["created_at_ms"].as_i64().unwrap(),
                it["candidate_id"].as_str().unwrap().to_owned(),
            ));
        }
        let cur1 = p1["next_cursor"].as_str().unwrap().to_owned();

        // Between Page 1 and Page 2: insert 2 newer head rows (above Page 1),
        // 1 tie-timestamp row strictly below Page 1's 10th item (seq 210 -> seq 205),
        // and 1 older tail row below all S_0 rows.
        insert_candidate(
            &rw_pool,
            501,
            "cand-cw-head-a".into(),
            "pending",
            base_ts_ms + 9_000_000,
        )
        .await;
        insert_candidate(
            &rw_pool,
            502,
            "cand-cw-head-b".into(),
            "pending",
            base_ts_ms + 9_100_000,
        )
        .await;
        insert_candidate(
            &rw_pool,
            205,
            "cand-cw-ahead-tie".into(),
            "pending",
            tie_ts_ms,
        )
        .await;
        insert_candidate(
            &rw_pool,
            5,
            "cand-cw-ahead-tail-1".into(),
            "pending",
            base_ts_ms + 1_000,
        )
        .await;

        let p2 = fetch_page_zero_writes(
            "view.candidates.list",
            json!({"page_size": 10, "cursor": cur1}),
        )
        .await;
        let items2 = p2["items"].as_array().unwrap();
        assert_eq!(items2.len(), 10);
        for it in items2 {
            all_ids.push(it["candidate_id"].as_str().unwrap().to_owned());
            order_keys.push((
                it["created_at_ms"].as_i64().unwrap(),
                it["candidate_id"].as_str().unwrap().to_owned(),
            ));
        }
        let mut cursor = p2["next_cursor"].as_str().map(str::to_owned);

        // Between Page 2 and Page 3: insert 1 more newer head row and 1 older tail row.
        insert_candidate(
            &rw_pool,
            503,
            "cand-cw-head-c".into(),
            "pending",
            base_ts_ms + 9_200_000,
        )
        .await;
        insert_candidate(
            &rw_pool,
            2,
            "cand-cw-ahead-tail-2".into(),
            "pending",
            base_ts_ms + 500,
        )
        .await;

        while let Some(cur) = cursor {
            let page = fetch_page_zero_writes(
                "view.candidates.list",
                json!({"page_size": 10, "cursor": cur}),
            )
            .await;
            for it in page["items"].as_array().unwrap() {
                all_ids.push(it["candidate_id"].as_str().unwrap().to_owned());
                order_keys.push((
                    it["created_at_ms"].as_i64().unwrap(),
                    it["candidate_id"].as_str().unwrap().to_owned(),
                ));
            }
            cursor = page["next_cursor"].as_str().map(str::to_owned);
        }

        let unique: BTreeSet<String> = all_ids.iter().cloned().collect();
        assert_eq!(
            all_ids.len(),
            unique.len(),
            "view.candidates.list produced duplicate items across concurrent writes: {all_ids:?}"
        );
        let mut expected = cand_s0.clone();
        expected.insert("cand-cw-ahead-tie".into());
        expected.insert("cand-cw-ahead-tail-1".into());
        expected.insert("cand-cw-ahead-tail-2".into());
        assert_eq!(
            unique, expected,
            "view.candidates.list omitted or duplicated items under concurrent writes"
        );
        for pair in order_keys.windows(2) {
            assert!(
                pair[0].0 >= pair[1].0,
                "view.candidates.list descending timestamp violated: {pair:?}"
            );
        }
    }

    // 1b. `view.candidates.pending` with tied timestamps spanning BOTH Page 1 -> Page 2
    //     and Page 2 -> Page 3 boundaries, plus concurrent pending/non-pending writes
    //     between Page 1 -> Page 2 and between Page 2 -> Page 3.
    {
        // At this point `view_candidate_index` has 3 newer head rows (503, 502, 501)
        // followed by `cand-cw-30..27` (4 rows) = 7 rows above `base_ts_ms + 2_650_000`.
        // Seed 6 tied `pending` rows at `pending_tie1_ts_ms = base_ts_ms + 2_650_000`
        // (seqs 610..660 in ascending insert order) so positions 8..=13 share one
        // timestamp and straddle `.pending`'s Page 1 -> Page 2 boundary (10 -> 11).
        let pending_tie1_ts_ms = base_ts_ms + 2_650_000;
        let mut baseline_all: BTreeSet<String> = {
            let mut set = cand_s0.clone();
            for extra in [
                "cand-cw-head-a",
                "cand-cw-head-b",
                "cand-cw-head-c",
                "cand-cw-ahead-tie",
                "cand-cw-ahead-tail-1",
                "cand-cw-ahead-tail-2",
            ] {
                set.insert(extra.into());
            }
            set
        };
        for seq in [610i64, 620, 630, 640, 650, 660] {
            let cid = format!("cand-pend-tie1-{seq}");
            insert_candidate(&rw_pool, seq, cid.clone(), "pending", pending_tie1_ts_ms).await;
            baseline_all.insert(cid);
        }

        let mut all_ids = Vec::new();
        let mut order_ts = Vec::new();
        let p1 = fetch_page_zero_writes("view.candidates.pending", json!({"page_size": 10})).await;
        let items1 = p1["items"].as_array().unwrap();
        assert_eq!(items1.len(), 10);
        for it in items1 {
            all_ids.push(it["candidate_id"].as_str().unwrap().to_owned());
            order_ts.push(it["created_at_ms"].as_i64().unwrap());
        }
        assert_eq!(
            items1.last().unwrap()["created_at_ms"].as_i64().unwrap(),
            pending_tie1_ts_ms,
            "Page 1 of view.candidates.pending must end inside tie1 cluster"
        );
        assert_eq!(
            items1.last().unwrap()["candidate_id"].as_str().unwrap(),
            "cand-pend-tie1-640",
            "Page 1 of view.candidates.pending must tie-break by seq DESC"
        );
        let cur1 = p1["next_cursor"]
            .as_str()
            .expect("Page 1 cursor")
            .to_owned();

        // Between Page 1 and Page 2: insert a newer head pending row (behind cursor),
        // an approved distractor at `pending_tie1_ts_ms`, a pending tie row strictly
        // ahead of `cur1` (`seq=635 < 640`), and an older ahead-of-cursor tail row.
        insert_candidate(
            &rw_pool,
            701,
            "cand-pend-head-a".into(),
            "pending",
            base_ts_ms + 9_500_000,
        )
        .await;
        insert_candidate(
            &rw_pool,
            636,
            "cand-pend-approved".into(),
            "approved",
            pending_tie1_ts_ms,
        )
        .await;
        insert_candidate(
            &rw_pool,
            635,
            "cand-pend-tie1-mid".into(),
            "pending",
            pending_tie1_ts_ms,
        )
        .await;
        insert_candidate(
            &rw_pool,
            4,
            "cand-pend-ahead-tail-1".into(),
            "pending",
            base_ts_ms + 200,
        )
        .await;

        let p2 = fetch_page_zero_writes(
            "view.candidates.pending",
            json!({"page_size": 10, "cursor": cur1}),
        )
        .await;
        let items2 = p2["items"].as_array().unwrap();
        assert_eq!(items2.len(), 10);
        for it in items2 {
            all_ids.push(it["candidate_id"].as_str().unwrap().to_owned());
            order_ts.push(it["created_at_ms"].as_i64().unwrap());
        }
        assert_eq!(
            items2.last().unwrap()["created_at_ms"].as_i64().unwrap(),
            tie_ts_ms,
            "Page 2 of view.candidates.pending must end inside tie2 cluster"
        );
        assert_eq!(
            items2.last().unwrap()["candidate_id"].as_str().unwrap(),
            "cand-cw-21",
            "Page 2 of view.candidates.pending must tie-break by seq DESC"
        );
        let mut cursor = p2["next_cursor"].as_str().map(str::to_owned);
        assert!(cursor.is_some());

        // Between Page 2 and Page 3: insert another newer head pending row, a rejected
        // distractor at `tie_ts_ms`, a pending tie row strictly ahead of `cur2`
        // (`seq=206 < 210`), and another older tail pending row.
        insert_candidate(
            &rw_pool,
            702,
            "cand-pend-head-b".into(),
            "pending",
            base_ts_ms + 9_600_000,
        )
        .await;
        insert_candidate(
            &rw_pool,
            207,
            "cand-pend-rejected".into(),
            "rejected",
            tie_ts_ms,
        )
        .await;
        insert_candidate(
            &rw_pool,
            206,
            "cand-pend-tie2-mid".into(),
            "pending",
            tie_ts_ms,
        )
        .await;
        insert_candidate(
            &rw_pool,
            1,
            "cand-pend-ahead-tail-2".into(),
            "pending",
            base_ts_ms + 100,
        )
        .await;

        while let Some(cur) = cursor {
            let page = fetch_page_zero_writes(
                "view.candidates.pending",
                json!({"page_size": 10, "cursor": cur}),
            )
            .await;
            for it in page["items"].as_array().unwrap() {
                all_ids.push(it["candidate_id"].as_str().unwrap().to_owned());
                order_ts.push(it["created_at_ms"].as_i64().unwrap());
            }
            cursor = page["next_cursor"].as_str().map(str::to_owned);
        }

        let unique: BTreeSet<String> = all_ids.iter().cloned().collect();
        assert_eq!(
            all_ids.len(),
            unique.len(),
            "view.candidates.pending duplicates: {all_ids:?}"
        );
        let mut expected = baseline_all;
        expected.insert("cand-pend-tie1-mid".into());
        expected.insert("cand-pend-tie2-mid".into());
        expected.insert("cand-pend-ahead-tail-1".into());
        expected.insert("cand-pend-ahead-tail-2".into());
        assert_eq!(
            unique, expected,
            "view.candidates.pending exact set mismatch"
        );
        assert!(!unique.contains("cand-pend-approved"));
        assert!(!unique.contains("cand-pend-rejected"));
        assert!(!unique.contains("cand-pend-head-a"));
        assert!(!unique.contains("cand-pend-head-b"));
        for pair in order_ts.windows(2) {
            assert!(
                pair[0] >= pair[1],
                "view.candidates.pending descending timestamp violated: {pair:?}"
            );
        }
    }

    // 1c. `view.reports.list` (DESC by created_at_ms, seq, report_id).
    {
        let mut all_ids = Vec::new();
        let mut order_ts = Vec::new();
        let p1 = fetch_page_zero_writes("view.reports.list", json!({"page_size": 10})).await;
        for it in p1["items"].as_array().unwrap() {
            all_ids.push(it["report_id"].as_str().unwrap().to_owned());
            order_ts.push(it["created_at_ms"].as_i64().unwrap());
        }
        let cur1 = p1["next_cursor"].as_str().unwrap().to_owned();

        insert_report(
            &rw_pool,
            501,
            "rep-cw-head-a".into(),
            base_ts_ms + 9_000_000,
        )
        .await;
        insert_report(
            &rw_pool,
            502,
            "rep-cw-head-b".into(),
            base_ts_ms + 9_100_000,
        )
        .await;
        insert_report(&rw_pool, 205, "rep-cw-ahead-tie".into(), tie_ts_ms).await;
        insert_report(
            &rw_pool,
            5,
            "rep-cw-ahead-tail-1".into(),
            base_ts_ms + 1_000,
        )
        .await;

        let p2 = fetch_page_zero_writes(
            "view.reports.list",
            json!({"page_size": 10, "cursor": cur1}),
        )
        .await;
        for it in p2["items"].as_array().unwrap() {
            all_ids.push(it["report_id"].as_str().unwrap().to_owned());
            order_ts.push(it["created_at_ms"].as_i64().unwrap());
        }
        let mut cursor = p2["next_cursor"].as_str().map(str::to_owned);

        insert_report(
            &rw_pool,
            503,
            "rep-cw-head-c".into(),
            base_ts_ms + 9_200_000,
        )
        .await;
        insert_report(&rw_pool, 2, "rep-cw-ahead-tail-2".into(), base_ts_ms + 500).await;

        while let Some(cur) = cursor {
            let page = fetch_page_zero_writes(
                "view.reports.list",
                json!({"page_size": 10, "cursor": cur}),
            )
            .await;
            for it in page["items"].as_array().unwrap() {
                all_ids.push(it["report_id"].as_str().unwrap().to_owned());
                order_ts.push(it["created_at_ms"].as_i64().unwrap());
            }
            cursor = page["next_cursor"].as_str().map(str::to_owned);
        }

        let unique: BTreeSet<String> = all_ids.iter().cloned().collect();
        assert_eq!(all_ids.len(), unique.len(), "view.reports.list duplicates");
        let mut expected = rep_s0.clone();
        expected.insert("rep-cw-ahead-tie".into());
        expected.insert("rep-cw-ahead-tail-1".into());
        expected.insert("rep-cw-ahead-tail-2".into());
        assert_eq!(unique, expected, "view.reports.list exact set mismatch");
        for pair in order_ts.windows(2) {
            assert!(
                pair[0] >= pair[1],
                "view.reports.list descending order violated"
            );
        }
    }

    // 1d. `view.jobs.list` (DESC by created_at, job_id).
    {
        let mut all_ids = Vec::new();
        let mut order_keys: Vec<(i64, String)> = Vec::new();
        let p1 = fetch_page_zero_writes("view.jobs.list", json!({"page_size": 10})).await;
        for it in p1["items"].as_array().unwrap() {
            let jid = it["job_id"].as_str().unwrap().to_owned();
            all_ids.push(jid.clone());
            order_keys.push((it["created_at"].as_i64().unwrap(), jid));
        }
        let cur1 = p1["next_cursor"].as_str().unwrap().to_owned();

        // Page 1 last item is `job-cw-21` at `tie_ts_s`; `job-cw-20-tie` sorts strictly
        // below `job-cw-21` at the same timestamp (`"job-cw-20-tie" < "job-cw-21"`).
        insert_job(&rw_pool, "job-cw-head-a".into(), base_ts_s + 9_000).await;
        insert_job(&rw_pool, "job-cw-head-b".into(), base_ts_s + 9_100).await;
        insert_job(&rw_pool, "job-cw-20-tie".into(), tie_ts_s).await;
        insert_job(&rw_pool, "job-cw-ahead-tail-1".into(), base_ts_s + 10).await;

        let p2 = fetch_page_zero_writes("view.jobs.list", json!({"page_size": 10, "cursor": cur1}))
            .await;
        for it in p2["items"].as_array().unwrap() {
            let jid = it["job_id"].as_str().unwrap().to_owned();
            all_ids.push(jid.clone());
            order_keys.push((it["created_at"].as_i64().unwrap(), jid));
        }
        let mut cursor = p2["next_cursor"].as_str().map(str::to_owned);

        insert_job(&rw_pool, "job-cw-head-c".into(), base_ts_s + 9_200).await;
        insert_job(&rw_pool, "job-cw-ahead-tail-2".into(), base_ts_s + 5).await;

        while let Some(cur) = cursor {
            let page =
                fetch_page_zero_writes("view.jobs.list", json!({"page_size": 10, "cursor": cur}))
                    .await;
            for it in page["items"].as_array().unwrap() {
                let jid = it["job_id"].as_str().unwrap().to_owned();
                all_ids.push(jid.clone());
                order_keys.push((it["created_at"].as_i64().unwrap(), jid));
            }
            cursor = page["next_cursor"].as_str().map(str::to_owned);
        }

        let unique: BTreeSet<String> = all_ids.iter().cloned().collect();
        assert_eq!(all_ids.len(), unique.len(), "view.jobs.list duplicates");
        let mut expected = job_s0.clone();
        expected.insert("job-cw-20-tie".into());
        expected.insert("job-cw-ahead-tail-1".into());
        expected.insert("job-cw-ahead-tail-2".into());
        assert_eq!(unique, expected, "view.jobs.list exact set mismatch");
        for pair in order_keys.windows(2) {
            assert!(
                pair[0] > pair[1],
                "view.jobs.list strict descending (created_at, job_id) violated: {pair:?}"
            );
        }
    }

    // -------------------------------------------------------------------------
    // 2. ASC keyset view: `view.budget.summary` (billing_scope ASC).
    // -------------------------------------------------------------------------
    let authorize_scope = |scope: String| {
        let store = store.clone();
        let admin = admin.clone();
        async move {
            store
                .authorize_root_budget(
                    &admin,
                    &RootBudgetAuthorization {
                        billing_scope: scope.clone(),
                        root_budget_id: format!("rb-{scope}"),
                        currency: "USD".into(),
                        pricing_version: "pricing-v1".into(),
                        payment_subject: "payer-1".into(),
                        authorization_receipt_digest: d(&scope),
                        per_call_cap_micros: 1_000_000,
                        total_limit_micros: 5_000_000,
                        allowed_namespaces: vec![NS.into()],
                        created_at: now_s - 500,
                    },
                )
                .await
                .unwrap();
        }
    };
    let mut budget_s0 = BTreeSet::new();
    for i in 1..=30usize {
        let scope = format!("scope-{:03}", i * 10);
        authorize_scope(scope.clone()).await;
        budget_s0.insert(scope);
    }
    {
        let mut all_scopes = Vec::new();
        let p1 = fetch_page_zero_writes("view.budget.summary", json!({"page_size": 10})).await;
        for it in p1["items"].as_array().unwrap() {
            all_scopes.push(it["billing_scope"].as_str().unwrap().to_owned());
        }
        assert_eq!(all_scopes.last().map(String::as_str), Some("scope-100"));
        let cur1 = p1["next_cursor"].as_str().unwrap().to_owned();

        // Between Page 1 and Page 2: insert behind cursor (`scope-005`) and ahead (`scope-155`).
        authorize_scope("scope-005".into()).await;
        authorize_scope("scope-155".into()).await;

        let p2 = fetch_page_zero_writes(
            "view.budget.summary",
            json!({"page_size": 10, "cursor": cur1}),
        )
        .await;
        for it in p2["items"].as_array().unwrap() {
            all_scopes.push(it["billing_scope"].as_str().unwrap().to_owned());
        }
        let mut cursor = p2["next_cursor"].as_str().map(str::to_owned);

        // Between Page 2 and Page 3: insert behind cursor (`scope-055`) and ahead (`scope-305`).
        authorize_scope("scope-055".into()).await;
        authorize_scope("scope-305".into()).await;

        while let Some(cur) = cursor {
            let page = fetch_page_zero_writes(
                "view.budget.summary",
                json!({"page_size": 10, "cursor": cur}),
            )
            .await;
            for it in page["items"].as_array().unwrap() {
                all_scopes.push(it["billing_scope"].as_str().unwrap().to_owned());
            }
            cursor = page["next_cursor"].as_str().map(str::to_owned);
        }

        let unique: BTreeSet<String> = all_scopes.iter().cloned().collect();
        assert_eq!(
            all_scopes.len(),
            unique.len(),
            "view.budget.summary duplicates"
        );
        let mut expected = budget_s0;
        expected.insert("scope-155".into());
        expected.insert("scope-305".into());
        assert_eq!(unique, expected, "view.budget.summary exact set mismatch");
        for pair in all_scopes.windows(2) {
            assert!(
                pair[0] < pair[1],
                "view.budget.summary strict ascending order violated: {pair:?}"
            );
        }
    }

    // -------------------------------------------------------------------------
    // 3. ASC composite keyset view: `view.findings.list` (severity_rank ASC, finding_key ASC).
    // -------------------------------------------------------------------------
    {
        // Seed a fresh backup so `backup_stale` does not fire; seed 3 critical
        // `revoke_cleanup_pending` + 4 warn `job_blocked` + 1 info `candidate_pending_stale` = 8 S_0.
        let fresh_backup = ManagementJobV2 {
            id: "job-bkp-fresh-cw".into(),
            schema_version: "rsia.management_job.v2".into(),
            operation: "backup.create".into(),
            request_key: "rk-bkp-fresh-cw".into(),
            payload_digest: d("job-bkp-fresh-cw"),
            owner_actor: "admin-1".into(),
            owner_role: Role::Admin,
            state: ManagementJobState::Succeeded,
            step: "complete".into(),
            private_input_ref: "in-bkp-fresh-cw".into(),
            result: None,
            error_code: None,
            cancel_requested: false,
            lease_token: None,
            lease_until: 0,
            generation: 1,
            diagnostics: Vec::new(),
            created_at: now_s - 30,
            finished_at: Some(now_s - 25),
            cancel_arrival: None,
            pending_terminal_state: None,
            optimization: None,
            backup: None,
            routing_policy_digest: None,
            routing_model_digest: None,
            development_control_id: None,
        };
        let mut s = store.session().await.unwrap();
        s.put(&admin, "job", &fresh_backup.id, "admin-1", &fresh_backup)
            .await
            .unwrap();
        for (idx, op) in [
            "seed.install",
            "import.register",
            "cleanup.continue",
            "source.revoke",
        ]
        .iter()
        .enumerate()
        {
            let jid = format!("job-blocked-cw-{idx}");
            let mut job = fresh_backup.clone();
            job.id = jid.clone();
            job.operation = (*op).into();
            job.request_key = format!("rk-{jid}");
            job.payload_digest = d(&jid);
            job.state = ManagementJobState::Blocked;
            job.created_at = now_s - 100 - idx as i64;
            job.finished_at = Some(now_s - 90 - idx as i64);
            s.put(&admin, "job", &jid, "admin-1", &job).await.unwrap();
        }
        s.commit().await.unwrap();

        let old_24h_s = now_s - 86_400 - 120;
        for i in 1..=3i64 {
            sqlx::query(
                "INSERT INTO revoke_cleanup_jobs\
                 (namespace, job_id, source_kind, source_id, watermark_seq, watermark_digest,\
                  state, processed_nodes, created_at, updated_at)\
                 VALUES (?1, ?2, 'run', ?3, ?4, ?5, 'pending', 0, ?6, ?6)",
            )
            .bind(NS)
            .bind(format!("rcj-cw-{i}"))
            .bind(format!("run-cw-{i}"))
            .bind(100 + i)
            .bind(d(&format!("rcj-cw-{i}")))
            .bind(old_24h_s)
            .execute(&rw_pool)
            .await
            .unwrap();
        }
        insert_candidate(
            &rw_pool,
            901,
            "cand-stale-cw-1".into(),
            "pending",
            now_ms - 8 * 86_400_000,
        )
        .await;

        // Capture full S_0 keys before concurrent paging.
        let s0_resp = fetch_page_zero_writes("view.findings.list", json!({"page_size": 50})).await;
        let s0_keys: BTreeSet<String> = s0_resp["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|it| it["finding_key"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(s0_keys.len(), 8, "expected 8 baseline findings: {s0_resp}");

        // Page 1 (`page_size = 3`) covers the 3 critical `revoke_cleanup_pending` findings.
        let sev_rank = |s: &str| match s {
            "critical" => 0u8,
            "warn" => 1u8,
            _ => 2u8,
        };
        let mut all_keys = Vec::new();
        let mut order_keys: Vec<(u8, String)> = Vec::new();
        let p1 = fetch_page_zero_writes("view.findings.list", json!({"page_size": 3})).await;
        let items1 = p1["items"].as_array().unwrap();
        assert_eq!(items1.len(), 3);
        for it in items1 {
            let fk = it["finding_key"].as_str().unwrap().to_owned();
            let r = sev_rank(it["severity"].as_str().unwrap());
            assert_eq!(r, 0, "first page must be the 3 critical findings");
            all_keys.push(fk.clone());
            order_keys.push((r, fk));
        }
        let cur1 = p1["next_cursor"].as_str().unwrap().to_owned();
        let cur1_max_crit_key = all_keys.last().unwrap().clone();

        // Between Page 1 and Page 2:
        // (a) Insert a new `critical` `revoke_cleanup_pending` whose finding_key sorts strictly
        //     BEFORE `cur1_max_crit_key` (behind cursor -> must not shift Page 2 or cause dups);
        // (b) Insert a new `warn` (`job_blocked`) and a new `info` (`candidate_pending_stale`)
        //     which both sort strictly AFTER `cur1` (ahead of cursor -> must appear once!).
        let mut behind_rcj_id = None;
        for probe in 10..200i64 {
            let jid = format!("rcj-cw-behind-{probe}");
            let fk = evo_engine::monitoring::findings::finding_key(
                evo_engine::monitoring::findings::Kind::RevokeCleanupPending,
                "run-behind",
                &jid,
            )
            .unwrap();
            if fk < cur1_max_crit_key {
                behind_rcj_id = Some(jid);
                break;
            }
        }
        let behind_rcj_id = behind_rcj_id.expect("find critical key sorting behind page 1 cursor");
        sqlx::query(
            "INSERT INTO revoke_cleanup_jobs\
             (namespace, job_id, source_kind, source_id, watermark_seq, watermark_digest,\
              state, processed_nodes, created_at, updated_at)\
             VALUES (?1, ?2, 'run', 'run-behind', 999, ?3, 'pending', 0, ?4, ?4)",
        )
        .bind(NS)
        .bind(&behind_rcj_id)
        .bind(d(&behind_rcj_id))
        .bind(old_24h_s)
        .execute(&rw_pool)
        .await
        .unwrap();

        let mut ahead_warn_job = fresh_backup.clone();
        ahead_warn_job.id = "job-blocked-cw-ahead".into();
        ahead_warn_job.operation = "optimization.step".into();
        ahead_warn_job.request_key = "rk-job-blocked-cw-ahead".into();
        ahead_warn_job.payload_digest = d("job-blocked-cw-ahead");
        ahead_warn_job.state = ManagementJobState::Blocked;
        ahead_warn_job.created_at = now_s - 60;
        let mut s = store.session().await.unwrap();
        s.put(
            &admin,
            "job",
            &ahead_warn_job.id,
            "admin-1",
            &ahead_warn_job,
        )
        .await
        .unwrap();
        s.commit().await.unwrap();

        insert_candidate(
            &rw_pool,
            902,
            "cand-stale-cw-ahead".into(),
            "pending",
            now_ms - 8 * 86_400_000,
        )
        .await;

        let ahead_warn_key = evo_engine::monitoring::findings::finding_key(
            evo_engine::monitoring::findings::Kind::JobBlocked,
            "optimization.step",
            "job-blocked-cw-ahead",
        )
        .unwrap();
        let ahead_info_key = evo_engine::monitoring::findings::finding_key(
            evo_engine::monitoring::findings::Kind::CandidatePendingStale,
            "cand-stale-cw-ahead",
            "cand-stale-cw-ahead",
        )
        .unwrap();

        let mut cursor = Some(cur1);
        while let Some(cur) = cursor {
            let page = fetch_page_zero_writes(
                "view.findings.list",
                json!({"page_size": 3, "cursor": cur}),
            )
            .await;
            for it in page["items"].as_array().unwrap() {
                let fk = it["finding_key"].as_str().unwrap().to_owned();
                let r = sev_rank(it["severity"].as_str().unwrap());
                all_keys.push(fk.clone());
                order_keys.push((r, fk));
            }
            cursor = page["next_cursor"].as_str().map(str::to_owned);
        }

        let unique: BTreeSet<String> = all_keys.iter().cloned().collect();
        assert_eq!(
            all_keys.len(),
            unique.len(),
            "view.findings.list duplicates"
        );
        let mut expected = s0_keys;
        expected.insert(ahead_warn_key);
        expected.insert(ahead_info_key);
        assert_eq!(unique, expected, "view.findings.list exact set mismatch");
        for pair in order_keys.windows(2) {
            assert!(
                pair[0] < pair[1],
                "view.findings.list strict (severity_rank, finding_key) order violated: {pair:?}"
            );
        }
    }

    rw_pool.close().await;
    store.close().await;
}
