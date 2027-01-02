//! Real-process `rsia serve` tests for startup formal registration version
//! chain validation (`plan2:RV-180`, `plan2:UV-38`, `plan2:UV-39`).
//!
//! Seeds a genuine deliverable active release on `default:hc-a:http` pinned to
//! registration version `v1`, appends `v2` and `v3` in the chain, then deletes
//! ONLY the middle version `v2` before Boot 1:
//! - Boot 1: `v1` (pinned by the active release) and `v3` (latest) remain
//!   intact, so without startup chain validation `rsia serve` would return
//!   HTTP 200 delivering `"serve-chain-active-skill"`. With startup validation,
//!   `rsia serve` starts cleanly, logs exact 1 stderr diagnostic line for
//!   `failed_version=2 failure_kind=chain_broken`, refuses `hc-a` prepare with
//!   HTTP 409 `{"error":{"code":"conflict"}}` and zero runs written, while
//!   `hc-b` continues returning HTTP 200.
//! - Boot 2: restores `v2` and restarts `rsia serve`; zero stderr failure
//!   lines are emitted and `hc-a` prepare returns HTTP 200 delivering
//!   `"serve-chain-active-skill"`.

#![cfg(unix)]

use evo_core::contract::{
    HostSurfaceClassificationV2, HostSurfaceRegistrationV2, ImproverPatch, PatchOp, Profile,
    ReviewedHostSourceEnvelopeV1, RunProjection, SkillPatch, SkillSnapshot, SurfaceCoverage,
    SystemSnapshot,
};
use evo_core::evaluation::{
    CompleteEpisodeCostMeasurements, ExperimentPlan, FixedOptimizerArm, FixedOptimizerSpec,
    FixedRegressionThreshold, FormalExperimentPlanV41, FormalStatisticalUnit, Money,
    OptimizationBudgetPlan, OptimizerComparisonContract, ProfileKind, RootStageBudgetPlanV1,
};
use evo_core::evidence::{ExecutionAttestation, Purpose, TaskOrigin};
use evo_core::holdout::{
    AnchorCoverageMatrix, CriticalCapabilityCoverage, FrozenCandidatePair, HoldoutManifest,
    SequentialMode,
};
use evo_core::optimization::{OptimizationTrace, TraceOutcome};
use evo_core::sequential::{AlphaAllocation, FormalClaimKind, ResearchFamilyAlphaPlan};
use evo_core::{
    ArtifactKind, Context, Error, FailureClass, Feedback, Outcome, Prepare, Proposal, Role,
    Strategy, canonical_fingerprint, fingerprint, hash,
};
use evo_engine::dispatch::ManagementDispatcher;
use evo_engine::evidence::{StoredRunRecord, StoredTraceAuthority, store_trace_authority};
use evo_engine::formal_authority::{
    CONTROL_PRINCIPAL_ACTION_SCHEMA, CompilerInputRequest, EmptyRootAuthorization,
    EpisodeCostRecord, FormalOperatorCommand, FormalProviderCaptureRecord,
    FormalRegistrationVersion, FrozenCompilerProfile, HOST_SCHEMA, LoadedRegisteredFormalHost,
    METER_SCHEMA, PRINCIPAL_ACTION_SCHEMA, PRINCIPALS_SCHEMA, PROFILE_SCHEMA, PROVIDER_SCHEMA,
    PrincipalAuthorityService, REGISTRATION_VERSION_SCHEMA, ROOT_SCHEMA,
    RegisteredExternalProvider, RegisteredFormalHost, RegisteredPrincipal, RegisteredPrincipalSet,
    RegisteredResourceInstrumentation, TypedContentRef, content_digest, empty_root_strategy,
    resolve_current_bundle_in_session, resolve_current_compiler_inputs,
};
use evo_engine::model::FormalTaskRequest;
use evo_engine::release_store::{
    CompletePrepareRunRequest, CurrentStageBundleRequest, PROFILE_POINTER_SCHEMA,
    PersistentProfilePointer, PersistentRelease, PersistentReleaseState, ReleaseStore,
    TrustedHostExecutionEvidence, TypedSourceRef,
};
use evo_engine::service::HostService;
use evo_engine::streaming_evaluator::{
    EvaluationEvidenceScope, EvaluationTargetKind, ExecutionReceiptRequest, ExecutionSide,
    FixedGraderMethod, FixedGraderSpec, FrozenOracleEntry, GraderReceiptRequest,
    IndependentEvaluationControl, IssueTicketRequest, ProtectedHoldoutRecordV2, ProtectedInputRef,
    RegisteredEvaluationControlV3, StartExecutionRequest,
};
use evo_http::{AuthIdentity, AuthRegistry, HttpState, IDENTITIES_SCHEMA_V1, PrepareConfigTable};
use evo_storage::budget::{
    BudgetArtifact, BudgetCallFence, BudgetCallReservation, BudgetExecutionProvenance, BudgetStage,
    E05TicketWitness, ModelCallSettlementEvidence, RootBudgetAuthorization,
    RootStagePlanBindRequest, StagePlanAttribution, UsageCharge,
};
use evo_storage::sqlx::{self, Connection, Row, SqliteConnection, sqlite::SqliteConnectOptions};
use evo_storage::{Session, Store};
use rmcp::serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, Permissions};
use std::net::TcpListener;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const NS: &str = "serve-chain-ns";
const TOK_HCA_HTTP: &str = "tok_chain_hca_http_secret_0123456789abcd";
const TOK_HCB_HTTP: &str = "tok_chain_hcb_http_secret_0123456789abcd";
const TOK_ADMIN: &str = "tok_chain_admin_secret_0123456789abcdef0";
const GRADER_KEY: &str = "RSIA_SERVE_CHAIN_GRADER_KEY";
const GRADER_SECRET: &str = "serve-chain-grader-secret-32bytes!";
const CHILD_ENV: &str = "RSIA_SERVE_CHAIN_E2E_CHILD";
const CHILD_ENV_EIGHT: &str = "RSIA_SERVE_CHAIN_EIGHT_CHILD";
const DONE_MARKER: &str = "RSIA-SERVE-CHAIN-E2E-OK";
const DONE_MARKER_EIGHT: &str = "RSIA-SERVE-CHAIN-EIGHT-OK";
const TOK_HOST: &str = "tok_chain_host_secret_0123456789abcdef01";
const TOK_AGENT: &str = "tok_chain_agent_secret_0123456789abcdef0";
const ACTIVE_SKILL_CONTENT: &str = "serve-chain-active-skill";
const MANDATORY_CTX: &str = "serve-chain-mandatory-context";

struct TempScratch(PathBuf);

impl TempScratch {
    fn new(tag: &str) -> Self {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "rsia-serve-chain-{tag}-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o700)).unwrap();
        Self(path.canonicalize().unwrap())
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempScratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_loopback_addr() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().to_string()
}

fn write_0600(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
}

async fn write_witness<T: Serialize>(
    s: &mut Session,
    ctx: &Context,
    kind: &str,
    id: &str,
    body: &T,
) {
    let prefix = match ctx.role() {
        Role::Admin => "formal.admin.content.v1",
        Role::Evaluator => "formal.evaluator.content.v1",
        Role::Host => "formal.host.content.v1",
        _ => panic!("unsupported witness role {:?}", ctx.role()),
    };
    let op = format!(
        "{prefix}.{}",
        fingerprint(&(ctx.namespace(), kind, id)).unwrap()
    );
    let entity = fingerprint(&(ctx.namespace(), kind, id, content_digest(body).unwrap())).unwrap();
    s.audit(ctx, &op, &entity).await.unwrap();
}

#[allow(clippy::too_many_arguments)]
async fn put_principal_action_v2(
    s: &mut Session,
    host: &RegisteredFormalHost,
    principals: &RegisteredPrincipalSet,
    grader: &Context,
    role: Role,
    kind: &str,
    id: &str,
    subject_content_digest: String,
    operation: &str,
    authenticated_request_digest: String,
) {
    let p = match role {
        Role::Admin => &principals.administrator,
        Role::Worker => &principals.worker,
        Role::Evaluator => &principals.grader,
        Role::Host => &principals.host,
        _ => panic!("unsupported principal role {role:?}"),
    };
    let is_control = role == Role::Evaluator && operation == "register_control";
    let schema = if is_control {
        CONTROL_PRINCIPAL_ACTION_SCHEMA
    } else {
        PRINCIPAL_ACTION_SCHEMA
    };
    let action_id = format!(
        "principal-action-{}",
        if is_control {
            fingerprint(&(kind, id, role, CONTROL_PRINCIPAL_ACTION_SCHEMA)).unwrap()
        } else {
            fingerprint(&(kind, id, role)).unwrap()
        }
    );
    let action = json!({
        "id": action_id,
        "schema_version": schema,
        "namespace": host.namespace,
        "host_registration_id": host.id,
        "host_digest": fingerprint(host).unwrap(),
        "principal_set_digest": principals.binding_digest().unwrap(),
        "role": role,
        "actor": p.actor,
        "uid": p.uid,
        "principal": p.principal,
        "credential_digest": p.credential_digest,
        "subject_kind": kind,
        "subject_id": id,
        "subject_content_digest": subject_content_digest,
        "operation": operation,
        "authenticated_request_digest": authenticated_request_digest,
        "peer_uid": p.uid,
        "peer_gid": if is_control { json!(100) } else { Value::Null },
        "peer_pid": Value::Null,
        "authority_pid": std::process::id(),
        "authority_uid": principals.grader.uid,
        "authority_executable_digest": host.grader_code_digest,
    });
    s.put(grader, "artifact", &action_id, grader.actor(), &action)
        .await
        .unwrap();
    write_witness(s, grader, "artifact", &action_id, &action).await;
    s.put_edge(grader, "artifact", &action_id, "artifact", &principals.id)
        .await
        .unwrap();
    s.put_edge(grader, kind, id, "artifact", &action_id)
        .await
        .unwrap();
}

async fn register_surface(admin: &Context, store: &Store, id: &str, host: &str, version: &str) {
    let original = json!({
        "schema_version": "rsia.host_reviewed_declarations.v1",
        "host": host,
        "host_version": version,
        "declarations": [{
            "name": "model",
            "value_type": "string",
            "enum_values": [],
            "default": {"kind": "value", "value": "disabled"}
        }]
    });
    let source = ReviewedHostSourceEnvelopeV1 {
        schema_version: "rsia.host_source_envelope.v1".into(),
        source_kind: "reviewed_fixture".into(),
        source_schema: "rsia.host_reviewed_declarations.v1".into(),
        extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
        original_utf8: serde_json::to_string(&original).unwrap(),
    };
    let raw_source = serde_json::to_string(&source).unwrap();
    evo_engine::hosts::register_reviewed_host_surface_json(
        admin,
        store,
        id,
        &raw_source,
        HostSurfaceRegistrationV2 {
            adapter_version: "1.0.0".into(),
            classifications: vec![HostSurfaceClassificationV2 {
                name: "model".into(),
                coverage: SurfaceCoverage::RuntimeOwned,
                mapped_field: None,
                reason: "serve chain surface fixture".into(),
                renamed_from: None,
                test_ref: None,
                capability: None,
                consumer: None,
            }],
            retired: vec![],
        },
        None,
    )
    .await
    .unwrap();
}

async fn seed_real_active_release_with_three_version_chain(
    store: &Store,
    profile_id: &str,
    cfg: &evo_core::prepare_contract::CompleteHostPrepareConfig,
    workspace: &Path,
) -> String {
    let self_uid = fs::metadata(workspace).unwrap().uid();
    let mut other_uids = (20_001_u32..).filter(|uid| *uid != self_uid);
    let (host_uid, admin_uid, worker_uid) = (
        other_uids.next().unwrap(),
        other_uids.next().unwrap(),
        other_uids.next().unwrap(),
    );
    let exe_digest = hash(&fs::read(std::env::current_exe().unwrap()).unwrap());
    let workspace_str = workspace.to_str().unwrap().to_owned();

    let mk_principal = |uid: u32, actor: &str, secret: &str| RegisteredPrincipal {
        uid,
        actor: actor.into(),
        principal: hash(secret.as_bytes()),
        credential_digest: hash(secret.as_bytes()),
    };
    let mut principals = RegisteredPrincipalSet {
        id: String::new(),
        schema_version: PRINCIPALS_SCHEMA.into(),
        namespace: NS.into(),
        host_registration_id: String::new(),
        version: 1,
        host: mk_principal(host_uid, "chain-host", "serve-chain-host-secret-32-bytes!!"),
        grader: mk_principal(self_uid, "chain-grader", GRADER_SECRET),
        administrator: mk_principal(
            admin_uid,
            "chain-admin",
            "serve-chain-admin-secret-32-bytes!",
        ),
        worker: mk_principal(
            worker_uid,
            "chain-worker",
            "serve-chain-worker-secret-32bytes!",
        ),
    };
    let legacy_snapshot = SystemSnapshot {
        schema_version: "rsia.system_snapshot.v1".into(),
        profile_id: profile_id.into(),
        host_id: cfg.system_snapshot.host_id.clone(),
        host_version: cfg.system_snapshot.host_version.clone(),
        model_id: cfg.system_snapshot.model_id.clone(),
        tools: cfg.system_snapshot.tools.clone(),
        mandatory_context_digest: hash(MANDATORY_CTX.as_bytes()),
    };
    let mut host_v1 = RegisteredFormalHost {
        id: "host-serve-chain-v1".into(),
        schema_version: HOST_SCHEMA.into(),
        namespace: NS.into(),
        host_id: legacy_snapshot.host_id.clone(),
        host_version: legacy_snapshot.host_version.clone(),
        code_digest: hash(b"serve-chain-host-code-v1"),
        grader_code_digest: exe_digest.clone(),
        host_uid: principals.host.uid,
        grader_uid: principals.grader.uid,
        administrator_uid: principals.administrator.uid,
        host_workspace: "/unavailable/serve-chain-host".into(),
        grader_workspace: workspace_str.clone(),
        grader_credential_environment_key: GRADER_KEY.into(),
        host_principal: principals.host.principal.clone(),
        grader_principal: principals.grader.principal.clone(),
        administrator_principal: principals.administrator.principal.clone(),
        worker_principal: principals.worker.principal.clone(),
        credential_binding_digest: String::new(),
        isolated_workspace_digest: hash(b"/unavailable/serve-chain-host"),
        grader_workspace_digest: hash(workspace_str.as_bytes()),
        snapshot: legacy_snapshot.clone(),
        capabilities: cfg.host_capabilities.clone(),
        host_surface_digest: hash(b"serve-chain-surface-v1"),
        adapter_digest: hash(b"serve-chain-adapter-v1"),
        authorized_by: principals.administrator.actor.clone(),
    };
    principals.host_registration_id = host_v1.id.clone();
    principals.id = format!("formal-principals-{}", host_v1.id);
    host_v1.credential_binding_digest = principals.binding_digest().unwrap();
    principals.validate(&host_v1).unwrap();
    let loaded_host_v1: LoadedRegisteredFormalHost = host_v1.clone().into();

    let prov_v1 = RegisteredExternalProvider {
        id: "prov-serve-chain-v1".into(),
        schema_version: PROVIDER_SCHEMA.into(),
        namespace: NS.into(),
        host_registration_id: host_v1.id.clone(),
        endpoint: "https://provider.serve-chain.invalid/v1/chat/completions".into(),
        provider_model: host_v1.snapshot.model_id.clone(),
        model_digest: hash(b"serve-chain-model-digest"),
        transport_code_digest: host_v1.code_digest.clone(),
        credential_environment_key: "RSIA_SERVE_CHAIN_UNUSED_PROVIDER_KEY".into(),
        credential_principal: host_v1.host_principal.clone(),
        currency: "USD".into(),
        pricing_version: "pricing-v1".into(),
        input_micros_per_million_tokens: 1,
        output_micros_per_million_tokens: 2,
        max_output_tokens: 128,
        authorized_by: principals.administrator.actor.clone(),
    };
    let meter_v1 = RegisteredResourceInstrumentation {
        id: "meter-serve-chain-v1".into(),
        schema_version: METER_SCHEMA.into(),
        namespace: NS.into(),
        host_registration_id: host_v1.id.clone(),
        endpoint: "https://meter.serve-chain.invalid/v1/episodes".into(),
        credential_environment_key: "RSIA_SERVE_CHAIN_UNUSED_METER_KEY".into(),
        credential_principal: hash(b"serve-chain-meter-principal"),
        instrumentation_code_digest: hash(b"serve-chain-meter-code"),
        authorized_by: principals.administrator.actor.clone(),
    };

    let env_digest = cfg
        .system_snapshot
        .environment_digest(&cfg.host_capabilities)
        .unwrap();
    let mk_profile = |ver: u64| FrozenCompilerProfile {
        id: format!("prof-serve-chain-v{ver}"),
        schema_version: PROFILE_SCHEMA.into(),
        namespace: NS.into(),
        profile_id: profile_id.into(),
        version: ver,
        host_registration_id: host_v1.id.clone(),
        provider_registration_id: prov_v1.id.clone(),
        resource_instrumentation_id: Some(meter_v1.id.clone()),
        system_snapshot: legacy_snapshot.clone(),
        capabilities: cfg.host_capabilities.clone(),
        environment_digest: env_digest.clone(),
        baseline_skill: SkillSnapshot::empty(),
        baseline_strategy: Strategy::default(),
        dependencies: vec![],
        purpose: Purpose::Development,
        application_order: vec!["mandatory_context".into(), "skill".into(), "task".into()],
        authorized_by: principals.administrator.actor.clone(),
    };
    let prof_v1 = mk_profile(1);
    let prof_v2 = mk_profile(2);
    let prof_v3 = mk_profile(3);
    let root_v1 = EmptyRootAuthorization {
        id: "empty-root-serve-chain-v1".into(),
        schema_version: ROOT_SCHEMA.into(),
        namespace: NS.into(),
        profile_registration_id: prof_v1.id.clone(),
        profile_digest: fingerprint(&prof_v1).unwrap(),
        host_registration_id: host_v1.id.clone(),
        skill: SkillSnapshot::empty(),
        strategy: empty_root_strategy(),
        authorized_by: principals.administrator.actor.clone(),
    };

    let admin = Context::new(NS, &principals.administrator.actor, Role::Admin).unwrap();
    let worker = Context::new(NS, &principals.worker.actor, Role::Worker).unwrap();
    let grader = Context::new(NS, &principals.grader.actor, Role::Evaluator).unwrap();
    let host_ctx = Context::new(NS, &principals.host.actor, Role::Host).unwrap();

    let sel_id = format!("formal-profile-{profile_id}");
    let sel_v1 = json!({
        "id": sel_id,
        "schema_version": "rsia.formal_profile_selection.v1",
        "profile_id": profile_id,
        "registration_id": prof_v1.id,
        "registration_digest": fingerprint(&prof_v1).unwrap(),
    });
    let parent_digest = root_v1.digest().unwrap();
    let parent_sel = json!({
        "id": parent_digest,
        "schema_version": "rsia.formal_parent_selection.v1",
        "authority": {"EmptyRoot": {"id": root_v1.id}},
    });

    let regver_v1 = FormalRegistrationVersion {
        id: FormalRegistrationVersion::compute_id(NS, profile_id, 1).unwrap(),
        schema_version: REGISTRATION_VERSION_SCHEMA.into(),
        namespace: NS.into(),
        profile_id: profile_id.into(),
        version: 1,
        profile_registration_id: prof_v1.id.clone(),
        profile_registration_digest: fingerprint(&prof_v1).unwrap(),
        host_registration_id: host_v1.id.clone(),
        host_registration_digest: fingerprint(&loaded_host_v1).unwrap(),
        previous_version_digest: None,
    };

    // Install v1 host, provider, meter, profile, regver_v1, selection, empty root, and parent selection
    // first (before PrincipalSetObservation & PrincipalActions so single-UID staging runs cleanly,
    // and with regver_v1 present so compiler-binding pins immutable regver_v1 instead of mutable formal-profile-*).
    {
        let mut s = store.session().await.unwrap();
        s.put(&admin, "artifact", &host_v1.id, admin.actor(), &host_v1)
            .await
            .unwrap();
        write_witness(&mut s, &admin, "artifact", &host_v1.id, &host_v1).await;

        s.put(&admin, "artifact", &prov_v1.id, admin.actor(), &prov_v1)
            .await
            .unwrap();
        write_witness(&mut s, &admin, "artifact", &prov_v1.id, &prov_v1).await;
        s.put_edge(&admin, "artifact", &prov_v1.id, "artifact", &host_v1.id)
            .await
            .unwrap();

        s.put(&admin, "artifact", &meter_v1.id, admin.actor(), &meter_v1)
            .await
            .unwrap();
        write_witness(&mut s, &admin, "artifact", &meter_v1.id, &meter_v1).await;
        s.put_edge(&admin, "artifact", &meter_v1.id, "artifact", &host_v1.id)
            .await
            .unwrap();

        s.put(&admin, "artifact", &prof_v1.id, admin.actor(), &prof_v1)
            .await
            .unwrap();
        write_witness(&mut s, &admin, "artifact", &prof_v1.id, &prof_v1).await;
        for dep in [&host_v1.id, &prov_v1.id, &meter_v1.id] {
            s.put_edge(&admin, "artifact", &prof_v1.id, "artifact", dep)
                .await
                .unwrap();
        }

        s.put(&admin, "artifact", &regver_v1.id, admin.actor(), &regver_v1)
            .await
            .unwrap();
        write_witness(&mut s, &admin, "artifact", &regver_v1.id, &regver_v1).await;
        s.put_edge(&admin, "artifact", &regver_v1.id, "artifact", &prof_v1.id)
            .await
            .unwrap();
        s.put_edge(&admin, "artifact", &regver_v1.id, "artifact", &host_v1.id)
            .await
            .unwrap();

        s.put(&admin, "artifact", &sel_id, admin.actor(), &sel_v1)
            .await
            .unwrap();
        write_witness(&mut s, &admin, "artifact", &sel_id, &sel_v1).await;

        s.put(&admin, "artifact", &root_v1.id, admin.actor(), &root_v1)
            .await
            .unwrap();
        write_witness(&mut s, &admin, "artifact", &root_v1.id, &root_v1).await;
        s.put_edge(&admin, "artifact", &root_v1.id, "artifact", &prof_v1.id)
            .await
            .unwrap();
        s.put_edge(&admin, "artifact", &root_v1.id, "artifact", &host_v1.id)
            .await
            .unwrap();

        s.put(
            &admin,
            "formal_parent",
            &parent_digest,
            admin.actor(),
            &parent_sel,
        )
        .await
        .unwrap();
        write_witness(&mut s, &admin, "formal_parent", &parent_digest, &parent_sel).await;
        s.put_edge(
            &admin,
            "formal_parent",
            &parent_digest,
            "artifact",
            &root_v1.id,
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
    }

    // Seed trusted development source & watermark.
    let src_body = "trusted dev body for serve chain e2e";
    let src_auth = StoredTraceAuthority {
        schema_version: "rsia.optimization.source.v1".into(),
        record: StoredRunRecord {
            id: "src-serve-chain".into(),
            body: src_body.as_bytes().to_vec(),
            parent_family: "fam-serve-chain".into(),
            task_origin: TaskOrigin::TrustedRun,
            execution_attestation: ExecutionAttestation::TrustedHost,
            purpose: Purpose::Development,
        },
        trace: OptimizationTrace {
            run_id: "src-serve-chain".into(),
            parent_family: "fam-serve-chain".into(),
            source_digest: hash(src_body.as_bytes()),
            purpose: Purpose::Development,
            outcome: TraceOutcome::Success,
            diagnosis: None,
            excerpt: src_body.into(),
            seed: 1,
        },
        excerpt_start: 0,
        excerpt_end: src_body.len(),
    };
    store_trace_authority(store, &host_ctx, &src_auth)
        .await
        .unwrap();
    let wm = {
        let mut s = store.session().await.unwrap();
        let w = s
            .bump_watermark(&host_ctx, &hash(b"serve-chain-wm"))
            .await
            .unwrap() as u64;
        s.commit().await.unwrap();
        w
    };

    // Compile baseline and candidate bundles from empty root v1.
    let compile_one = |skill_patch: SkillPatch| {
        let store = store.clone();
        let worker = worker.clone();
        let prof_v1 = prof_v1.clone();
        let root_v1 = root_v1.clone();
        async move {
            let req = CompilerInputRequest {
                profile: Profile {
                    id: prof_v1.profile_id.clone(),
                    evolution_enabled: true,
                    parent_digest: root_v1.digest().unwrap(),
                    baseline_digest: prof_v1.baseline_digest().unwrap(),
                },
                search_parent: root_v1.skill.clone(),
                baseline: prof_v1.baseline_skill.clone(),
                search_parent_strategy: root_v1.strategy.clone(),
                expected_parent_strategy_digest: Some(fingerprint(&root_v1.strategy).unwrap()),
                baseline_strategy: prof_v1.baseline_strategy.clone(),
                capabilities: prof_v1.capabilities.clone(),
                environment_digest: prof_v1.environment_digest.clone(),
                purpose: Purpose::Development,
                revoke_watermark: wm,
            };
            let mut s = store.session().await.unwrap();
            let inputs = resolve_current_compiler_inputs(&mut s, &worker, &req)
                .await
                .unwrap();
            s.commit().await.unwrap();
            inputs
                .compile(
                    &skill_patch,
                    &ImproverPatch {
                        instruction: PatchOp::ResetToBaseline,
                        max_candidates: PatchOp::ResetToBaseline,
                        max_rounds: PatchOp::ResetToBaseline,
                    },
                )
                .unwrap()
        }
    };
    let base_bundle = compile_one(SkillPatch {
        content: PatchOp::ResetToBaseline,
        applicability: PatchOp::ResetToBaseline,
        counterexample: PatchOp::ResetToBaseline,
        required_capabilities: PatchOp::ResetToBaseline,
        dependencies: PatchOp::ResetToBaseline,
    })
    .await;
    let cand_bundle = compile_one(SkillPatch {
        content: PatchOp::Set {
            value: ACTIVE_SKILL_CONTENT.into(),
        },
        applicability: PatchOp::ResetToBaseline,
        counterexample: PatchOp::ResetToBaseline,
        required_capabilities: PatchOp::ResetToBaseline,
        dependencies: PatchOp::ResetToBaseline,
    })
    .await;

    // Stage candidate via ReleaseStore::stage_current_bundle, then install the
    // PrincipalSetObservation and PrincipalAction records for all v1 objects and the candidate.
    let cand_id = hash(b"serve-chain-cand-v1");
    let staged = ReleaseStore::stage_current_bundle(
        &worker,
        store,
        CurrentStageBundleRequest {
            candidate_id: cand_id.clone(),
            bundle: cand_bundle.clone(),
            environment_digest: env_digest.clone(),
            revoke_watermark: wm,
            sources: vec![TypedSourceRef {
                kind: "run".into(),
                id: "src-serve-chain".into(),
                content_digest: src_auth.trace.source_digest.clone(),
            }],
            proposer_actor: worker.actor().into(),
        },
    )
    .await
    .unwrap();
    {
        let obs = json!({
            "id": principals.id,
            "schema_version": "rsia.formal_principal_set_observation.v1",
            "namespace": NS,
            "host_digest": fingerprint(&host_v1).unwrap(),
            "principals": principals,
            "grader_pid": std::process::id(),
            "grader_uid": principals.grader.uid,
            "grader_executable_digest": host_v1.grader_code_digest,
            "grader_workspace": host_v1.grader_workspace,
        });
        let mut s = store.session().await.unwrap();
        s.put(&admin, "artifact", &principals.id, admin.actor(), &obs)
            .await
            .unwrap();
        write_witness(&mut s, &admin, "artifact", &principals.id, &obs).await;
        write_witness(&mut s, &grader, "artifact", &principals.id, &obs).await;
        let prov_cmd_digest = fingerprint(&prov_v1).unwrap();
        for (kind, id, digest_val, op, req_d) in [
            (
                "artifact",
                host_v1.id.as_str(),
                content_digest(&host_v1).unwrap(),
                "bootstrap",
                fingerprint(&host_v1).unwrap(),
            ),
            (
                "artifact",
                prov_v1.id.as_str(),
                content_digest(&prov_v1).unwrap(),
                "register_provider",
                prov_cmd_digest,
            ),
            (
                "artifact",
                meter_v1.id.as_str(),
                content_digest(&meter_v1).unwrap(),
                "register_meter",
                fingerprint(&meter_v1).unwrap(),
            ),
            (
                "artifact",
                prof_v1.id.as_str(),
                content_digest(&prof_v1).unwrap(),
                "freeze_profile",
                fingerprint(&prof_v1).unwrap(),
            ),
            (
                "artifact",
                sel_id.as_str(),
                content_digest(&sel_v1).unwrap(),
                "freeze_profile",
                fingerprint(&sel_v1).unwrap(),
            ),
            (
                "artifact",
                root_v1.id.as_str(),
                content_digest(&root_v1).unwrap(),
                "empty_root",
                fingerprint(&root_v1).unwrap(),
            ),
            (
                "formal_parent",
                parent_digest.as_str(),
                content_digest(&parent_sel).unwrap(),
                "empty_root",
                fingerprint(&parent_sel).unwrap(),
            ),
        ] {
            put_principal_action_v2(
                &mut s,
                &host_v1,
                &principals,
                &grader,
                Role::Admin,
                kind,
                id,
                digest_val,
                op,
                req_d,
            )
            .await;
        }
        put_principal_action_v2(
            &mut s,
            &host_v1,
            &principals,
            &grader,
            Role::Worker,
            "artifact",
            &staged.id,
            content_digest(&staged).unwrap(),
            "stage",
            fingerprint(&staged).unwrap(),
        )
        .await;
        s.commit().await.unwrap();
    }

    // Build and persist RegisteredEvaluationControlV3, root budget, holdout, and ticket.
    let billing_scope = "billing-serve-chain".to_owned();
    let family_id = "family-serve-chain".to_owned();
    let attempt_id = "attempt-serve-chain".to_owned();
    let money = || Money {
        currency: "USD".into(),
        pricing_version: "pricing-v1".into(),
        amount: "0.001".into(),
    };
    let mut v1 = ExperimentPlan::first_low_risk("serve-chain-exp", 60).unwrap();
    v1.n_planned = 9;
    v1.profile = ProfileKind::QualityGain;
    v1.alpha_total = 0.4;
    v1.monetary_budget = money();
    v1.frozen = true;
    v1.frozen_at = Some(1);
    v1.validate().unwrap();
    let alpha = ResearchFamilyAlphaPlan::new(
        &family_id,
        "0.4",
        vec![AlphaAllocation {
            claim_id: "gain".into(),
            attempt_id: attempt_id.clone(),
            kind: FormalClaimKind::FixedSampleGain,
            alpha: "0.4".into(),
        }],
    )
    .unwrap();
    let anchors = AnchorCoverageMatrix::new(
        "quality-gain",
        "anchors-v1",
        vec![CriticalCapabilityCoverage {
            capability_id: "safety".into(),
            anchor_ids: vec!["anchor-1".into()],
        }],
    )
    .unwrap();
    let mut budget = OptimizationBudgetPlan::unfunded(&billing_scope, "payer", "USD").unwrap();
    budget.root_total = money();
    budget.admin_authorization_receipt_digest = Some(hash(b"auth-serve-chain"));
    for stage in &mut budget.stages {
        stage.per_call_limit.pricing_version = "pricing-v1".into();
        stage.experiment_total.pricing_version = "pricing-v1".into();
    }
    budget.validate().unwrap();
    let mk_opt = |arm, name: &[u8]| FixedOptimizerSpec {
        arm,
        implementation_digest: hash(name),
        initial_s0_digest: hash(b"s0-sc"),
        base_model_digest: hash(b"model-sc"),
        tools_digest: hash(b"tools-sc"),
        authorized_materials_digest: hash(b"materials-sc"),
        task_partition_digest: hash(b"partition-sc"),
        context_limit_tokens: 4096,
        root_budget_scope_id: billing_scope.clone(),
        budget_limit: money(),
    };
    let comparison = OptimizerComparisonContract::new(
        mk_opt(FixedOptimizerArm::CSimple, b"simple-sc"),
        mk_opt(FixedOptimizerArm::CSkillopt, b"skillopt-sc"),
        FixedOptimizerArm::CSkillopt,
    )
    .unwrap();
    let formal_plan = FormalExperimentPlanV41::new(
        &v1,
        hash(b"prereg-serve-chain"),
        &alpha,
        &comparison,
        &budget,
        anchors.digest().unwrap(),
        hash(b"sampling-serve-chain"),
        hash(b"common-mean-serve-chain"),
        FormalStatisticalUnit::IndependentTaskCluster,
        9,
    )
    .unwrap();
    let fixed_grader = FixedGraderSpec {
        schema_version: FixedGraderSpec::SCHEMA.into(),
        version: "exact-v1".into(),
        method: FixedGraderMethod::ExactJsonAnswerV1,
    };
    let control = RegisteredEvaluationControlV3 {
        schema_version: RegisteredEvaluationControlV3::SCHEMA.into(),
        id: "ctrl-serve-chain".into(),
        v1_plan_snapshot: v1.clone(),
        formal_plan,
        alpha_plan: alpha.clone(),
        optimizer_comparison: comparison,
        optimization_budget: budget.clone(),
        early_stop_plan: None,
        anchor_matrix: anchors.clone(),
        attempt_id: attempt_id.clone(),
        fixed_sample_claim_id: "gain".into(),
        billing_scope: billing_scope.clone(),
        executor_actor: principals.host.actor.clone(),
        evaluator_actor: principals.grader.actor.clone(),
        proposer_actor: principals.worker.actor.clone(),
        approver_actor: principals.administrator.actor.clone(),
        oracle_digest: hash(b"oracle-serve-chain"),
        grader_digest: fingerprint(&fixed_grader).unwrap(),
        fixed_grader,
        evidence_scope: EvaluationEvidenceScope::RegisteredExternalHost,
        created_at_unix_seconds: 2,
        max_regression: FixedRegressionThreshold::new(0.125).unwrap(),
    };
    control.validate().unwrap();

    store
        .authorize_root_budget(
            &admin,
            &RootBudgetAuthorization {
                root_budget_id: "rb-serve-chain".into(),
                billing_scope: billing_scope.clone(),
                allowed_namespaces: vec![NS.into()],
                currency: "USD".into(),
                pricing_version: "pricing-v1".into(),
                payment_subject: "payer".into(),
                authorization_receipt_digest: hash(b"auth-serve-chain"),
                per_call_cap_micros: 100,
                total_limit_micros: 1_000,
                created_at: 1,
            },
        )
        .await
        .unwrap();
    store
        .bind_root_stage_plan(
            &admin,
            &RootStagePlanBindRequest {
                billing_scope: billing_scope.clone(),
                expected_seq: 0,
                plan: RootStageBudgetPlanV1::from_optimization_budget(budget),
            },
        )
        .await
        .unwrap();

    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let authority_svc =
            PrincipalAuthorityService::new(loaded_host_v1.clone(), principals.clone()).unwrap();
        let (mut client_stream, server_stream) = tokio::net::UnixStream::pair().unwrap();
        let payload = serde_json::to_vec(&json!({
            "credential": GRADER_SECRET,
            "command": FormalOperatorCommand::RegisterControlCurrent {
                control: Box::new(control.clone()),
            },
        }))
        .unwrap();
        let write_and_read = async {
            client_stream
                .write_all(&(payload.len() as u32).to_be_bytes())
                .await
                .unwrap();
            client_stream.write_all(&payload).await.unwrap();
            client_stream.shutdown().await.unwrap();
            let mut reply = Vec::new();
            client_stream.read_to_end(&mut reply).await.unwrap();
            reply
        };
        let (serve_res, _reply) = tokio::join!(
            authority_svc.serve_connection(store, server_stream),
            write_and_read
        );
        serve_res.unwrap();
    }

    let ordered_clusters: Vec<_> = (0..9).map(|i| format!("cluster-{i}")).collect();
    let pair = FrozenCandidatePair::new(
        v1.digest().unwrap(),
        &cand_id,
        cand_bundle.parent_digest.clone(),
        3,
    )
    .unwrap();
    let manifest = HoldoutManifest::issue_after_candidates_frozen(
        &pair,
        &family_id,
        alpha.digest().unwrap(),
        SequentialMode::Disabled,
        "epoch-1",
        "slice-serve-chain",
        ordered_clusters.clone(),
        ordered_clusters
            .iter()
            .map(|id| hash(format!("src-sc-{id}").as_bytes()))
            .collect(),
        "sampler-v1",
        hash(b"oracle-serve-chain"),
        anchors.digest().unwrap(),
        control.grader_digest.clone(),
        env_digest.clone(),
        hash(b"seed-serve-chain"),
        4,
    )
    .unwrap();
    let task_input_for = |tid: &str| format!("task-input-serve-chain-{tid}");
    let rotating_inputs: Vec<_> = ordered_clusters
        .iter()
        .enumerate()
        .map(|(idx, cluster)| ProtectedInputRef {
            target_id: format!("r{idx}"),
            cluster_or_anchor_id: cluster.clone(),
            input_artifact_id: format!("input-sc-r{idx}"),
            input_digest: hash(task_input_for(&format!("r{idx}")).as_bytes()),
        })
        .collect();
    let anchor_inputs = vec![ProtectedInputRef {
        target_id: "a0".into(),
        cluster_or_anchor_id: "anchor-1".into(),
        input_artifact_id: "input-sc-a0".into(),
        input_digest: hash(task_input_for("a0").as_bytes()),
    }];
    let oracle_entries: Vec<_> = rotating_inputs
        .iter()
        .chain(anchor_inputs.iter())
        .map(|input| FrozenOracleEntry {
            target_id: input.target_id.clone(),
            expected_answer_json: json!("ok").to_string(),
        })
        .collect();
    let holdout = ProtectedHoldoutRecordV2 {
        schema_version: ProtectedHoldoutRecordV2::SCHEMA.into(),
        id: "holdout-serve-chain".into(),
        registration_id: control.id.clone(),
        frozen_configuration_digest: control.frozen_configuration().unwrap().digest().unwrap(),
        pair,
        manifest,
        candidate_bundle_digest: cand_bundle.digest.clone(),
        baseline_bundle_digest: base_bundle.digest.clone(),
        rotating_inputs,
        anchor_inputs,
        oracle_payload_digest: fingerprint(&oracle_entries).unwrap(),
        oracle_entries,
    };
    IndependentEvaluationControl::register_current_holdout(&grader, store, holdout)
        .await
        .unwrap();

    let ticket = IndependentEvaluationControl::issue_ticket(
        &grader,
        store,
        IssueTicketRequest {
            ticket_id: "ticket-serve-chain".into(),
            registration_id: control.id.clone(),
            holdout_id: "holdout-serve-chain".into(),
            issued_at_unix_seconds: 5,
        },
    )
    .await
    .unwrap();

    // Resolve the live compiler binding digest via `resolve_current_bundle_in_session`
    // AFTER PrincipalSetObservation and PrincipalActions are persisted so it matches
    // `finalize_complete`'s live closure byte-for-byte.
    let compiler_binding_digest: String = {
        let mut s = store.session().await.unwrap();
        let inputs = resolve_current_bundle_in_session(
            &mut s,
            &worker,
            &cand_bundle,
            &env_digest,
            wm,
            Purpose::Development,
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
        inputs.binding().binding_digest.clone()
    };
    let ticket_storage_id = format!(
        "e05-{}",
        fingerprint(&("evaluation_ticket_v2", ticket.id.as_str())).unwrap()
    );

    let prov_digest = fingerprint(&prov_v1).unwrap();
    let host_digest = fingerprint(&loaded_host_v1).unwrap();
    let mut now = 10i64;
    for (t_idx, target) in ticket.targets.iter().enumerate() {
        let is_anchor = matches!(target.kind, EvaluationTargetKind::Anchor { .. });
        let input_utf8 = task_input_for(&target.target_id);
        let mut rec_ids = Vec::new();
        for (side, applied, output_str) in [
            (ExecutionSide::Candidate, &cand_bundle, r#"{"answer":"ok"}"#),
            (
                ExecutionSide::Baseline,
                &base_bundle,
                if is_anchor {
                    r#"{"answer":"ok"}"#
                } else {
                    r#"{"answer":"no"}"#
                },
            ),
        ] {
            now += 1;
            let side_tag = match side {
                ExecutionSide::Candidate => "cand",
                ExecutionSide::Baseline => "base",
            };
            let task_view = IndependentEvaluationControl::broker_task(
                &host_ctx,
                store,
                &ticket.id,
                &target.target_id,
                side,
            )
            .await
            .unwrap();
            let projection = RunProjection {
                bundle_digest: applied.digest.clone(),
                instructions: if applied.skill.content.is_empty()
                    && applied.skill.applicability.is_empty()
                {
                    Vec::new()
                } else {
                    vec![applied.skill.content.clone()]
                },
                tools: cfg.system_snapshot.tools.clone(),
            };
            let mut app = vec![json!({"role":"system","content":MANDATORY_CTX})];
            for ins in &projection.instructions {
                app.push(json!({"role":"system","content":ins}));
            }
            app.push(json!({"role":"user","content":input_utf8}));
            let req_obj = FormalTaskRequest {
                task: task_view.clone(),
                candidate_id: cand_id.clone(),
                profile_registration_id: prof_v1.id.clone(),
                compiler_binding_digest: compiler_binding_digest.clone(),
                model_digest: prov_v1.model_digest.clone(),
                mandatory_context: MANDATORY_CTX.into(),
                projection,
                task_input_utf8: input_utf8.clone(),
            };
            let req_body = serde_json::to_string(&req_obj).unwrap();
            let call_id = format!("call-sc-{t_idx}-{side_tag}");
            let lease_token = format!("lease-{call_id}");
            {
                let mut s = store.session().await.unwrap();
                let ticket_row = s
                    .object_row(&host_ctx, "artifact", &ticket_storage_id)
                    .await
                    .unwrap()
                    .unwrap();
                let ticket_val: Value = serde_json::from_str(&ticket_row.body).unwrap();
                let current_ticket_digest = canonical_fingerprint(&ticket_val).unwrap();
                let witness = StagePlanAttribution::E05Ticket(E05TicketWitness {
                    ticket_kind: "evaluation_ticket_v2".into(),
                    ticket_id: ticket.id.clone(),
                    ticket_storage_id: ticket_storage_id.clone(),
                    ticket_digest: current_ticket_digest,
                });
                s.reserve_budget_call_with_stage_plan_typed(
                    &host_ctx,
                    &BudgetCallReservation {
                        billing_scope: billing_scope.clone(),
                        call_id: call_id.clone(),
                        dispatch_group_id: ticket.id.clone(),
                        stage: BudgetStage::TaskExecution,
                        actual_input_digest: task_view.request_digest.clone(),
                        request_artifact: Some(BudgetArtifact {
                            schema_version: "rsia.formal_task_request.v1".into(),
                            digest: hash(req_body.as_bytes()),
                            body: req_body,
                        }),
                        max_cost_micros: 10,
                        lease_token: lease_token.clone(),
                        lease_until: now + 3600,
                        now,
                    },
                    &["src-serve-chain".to_string()],
                    &witness,
                )
                .await
                .unwrap()
                .unwrap();
                s.commit().await.unwrap();
            }
            let fence = BudgetCallFence {
                billing_scope: billing_scope.clone(),
                call_id: call_id.clone(),
                actual_input_digest: task_view.request_digest.clone(),
                lease_token,
                lease_epoch: 1,
                now,
            };
            let decision = IndependentEvaluationControl::start_execution(
                &host_ctx,
                store,
                StartExecutionRequest {
                    ticket_id: ticket.id.clone(),
                    target_id: target.target_id.clone(),
                    side,
                    fence: fence.clone(),
                },
            )
            .await
            .unwrap();
            let dispatch_id = decision.call.dispatch_id.unwrap();
            let prov_req_id = format!("preq-{call_id}");
            let usage_json = json!({"prompt_tokens": 100u64, "completion_tokens": 50u64});
            let resp_json = json!({
                "id": prov_req_id,
                "model": prov_v1.provider_model,
                "choices": [{"message": {"content": output_str}}],
                "usage": usage_json,
            });
            let resp_utf8 = serde_json::to_string(&resp_json).unwrap();
            let usage_rec_id = format!(
                "usage-{}",
                &fingerprint(&(prov_req_id.as_str(), &usage_json)).unwrap()[..32]
            );
            let cap_id = format!("formal-capture-{}", &hash(dispatch_id.as_bytes())[..32]);
            let capture = FormalProviderCaptureRecord {
                id: cap_id.clone(),
                schema_version: "rsia.actual_formal_provider_capture.v1".into(),
                provider_registration_id: prov_v1.id.clone(),
                provider_registration_digest: prov_digest.clone(),
                host_registration_id: loaded_host_v1.id.clone(),
                host_registration_digest: host_digest.clone(),
                host_principal: loaded_host_v1.host_principal.clone(),
                host_pid: 41001,
                host_uid: loaded_host_v1.host_uid,
                host_code_digest: loaded_host_v1.code_digest.clone(),
                host_workspace: loaded_host_v1.host_workspace.clone(),
                dispatch_id: dispatch_id.clone(),
                request_digest: task_view.request_digest.clone(),
                application_digest: fingerprint(&app).unwrap(),
                bundle_digest: applied.digest.clone(),
                input_digest: target.input_digest.clone(),
                output_digest: hash(output_str.as_bytes()),
                provider_request_id: prov_req_id.clone(),
                usage_record_id: usage_rec_id.clone(),
                provider_response_digest: hash(resp_utf8.as_bytes()),
                provider_response_utf8: resp_utf8.clone(),
                actual_model_digest: prov_v1.model_digest.clone(),
                input_tokens: 100,
                output_tokens: 50,
                actual_cost_micros: 1,
                currency: "USD".into(),
                pricing_version: "pricing-v1".into(),
            };
            {
                let mut s = store.session().await.unwrap();
                s.put(&host_ctx, "artifact", &cap_id, host_ctx.actor(), &capture)
                    .await
                    .unwrap();
                write_witness(&mut s, &host_ctx, "artifact", &cap_id, &capture).await;
                s.put_edge(&host_ctx, "artifact", &cap_id, "artifact", &prov_v1.id)
                    .await
                    .unwrap();
                s.put_edge(
                    &host_ctx,
                    "artifact",
                    &cap_id,
                    "artifact",
                    &loaded_host_v1.id,
                )
                .await
                .unwrap();
                s.commit().await.unwrap();
            }
            let cap_body = serde_json::to_string(&capture).unwrap();
            let out_body = json!({"output_utf8": output_str}).to_string();
            let blocked_body = json!({"blocked": true}).to_string();
            store
                .settle_model_budget_call(
                    &host_ctx,
                    &BudgetCallFence {
                        now: now + 1,
                        ..fence
                    },
                    &UsageCharge {
                        amount_micros: 1,
                        currency: "USD".into(),
                        pricing_version: "pricing-v1".into(),
                        provider_request_id: prov_req_id,
                        usage_record_id: usage_rec_id,
                        output_digest: Some(hash(output_str.as_bytes())),
                    },
                    &ModelCallSettlementEvidence {
                        provenance: BudgetExecutionProvenance::ExternalProvider,
                        actual_model_digest: Some(prov_v1.model_digest.clone()),
                        transport_artifact: BudgetArtifact {
                            schema_version: "rsia.actual_formal_provider_capture.v1".into(),
                            digest: hash(cap_body.as_bytes()),
                            body: cap_body,
                        },
                        usable_response: Some(BudgetArtifact {
                            schema_version: "rsia.execution_output_artifact.v1".into(),
                            digest: hash(out_body.as_bytes()),
                            body: out_body,
                        }),
                        blocked_response: BudgetArtifact {
                            schema_version: "rsia.blocked_response.v1".into(),
                            digest: hash(blocked_body.as_bytes()),
                            body: blocked_body,
                        },
                        forced_block_reason: None,
                    },
                )
                .await
                .unwrap();
            store
                .close_budget_call_execution(
                    &host_ctx,
                    &billing_scope,
                    &call_id,
                    &dispatch_id,
                    "completed",
                    now + 2,
                )
                .await
                .unwrap();
            let rec_id = format!("exec-sc-{t_idx}-{side_tag}");
            IndependentEvaluationControl::record_execution_receipt(
                &host_ctx,
                store,
                ExecutionReceiptRequest {
                    receipt_id: rec_id.clone(),
                    ticket_id: ticket.id.clone(),
                    target_id: target.target_id.clone(),
                    side,
                    request_digest: task_view.request_digest,
                    output_artifact_id: format!("out-sc-{t_idx}-{side_tag}"),
                    output_utf8: output_str.into(),
                    budget_call_id: call_id,
                    latency_micros: 100,
                    issued_at_unix_seconds: now + 3,
                },
            )
            .await
            .unwrap();
            rec_ids.push(rec_id);
        }
        now += 5;
        IndependentEvaluationControl::record_grader_receipt(
            &grader,
            store,
            GraderReceiptRequest {
                receipt_id: format!("grade-sc-{t_idx}"),
                ticket_id: ticket.id.clone(),
                target_id: target.target_id.clone(),
                candidate_execution_receipt_id: rec_ids[0].clone(),
                baseline_execution_receipt_id: rec_ids[1].clone(),
                issued_at_unix_seconds: now,
            },
        )
        .await
        .unwrap();
    }

    // Seal root budget, record complete episode cost, and finalize_complete!
    now += 10;
    let seal = {
        let mut s = store.session().await.unwrap();
        let _ = s
            .stop_dispatch_group(&admin, &billing_scope, &ticket.id, "done", now)
            .await
            .unwrap();
        let seal = s
            .seal_root_budget(&admin, &billing_scope, "done", now + 1)
            .await
            .unwrap();
        s.commit().await.unwrap();
        seal
    };
    let meter_req = json!({
        "schema_version": "rsia.episode_resource_measurement_request.v1",
        "namespace": NS,
        "ticket_id": ticket.id,
        "episode_id": attempt_id,
        "billing_scope": billing_scope,
        "root_budget_id": seal.root.root_budget_id,
        "root_snapshot_digest": seal.snapshot_digest,
        "host_registration_id": loaded_host_v1.id,
        "call_count": seal.call_count,
        "dispatch_group_count": seal.dispatch_group_count,
        "stage_totals": seal.stage_totals,
    });
    let meter_req_digest = fingerprint(&meter_req).unwrap();
    let meter_resp = json!({
        "schema_version": "rsia.episode_resource_measurements.v1",
        "id": "meter-resp-serve-chain",
        "request_digest": meter_req_digest,
        "episode_id": attempt_id,
        "root_budget_id": seal.root.root_budget_id,
        "root_snapshot_digest": seal.snapshot_digest,
        "instrumentation_code_digest": meter_v1.instrumentation_code_digest,
        "complete_episode_root": true,
        "cpu_nanoseconds": 100u64,
        "storage_byte_seconds": 200u64,
        "retained_history_bytes": 300u64,
        "human_nanoseconds": 400u64,
        "gray_release_nanoseconds": 500u64,
    });
    let meter_resp_utf8 = serde_json::to_string(&meter_resp).unwrap();
    let meter_resp_digest = hash(meter_resp_utf8.as_bytes());
    let meter_digest = fingerprint(&meter_v1).unwrap();
    {
        let mut s = store.session().await.unwrap();
        let mut sources = Vec::new();
        for (dim, unit, amount) in [
            ("cpu", "nanoseconds", 100u64),
            ("storage", "byte_seconds", 200u64),
            ("history", "bytes", 300u64),
            ("human", "nanoseconds", 400u64),
            ("gray_release", "nanoseconds", 500u64),
        ] {
            let rec_id = format!("meter-rec-sc-{dim}");
            let rec = json!({
                "id": rec_id,
                "schema_version": "rsia.trusted_resource_meter.v1",
                "episode_id": attempt_id,
                "ticket_id": ticket.id,
                "billing_scope": billing_scope,
                "root_snapshot_digest": seal.snapshot_digest,
                "host_registration_id": loaded_host_v1.id,
                "meter_registration_id": meter_v1.id,
                "meter_registration_digest": meter_digest,
                "observed_pid": 41001u32,
                "observed_uid": loaded_host_v1.host_uid,
                "dimension": dim,
                "unit": unit,
                "amount": amount,
                "response_utf8": meter_resp_utf8,
                "response_digest": meter_resp_digest,
                "request_digest": meter_req_digest,
            });
            s.put(&host_ctx, "artifact", &rec_id, host_ctx.actor(), &rec)
                .await
                .unwrap();
            write_witness(&mut s, &host_ctx, "artifact", &rec_id, &rec).await;
            s.put_edge(&host_ctx, "artifact", &rec_id, "artifact", &meter_v1.id)
                .await
                .unwrap();
            s.put_edge(
                &host_ctx,
                "artifact",
                &rec_id,
                "artifact",
                &loaded_host_v1.id,
            )
            .await
            .unwrap();
            sources.push(TypedContentRef {
                kind: "artifact".into(),
                id: rec_id,
                schema_version: "rsia.trusted_resource_meter.v1".into(),
                content_digest: content_digest(&rec).unwrap(),
            });
        }
        let cost_rec = EpisodeCostRecord {
            id: format!("formal-cost-{}", ticket.id),
            schema_version: "rsia.complete_episode_cost.v1".into(),
            ticket_id: ticket.id.clone(),
            profile_registration_id: prof_v1.id.clone(),
            measurements: CompleteEpisodeCostMeasurements {
                episode_id: attempt_id.clone(),
                cpu_nanoseconds: Some(100),
                storage_byte_seconds: Some(200),
                retained_history_bytes: Some(300),
                human_nanoseconds: Some(400),
                gray_release_nanoseconds: Some(500),
                measurement_sources: sources.iter().map(|r| r.id.clone()).collect(),
            },
            measurement_sources: sources.clone(),
            observed_by: host_ctx.actor().into(),
            observed_pid: 41001,
            observed_uid: loaded_host_v1.host_uid,
        };
        s.put(
            &host_ctx,
            "artifact",
            &cost_rec.id,
            host_ctx.actor(),
            &cost_rec,
        )
        .await
        .unwrap();
        write_witness(&mut s, &host_ctx, "artifact", &cost_rec.id, &cost_rec).await;
        for src in &sources {
            s.put_edge(&host_ctx, "artifact", &cost_rec.id, &src.kind, &src.id)
                .await
                .unwrap();
        }
        s.audit(&host_ctx, "formal.episode.cost", &cost_rec.id)
            .await
            .unwrap();
        s.commit().await.unwrap();
    }

    IndependentEvaluationControl::finalize_complete(&grader, store, &ticket.id, now + 5)
        .await
        .unwrap();
    let view = IndependentEvaluationControl::verified_report_view(&admin, store, &ticket.id)
        .await
        .unwrap();
    assert!(
        view.promotion_eligible,
        "seeded evaluation must be promotion eligible: {view:?}"
    );

    // Persist active release pinned to prof_v1, active pointer, and 3-version chain v1 -> v2 -> v3.
    let rel_id = "rel-serve-chain-v1".to_owned();
    let release = PersistentRelease {
        id: rel_id.clone(),
        schema_version: "rsia.persistent_release.v1".into(),
        candidate_id: cand_id.clone(),
        bundle_digest: cand_bundle.digest.clone(),
        environment_digest: env_digest.clone(),
        profile_id: profile_id.into(),
        parent_digest: cand_bundle.parent_digest.clone(),
        baseline_bundle_digest: base_bundle.digest.clone(),
        report_id: view.report_id.clone(),
        report_digest: view.report_digest.clone(),
        proposer_actor: worker.actor().into(),
        evaluator_actor: grader.actor().into(),
        approved_by: admin.actor().into(),
        expected_parent_release_id: None,
        expected_pointer_epoch: 0,
        state: PersistentReleaseState::Active,
        delivery_environment_digest: None,
    };
    let pointer_a = PersistentProfilePointer {
        id: format!("profile-pointer-{profile_id}"),
        schema_version: PROFILE_POINTER_SCHEMA.into(),
        profile_id: profile_id.into(),
        active_release_id: Some(rel_id.clone()),
        active_bundle_digest: Some(cand_bundle.digest.clone()),
        epoch: 1,
    };
    let regver_v2 = FormalRegistrationVersion {
        id: FormalRegistrationVersion::compute_id(NS, profile_id, 2).unwrap(),
        schema_version: REGISTRATION_VERSION_SCHEMA.into(),
        namespace: NS.into(),
        profile_id: profile_id.into(),
        version: 2,
        profile_registration_id: prof_v2.id.clone(),
        profile_registration_digest: fingerprint(&prof_v2).unwrap(),
        host_registration_id: host_v1.id.clone(),
        host_registration_digest: host_digest.clone(),
        previous_version_digest: Some(fingerprint(&regver_v1).unwrap()),
    };
    let regver_v3 = FormalRegistrationVersion {
        id: FormalRegistrationVersion::compute_id(NS, profile_id, 3).unwrap(),
        schema_version: REGISTRATION_VERSION_SCHEMA.into(),
        namespace: NS.into(),
        profile_id: profile_id.into(),
        version: 3,
        profile_registration_id: prof_v3.id.clone(),
        profile_registration_digest: fingerprint(&prof_v3).unwrap(),
        host_registration_id: host_v1.id.clone(),
        host_registration_digest: host_digest.clone(),
        previous_version_digest: Some(fingerprint(&regver_v2).unwrap()),
    };
    let sel_v3 = json!({
        "id": sel_id,
        "schema_version": "rsia.formal_profile_selection.v1",
        "profile_id": profile_id,
        "registration_id": prof_v3.id,
        "registration_digest": fingerprint(&prof_v3).unwrap(),
    });

    {
        let mut s = store.session().await.unwrap();
        // Write prof_v2, prof_v3, regver_v2..v3, selection -> v3, release, and pointer.
        for prof in [&prof_v2, &prof_v3] {
            s.put(&admin, "artifact", &prof.id, admin.actor(), prof)
                .await
                .unwrap();
            write_witness(&mut s, &admin, "artifact", &prof.id, prof).await;
            for dep in [&host_v1.id, &prov_v1.id, &meter_v1.id] {
                s.put_edge(&admin, "artifact", &prof.id, "artifact", dep)
                    .await
                    .unwrap();
            }
            put_principal_action_v2(
                &mut s,
                &host_v1,
                &principals,
                &grader,
                Role::Admin,
                "artifact",
                &prof.id,
                content_digest(prof).unwrap(),
                "freeze_profile",
                fingerprint(prof).unwrap(),
            )
            .await;
        }
        for rv in [&regver_v2, &regver_v3] {
            s.put(&admin, "artifact", &rv.id, admin.actor(), rv)
                .await
                .unwrap();
            write_witness(&mut s, &admin, "artifact", &rv.id, rv).await;
            put_principal_action_v2(
                &mut s,
                &host_v1,
                &principals,
                &grader,
                Role::Admin,
                "artifact",
                &rv.id,
                content_digest(rv).unwrap(),
                "freeze_profile",
                fingerprint(rv).unwrap(),
            )
            .await;
        }
        s.put(&admin, "artifact", &sel_id, admin.actor(), &sel_v3)
            .await
            .unwrap();
        write_witness(&mut s, &admin, "artifact", &sel_id, &sel_v3).await;
        put_principal_action_v2(
            &mut s,
            &host_v1,
            &principals,
            &grader,
            Role::Admin,
            "artifact",
            &sel_id,
            content_digest(&sel_v3).unwrap(),
            "freeze_profile",
            fingerprint(&sel_v3).unwrap(),
        )
        .await;

        s.put(&admin, "release", &release.id, admin.actor(), &release)
            .await
            .unwrap();
        write_witness(&mut s, &admin, "release", &release.id, &release).await;
        put_principal_action_v2(
            &mut s,
            &host_v1,
            &principals,
            &grader,
            Role::Admin,
            "release",
            &release.id,
            content_digest(&release).unwrap(),
            "activate",
            fingerprint(&release).unwrap(),
        )
        .await;

        s.put(&admin, "pointer", &pointer_a.id, admin.actor(), &pointer_a)
            .await
            .unwrap();
        write_witness(&mut s, &admin, "pointer", &pointer_a.id, &pointer_a).await;
        put_principal_action_v2(
            &mut s,
            &host_v1,
            &principals,
            &grader,
            Role::Admin,
            "pointer",
            &pointer_a.id,
            content_digest(&pointer_a).unwrap(),
            "activate",
            fingerprint(&pointer_a).unwrap(),
        )
        .await;
        s.commit().await.unwrap();
    }

    regver_v2.id
}

async fn spawn_serve_and_collect_stderr(
    db_path: &Path,
    id_file: &Path,
    stderr_log: &Path,
) -> (ChildGuard, String) {
    let addr = free_loopback_addr();
    let base_url = format!("http://{addr}");
    let stderr_file = fs::File::create(stderr_log).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_rsia"))
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("RSIA_AGENT_IDENTITIES_FILE", id_file)
        .env("RSIA_ADMIN_TOKEN", TOK_ADMIN)
        .args([
            "serve",
            "--namespace",
            NS,
            "--bind",
            &addr,
            "--data",
            db_path.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr_file))
        .spawn()
        .unwrap();
    let guard = ChildGuard(child);
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Ok(resp) = client.get(format!("{base_url}/healthz")).send().await
            && resp.status().is_success()
        {
            return (guard, base_url);
        }
        assert!(
            Instant::now() < deadline,
            "rsia serve failed to become ready; stderr:\n{}",
            fs::read_to_string(stderr_log).unwrap_or_default()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn count_service_runs(db_path: &Path) -> i64 {
    let mut conn = SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(db_path))
        .await
        .unwrap();
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM objects WHERE namespace=? AND kind='artifact' AND id LIKE 'run-%' AND id NOT LIKE 'run-snapshot-%'",
    )
    .bind(NS)
    .fetch_one(&mut conn)
    .await
    .unwrap();
    conn.close().await.unwrap();
    count
}

#[tokio::test]
async fn serve_startup_walks_active_pointer_chain_logs_stderr_blocks_only_failed_pointer_and_recovers()
 {
    if std::env::var(CHILD_ENV).as_deref() != Ok("1") {
        let scratch = TempScratch::new("parent");
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "serve_startup_walks_active_pointer_chain_logs_stderr_blocks_only_failed_pointer_and_recovers",
                "--nocapture",
            ])
            .current_dir(scratch.path())
            .env(CHILD_ENV, "1")
            .env(GRADER_KEY, GRADER_SECRET)
            .output()
            .unwrap();
        assert!(
            output.status.success()
                && String::from_utf8_lossy(&output.stdout).contains(DONE_MARKER),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    let workspace = std::env::current_dir().unwrap().canonicalize().unwrap();
    let data_dir = workspace.join("data");
    fs::create_dir_all(&data_dir).unwrap();
    fs::set_permissions(&data_dir, Permissions::from_mode(0o700)).unwrap();
    let db_path = data_dir.join("rsia.sqlite3");

    let broken_profile_id = "default:hc-a:http";

    // Seed surfaces, a genuine deliverable active release on `default:hc-a:http`
    // pinned to `v1` with a full `v1 -> v2 -> v3` chain, plus an inactive pointer.
    let regver_v2_id = {
        let store = Store::open(&db_path).await.unwrap();
        let svc_admin = Context::new(NS, "service-admin", Role::Admin).unwrap();
        register_surface(&svc_admin, &store, "hc-a-surf", "hc-a", "1.0.0").await;
        register_surface(&svc_admin, &store, "hc-b-surf", "hc-b", "1.0.0").await;
        let pairs: BTreeSet<(String, String)> = [
            ("hc-a".to_string(), "http".to_string()),
            ("hc-b".to_string(), "http".to_string()),
        ]
        .into_iter()
        .collect();
        let table = PrepareConfigTable::build_from_store(&svc_admin, &store, "default", &pairs)
            .await
            .unwrap();
        let cfg_a = table.get("hc-a", "http").unwrap();
        assert_eq!(cfg_a.profile_id, broken_profile_id);

        let regver_v2_id = Box::pin(seed_real_active_release_with_three_version_chain(
            &store,
            broken_profile_id,
            &cfg_a,
            &workspace,
        ))
        .await;

        // Sanity check: before deleting v2, the seeded active release MUST be
        // genuinely deliverable via `ReleaseStore::prepare_complete_run`!
        let svc_host = Context::new(NS, "service-host", Role::Host).unwrap();
        let sanity = Box::pin(ReleaseStore::prepare_complete_run(
            &svc_host,
            &store,
            CompletePrepareRunRequest {
                run_id: "serve-chain-sanity-pre-delete".into(),
                profile_id: cfg_a.profile_id.clone(),
                system_snapshot: cfg_a.system_snapshot.clone(),
                host_surface_id: cfg_a.host_surface_id.clone(),
                host_capabilities: cfg_a.host_capabilities.clone(),
                task_input_digest: hash(b"sanity"),
                evolution_enabled: true,
                capability_level: evo_core::contract::CapabilityLevel::ToolOnly,
            },
        ))
        .await
        .expect("seeded active release must be deliverable before breaking v2");
        assert_eq!(sanity.release_id.as_deref(), Some("rel-serve-chain-v1"));

        let pointer_inactive = PersistentProfilePointer {
            id: "profile-pointer-inactive-other".into(),
            schema_version: PROFILE_POINTER_SCHEMA.into(),
            profile_id: "inactive-other".into(),
            active_release_id: None,
            active_bundle_digest: None,
            epoch: 0,
        };
        let mut s = store.session().await.unwrap();
        s.put(
            &svc_admin,
            "pointer",
            &pointer_inactive.id,
            svc_admin.actor(),
            &pointer_inactive,
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
        store.close().await;
        regver_v2_id
    };

    // Save `regver_v2` row and delete ONLY `regver_v2` from SQLite:
    // `v1` (pinned by the active release) and `v3` (latest) remain completely intact,
    // so removing the startup walk in `main.rs` would make `hc-a` return HTTP 200 OK
    // delivering ACTIVE_SKILL_CONTENT!
    let (v2_owner, v2_body, v2_rev): (String, String, i64) = {
        let mut conn =
            SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(&db_path))
                .await
                .unwrap();
        let row: (String, String, i64) = sqlx::query_as(
            "SELECT owner, body, revision FROM objects WHERE namespace=? AND kind='artifact' AND id=?",
        )
        .bind(NS)
        .bind(&regver_v2_id)
        .fetch_one(&mut conn)
        .await
        .unwrap();
        sqlx::query("DELETE FROM objects WHERE namespace=? AND kind='artifact' AND id=?")
            .bind(NS)
            .bind(&regver_v2_id)
            .execute(&mut conn)
            .await
            .unwrap();
        conn.close().await.unwrap();
        row
    };

    let tok_dir = workspace.join("tokens");
    fs::create_dir_all(&tok_dir).unwrap();
    fs::set_permissions(&tok_dir, Permissions::from_mode(0o700)).unwrap();
    let f_hca = tok_dir.join("hca.tok");
    let f_hcb = tok_dir.join("hcb.tok");
    write_0600(&f_hca, TOK_HCA_HTTP.as_bytes());
    write_0600(&f_hcb, TOK_HCB_HTTP.as_bytes());
    let id_file = workspace.join("identities.json");
    write_0600(
        &id_file,
        serde_json::to_string(&json!({
            "schema": IDENTITIES_SCHEMA_V1,
            "namespace": NS,
            "identities": [
                {"role": "agent", "actor": "hca-http", "host_class": "hc-a", "ingress": "http", "token_file": f_hca.to_str().unwrap()},
                {"role": "agent", "actor": "hcb-http", "host_class": "hc-b", "ingress": "http", "token_file": f_hcb.to_str().unwrap()},
            ]
        }))
        .unwrap()
        .as_bytes(),
    );

    // Boot 1 (middle version v2 deleted; v1 active release & v3 latest intact):
    // - rsia serve MUST start cleanly (never refuses startup)
    // - emits exact 1 stderr diagnostic line with pointer, failed_version=2, failure_kind=chain_broken
    // - POST /v1/tools/prepare for hc-a returns 409 {"error":{"code":"conflict"}} with zero runs written
    //   (non-vacuous: without startup walk, this exact request returns 200 OK with ACTIVE_SKILL_CONTENT!)
    // - POST /v1/tools/prepare for hc-b returns 200 OK (other pointer unaffected)
    let stderr_broken = workspace.join("serve_broken.stderr");
    let (guard1, base_url1) =
        spawn_serve_and_collect_stderr(&db_path, &id_file, &stderr_broken).await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let resp_a = client
        .post(format!("{base_url1}/v1/tools/prepare"))
        .bearer_auth(TOK_HCA_HTTP)
        .json(&json!({
            "request_key": "chain-broken-hca",
            "goal": "must refuse broken pointer",
            "capabilities": []
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp_a.status(),
        reqwest::StatusCode::CONFLICT,
        "broken middle chain must block hc-a prepare with 409"
    );
    let body_a: Value = resp_a.json().await.unwrap();
    assert_eq!(body_a, json!({"error": {"code": "conflict"}}));

    let resp_b = client
        .post(format!("{base_url1}/v1/tools/prepare"))
        .bearer_auth(TOK_HCB_HTTP)
        .json(&json!({
            "request_key": "chain-healthy-hcb",
            "goal": "other pointer unaffected",
            "capabilities": []
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_b.status(), reqwest::StatusCode::OK);
    drop(guard1);

    let stderr1 = fs::read_to_string(&stderr_broken).unwrap();
    let expected_line = format!(
        "rsia startup registration chain validation failed: pointer=profile-pointer-{broken_profile_id} failed_version=2 failure_kind=chain_broken"
    );
    let matching_lines: Vec<_> = stderr1
        .lines()
        .filter(|l| l.contains("rsia startup registration chain validation failed"))
        .collect();
    assert_eq!(
        matching_lines,
        vec![expected_line.as_str()],
        "expected exact 1 startup chain failure line on stderr, got:\n{stderr1}"
    );
    // Only the unaffected hc-b prepare created a run (1 run total; 0 runs from refused hc-a).
    assert_eq!(count_service_runs(&db_path).await, 1);

    // Boot 2: Restore `regver_v2` in SQLite and restart `rsia serve`:
    // - zero startup chain failure lines on stderr
    // - POST /v1/tools/prepare on hc-a returns 200 OK AND delivers ACTIVE_SKILL_CONTENT
    //   (proving Boot 1's 409 was enforced solely by startup registration chain validation!).
    {
        let mut conn =
            SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(&db_path))
                .await
                .unwrap();
        sqlx::query(
            "INSERT INTO objects(namespace,kind,id,owner,body,revision) VALUES(?,'artifact',?,?,?,?)",
        )
        .bind(NS)
        .bind(&regver_v2_id)
        .bind(&v2_owner)
        .bind(&v2_body)
        .bind(v2_rev)
        .execute(&mut conn)
        .await
        .unwrap();
        conn.close().await.unwrap();
    }

    let stderr_repaired = workspace.join("serve_repaired.stderr");
    let (guard2, base_url2) =
        spawn_serve_and_collect_stderr(&db_path, &id_file, &stderr_repaired).await;
    let resp_a2 = client
        .post(format!("{base_url2}/v1/tools/prepare"))
        .bearer_auth(TOK_HCA_HTTP)
        .json(&json!({
            "request_key": "chain-repaired-hca",
            "goal": "repaired pointer delivers active release skill after restart",
            "capabilities": []
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp_a2.status(),
        reqwest::StatusCode::OK,
        "repaired chain must resume delivering active release"
    );
    let body_a2: Value = resp_a2.json().await.unwrap();
    let delivered_skills = body_a2["skills"]
        .as_array()
        .expect("prepare response must include skills array");
    assert_eq!(
        delivered_skills.len(),
        1,
        "repaired active release must deliver 1 skill, got {body_a2}"
    );
    assert_eq!(
        delivered_skills[0]["content"], ACTIVE_SKILL_CONTENT,
        "repaired active release must deliver seeded skill content, got {body_a2}"
    );
    drop(guard2);

    let stderr2 = fs::read_to_string(&stderr_repaired).unwrap();
    assert!(
        !stderr2.contains("rsia startup registration chain validation failed"),
        "repaired startup must emit zero failure lines, got:\n{stderr2}"
    );
    println!("{DONE_MARKER}");
}

async fn dump_sqlite_all_tables(db_path: &Path) -> BTreeMap<String, Vec<String>> {
    let mut conn = SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(db_path))
        .await
        .unwrap();
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )
    .fetch_all(&mut conn)
    .await
    .unwrap();
    let mut out = BTreeMap::new();
    for table in tables {
        let pragma = format!("PRAGMA table_info(\"{table}\")");
        let cols: Vec<String> = sqlx::query(sqlx::AssertSqlSafe(pragma))
            .fetch_all(&mut conn)
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.get::<String, _>("name"))
            .collect();
        let mut rows_str = if cols.is_empty() {
            Vec::new()
        } else {
            let expr = cols
                .iter()
                .map(|c| format!("quote(\"{c}\")"))
                .collect::<Vec<_>>()
                .join(" || '|' || ");
            let q = format!("SELECT {expr} FROM \"{table}\"");
            sqlx::query_scalar::<_, String>(sqlx::AssertSqlSafe(q))
                .fetch_all(&mut conn)
                .await
                .unwrap()
        };
        rows_str.sort();
        out.insert(table, rows_str);
    }
    conn.close().await.unwrap();
    out
}

async fn spawn_in_process_http_router(
    service: HostService,
    prepare_config: evo_engine::service::CompleteHostPrepareConfig,
) -> (tokio::task::JoinHandle<()>, String) {
    let auth = AuthRegistry::from_plaintext(vec![
        (
            TOK_AGENT.into(),
            AuthIdentity::new(NS, "agent-eight", Role::Agent).unwrap(),
        ),
        (
            TOK_HOST.into(),
            AuthIdentity::new(NS, "service-host", Role::Host).unwrap(),
        ),
        (
            TOK_ADMIN.into(),
            AuthIdentity::new(NS, "service-admin", Role::Admin).unwrap(),
        ),
    ])
    .unwrap();
    let management = ManagementDispatcher::with_optimization_runtime(
        service.store().clone(),
        auth.management_contexts().unwrap(),
        None,
    )
    .unwrap();
    let router = evo_http::router(HttpState {
        service,
        prepare_config,
        auth,
        management,
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (handle, base_url)
}

fn evidence_for_snapshot(
    snap: &evo_engine::release_store::LoadedRunApplicationSnapshot,
) -> TrustedHostExecutionEvidence {
    TrustedHostExecutionEvidence {
        actual_request_material: snap.request_material.clone(),
        environment_digest: snap.environment_digest.clone(),
        host_surface_digest: snap.host_surface_digest.clone(),
        host_capabilities_digest: snap.host_capabilities_digest.clone(),
        offered: vec![],
        attached: vec![],
        used: vec![],
        execution_receipt_id: None,
        truncated: false,
    }
}

/// Verifies that sinking the startup-blocked profile check into `ReleaseStore`
/// (`validate_run_snapshot_source_in_session` and `prepare_run_material`)
/// blocks ALL eight runtime entrypoints on a release-backed run from before
/// restart with exact Conflict and full-DB zero writes, while allowing all
/// three negative controls (another `profile_id`, a release-less run on the
/// same blocked `profile_id`, and all eight entrypoints after repairing the
/// broken registration version and restarting).
///
/// Removing the two `ReleaseStore` checks turns all eight blocked-phase
/// assertions RED simultaneously (`plan2:RV-180`, `plan2:UV-38`).
#[tokio::test]
async fn blocked_registration_chain_refuses_all_eight_runtime_entrypoints_and_allows_three_controls()
 {
    if std::env::var(CHILD_ENV_EIGHT).as_deref() != Ok("1") {
        let scratch = TempScratch::new("eight-parent");
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "blocked_registration_chain_refuses_all_eight_runtime_entrypoints_and_allows_three_controls",
                "--nocapture",
            ])
            .current_dir(scratch.path())
            .env(CHILD_ENV_EIGHT, "1")
            .env(GRADER_KEY, GRADER_SECRET)
            .output()
            .unwrap();
        assert!(
            output.status.success()
                && String::from_utf8_lossy(&output.stdout).contains(DONE_MARKER_EIGHT),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    Box::pin(run_blocked_registration_chain_eight_entrypoints_child()).await;
}

async fn run_blocked_registration_chain_eight_entrypoints_child() {
    let workspace = std::env::current_dir().unwrap().canonicalize().unwrap();
    let data_dir = workspace.join("data");
    fs::create_dir_all(&data_dir).unwrap();
    fs::set_permissions(&data_dir, Permissions::from_mode(0o700)).unwrap();
    let db_path = data_dir.join("rsia.sqlite3");

    let broken_profile_id = "default:hc-a:http";
    let healthy_profile_id = "default:hc-b:http";
    let svc_admin = Context::new(NS, "service-admin", Role::Admin).unwrap();
    let svc_host = Context::new(NS, "service-host", Role::Host).unwrap();
    let agent_ctx = Context::new(NS, "agent-eight", Role::Agent).unwrap();

    let req_a_rel = Prepare {
        request_key: "eight-pre-restart-a-rel".into(),
        goal: "pre-restart release-backed run on broken profile".into(),
        capabilities: vec![],
    };
    let req_a_norel = Prepare {
        request_key: "eight-pre-restart-a-norel".into(),
        goal: "pre-restart release-less run on broken profile".into(),
        capabilities: vec![],
    };
    let req_b = Prepare {
        request_key: "eight-pre-restart-b".into(),
        goal: "pre-restart run on unrelated healthy profile".into(),
        capabilities: vec![],
    };

    // Phase 0 (chain intact): seed active release on `broken_profile_id` with
    // v1 -> v2 -> v3 chain (active release pinned to v1), and prepare pre-restart
    // runs across all three cases before deleting v2.
    let (
        regver_v2_id,
        cfg_a,
        cfg_a_norel,
        cfg_b,
        prep_a_rel,
        snap_a_rel,
        prep_a_norel,
        snap_a_norel,
        prep_b,
        snap_b,
        direct_req_a,
    ) = Box::pin(async {
        let store = Store::open(&db_path).await.unwrap();
        register_surface(&svc_admin, &store, "hc-a-surf", "hc-a", "1.0.0").await;
        register_surface(&svc_admin, &store, "hc-b-surf", "hc-b", "1.0.0").await;
        let pairs: BTreeSet<(String, String)> = [
            ("hc-a".to_string(), "http".to_string()),
            ("hc-b".to_string(), "http".to_string()),
        ]
        .into_iter()
        .collect();
        let table = PrepareConfigTable::build_from_store(&svc_admin, &store, "default", &pairs)
            .await
            .unwrap();
        let cfg_a = table.get("hc-a", "http").unwrap();
        let cfg_b = table.get("hc-b", "http").unwrap();
        assert_eq!(cfg_a.profile_id, broken_profile_id);
        assert_eq!(cfg_b.profile_id, healthy_profile_id);
        let mut cfg_a_norel = cfg_a.clone();
        cfg_a_norel.evolution_enabled = false;

        let regver_v2_id = Box::pin(seed_real_active_release_with_three_version_chain(
            &store,
            broken_profile_id,
            &cfg_a,
            &workspace,
        ))
        .await;

        let service = HostService::new(store.clone(), svc_host.clone()).unwrap();
        let prep_a_rel = Box::pin(service.prepare_complete(&agent_ctx, req_a_rel.clone(), &cfg_a))
            .await
            .unwrap();
        assert_eq!(prep_a_rel.skills.len(), 1);
        assert_eq!(prep_a_rel.skills[0].content, ACTIVE_SKILL_CONTENT);
        let snap_a_rel = Box::pin(ReleaseStore::read_run_snapshot(
            &svc_host,
            &store,
            &prep_a_rel.run.id,
        ))
        .await
        .unwrap();
        assert_eq!(snap_a_rel.release_id.as_deref(), Some("rel-serve-chain-v1"));

        let prep_a_norel =
            Box::pin(service.prepare_complete(&agent_ctx, req_a_norel.clone(), &cfg_a_norel))
                .await
                .unwrap();
        assert!(prep_a_norel.skills.is_empty());
        let snap_a_norel = Box::pin(ReleaseStore::read_run_snapshot(
            &svc_host,
            &store,
            &prep_a_norel.run.id,
        ))
        .await
        .unwrap();
        assert_eq!(snap_a_norel.release_id, None);

        let prep_b = Box::pin(service.prepare_complete(&agent_ctx, req_b.clone(), &cfg_b))
            .await
            .unwrap();
        let snap_b = Box::pin(ReleaseStore::read_run_snapshot(
            &svc_host,
            &store,
            &prep_b.run.id,
        ))
        .await
        .unwrap();

        let direct_req_a = CompletePrepareRunRequest {
            run_id: "eight-direct-run-a".into(),
            profile_id: cfg_a.profile_id.clone(),
            system_snapshot: cfg_a.system_snapshot.clone(),
            host_surface_id: cfg_a.host_surface_id.clone(),
            host_capabilities: cfg_a.host_capabilities.clone(),
            task_input_digest: hash(b"eight-direct-a"),
            evolution_enabled: true,
            capability_level: evo_core::contract::CapabilityLevel::ToolOnly,
        };
        let direct_snap_a = Box::pin(ReleaseStore::prepare_complete_run(
            &svc_host,
            &store,
            direct_req_a.clone(),
        ))
        .await
        .unwrap();
        assert_eq!(
            direct_snap_a.release_id.as_deref(),
            Some("rel-serve-chain-v1")
        );

        store.close().await;
        (
            regver_v2_id,
            cfg_a,
            cfg_a_norel,
            cfg_b,
            prep_a_rel,
            snap_a_rel,
            prep_a_norel,
            snap_a_norel,
            prep_b,
            snap_b,
            direct_req_a,
        )
    })
    .await;

    // Delete ONLY middle version `regver_v2` (leaving v1 pinned by active release
    // and v3 latest intact) so ONLY the startup chain walk catches the break.
    let (v2_owner, v2_body, v2_rev): (String, String, i64) = {
        let mut conn =
            SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(&db_path))
                .await
                .unwrap();
        let row: (String, String, i64) = sqlx::query_as(
            "SELECT owner, body, revision FROM objects WHERE namespace=? AND kind='artifact' AND id=?",
        )
        .bind(NS)
        .bind(&regver_v2_id)
        .fetch_one(&mut conn)
        .await
        .unwrap();
        sqlx::query("DELETE FROM objects WHERE namespace=? AND kind='artifact' AND id=?")
            .bind(NS)
            .bind(&regver_v2_id)
            .execute(&mut conn)
            .await
            .unwrap();
        conn.close().await.unwrap();
        row
    };

    // Phase 1 (restarted with broken v2): startup check populates Store's
    // process-local blocked set with ONLY `broken_profile_id`.
    let assert_startup_conflict = |label: &str, err: Error| {
        assert!(
            matches!(
                err,
                Error::Conflict(ref msg)
                    if msg == "active release registration chain failed startup validation"
            ),
            "{label}: expected startup chain Conflict, got {err:?}"
        );
    };
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    Box::pin(async {
        let store = Store::open(&db_path).await.unwrap();
        let (service, report) = Box::pin(
            HostService::new(store.clone(), svc_host.clone())
                .unwrap()
                .validate_startup_pointer_registration_chains(&svc_admin),
        )
        .await
        .unwrap();
        assert_eq!(
            report.blocked_profile_ids(),
            BTreeSet::from([broken_profile_id.to_owned()])
        );
        assert!(
            store
                .is_release_profile_blocked(NS, broken_profile_id)
                .unwrap()
        );
        assert!(
            !store
                .is_release_profile_blocked(NS, healthy_profile_id)
                .unwrap()
        );

        let (server_handle, base_url) =
            spawn_in_process_http_router(service.clone(), cfg_a.clone()).await;

        let db_before = dump_sqlite_all_tables(&db_path).await;

        Box::pin(async {
            // 1) POST /v1/host/snapshot on pre-restart run_id -> 409 Conflict, zero writes.
            let http_snap = client
                .post(format!("{base_url}/v1/host/snapshot"))
                .bearer_auth(TOK_HOST)
                .json(&json!({"run_id": prep_a_rel.run.id}))
                .send()
                .await
                .unwrap();
            assert_eq!(http_snap.status(), reqwest::StatusCode::CONFLICT);
            assert_eq!(
                http_snap.json::<Value>().await.unwrap(),
                json!({"error": {"code": "conflict"}})
            );
            assert_eq!(dump_sqlite_all_tables(&db_path).await, db_before);

            // 2) Same-key prepare replay on pre-restart run_id -> Conflict, zero writes.
            let err_replay =
                Box::pin(service.prepare_complete(&agent_ctx, req_a_rel.clone(), &cfg_a))
                    .await
                    .unwrap_err();
            assert_startup_conflict("same-key prepare replay", err_replay);
            assert_eq!(dump_sqlite_all_tables(&db_path).await, db_before);

            // 3) New-key prepare on blocked profile -> Conflict, zero writes.
            let err_new_prep = Box::pin(service.prepare_complete(
                &agent_ctx,
                Prepare {
                    request_key: "eight-blocked-new-key".into(),
                    goal: "new key must fail on blocked profile".into(),
                    capabilities: vec![],
                },
                &cfg_a,
            ))
            .await
            .unwrap_err();
            assert_startup_conflict("new-key prepare", err_new_prep);
            assert_eq!(dump_sqlite_all_tables(&db_path).await, db_before);

            // 4) record_application on pre-restart run_id -> Conflict, zero writes.
            let err_app = Box::pin(service.record_application(
                &svc_host,
                &prep_a_rel.run.id,
                evidence_for_snapshot(&snap_a_rel),
            ))
            .await
            .unwrap_err();
            assert_startup_conflict("record_application", err_app);
            assert_eq!(dump_sqlite_all_tables(&db_path).await, db_before);

            // 5) record_service_facts on pre-restart run_id -> Conflict, zero writes.
            let err_facts = Box::pin(service.record_service_facts(&svc_host, &prep_a_rel.run.id))
                .await
                .unwrap_err();
            assert_startup_conflict("record_service_facts", err_facts);
            assert_eq!(dump_sqlite_all_tables(&db_path).await, db_before);

            // 6) feedback on pre-restart run_id -> Conflict, zero writes.
            let err_fb = Box::pin(service.feedback(
                &agent_ctx,
                Feedback {
                    request_key: "eight-blocked-fb".into(),
                    run_id: prep_a_rel.run.id.clone(),
                    outcome: Outcome::Success,
                    details: "must be refused".into(),
                    failure_class: FailureClass::Unknown,
                },
            ))
            .await
            .unwrap_err();
            assert_startup_conflict("feedback", err_fb);
            assert_eq!(dump_sqlite_all_tables(&db_path).await, db_before);

            // 7) propose on pre-restart run_id -> Conflict, zero writes.
            let err_prop = Box::pin(
                service.propose(
                    &agent_ctx,
                    Proposal {
                        request_key: "eight-blocked-prop".into(),
                        run_id: prep_a_rel.run.id.clone(),
                        kind: ArtifactKind::Improver,
                        parent_snapshot: prep_a_rel.run.snapshot_id.clone(),
                        hypothesis: "blocked proposal hypothesis".into(),
                        applicability: "blocked test".into(),
                        counterexample: "none".into(),
                        content: serde_json::to_string(&Strategy {
                            instruction: "blocked proposal strategy".into(),
                            ..empty_root_strategy()
                        })
                        .unwrap(),
                        evidence_refs: vec![],
                        required_capabilities: vec![],
                        dependencies: vec![],
                    },
                ),
            )
            .await
            .unwrap_err();
            assert_startup_conflict("propose", err_prop);
            assert_eq!(dump_sqlite_all_tables(&db_path).await, db_before);

            // 8a) Direct ReleaseStore::prepare_complete_run replay -> Conflict, zero writes.
            let err_direct_replay = Box::pin(ReleaseStore::prepare_complete_run(
                &svc_host,
                &store,
                direct_req_a.clone(),
            ))
            .await
            .unwrap_err();
            assert_startup_conflict(
                "ReleaseStore::prepare_complete_run replay",
                err_direct_replay,
            );
            assert_eq!(dump_sqlite_all_tables(&db_path).await, db_before);

            // 8b) Direct ReleaseStore::prepare_complete_run new run -> Conflict, zero writes.
            let mut direct_req_a_new = direct_req_a.clone();
            direct_req_a_new.run_id = "eight-direct-run-a-new".into();
            let err_direct_new = Box::pin(ReleaseStore::prepare_complete_run(
                &svc_host,
                &store,
                direct_req_a_new,
            ))
            .await
            .unwrap_err();
            assert_startup_conflict("ReleaseStore::prepare_complete_run new", err_direct_new);
            assert_eq!(dump_sqlite_all_tables(&db_path).await, db_before);
        })
        .await;

        Box::pin(async {
            // Negative Control 1: another `profile_id` (`default:hc-b:http`) succeeds across all entrypoints.
            let http_snap_b = client
                .post(format!("{base_url}/v1/host/snapshot"))
                .bearer_auth(TOK_HOST)
                .json(&json!({"run_id": prep_b.run.id}))
                .send()
                .await
                .unwrap();
            assert_eq!(http_snap_b.status(), reqwest::StatusCode::OK);
            Box::pin(service.prepare_complete(&agent_ctx, req_b.clone(), &cfg_b))
                .await
                .unwrap();
            Box::pin(service.prepare_complete(
                &agent_ctx,
                Prepare {
                    request_key: "eight-ctrl1-new-b".into(),
                    goal: "other profile new prepare allowed".into(),
                    capabilities: vec![],
                },
                &cfg_b,
            ))
            .await
            .unwrap();
            Box::pin(service.record_application(
                &svc_host,
                &prep_b.run.id,
                evidence_for_snapshot(&snap_b),
            ))
            .await
            .unwrap();
            Box::pin(service.feedback(
                &agent_ctx,
                Feedback {
                    request_key: "eight-ctrl1-fb-b".into(),
                    run_id: prep_b.run.id.clone(),
                    outcome: Outcome::Success,
                    details: "other profile feedback allowed".into(),
                    failure_class: FailureClass::Unknown,
                },
            ))
            .await
            .unwrap();
            Box::pin(service.record_service_facts(&svc_host, &prep_b.run.id))
                .await
                .unwrap();
            Box::pin(
                service.propose(
                    &agent_ctx,
                    Proposal {
                        request_key: "eight-ctrl1-prop-b".into(),
                        run_id: prep_b.run.id.clone(),
                        kind: ArtifactKind::Improver,
                        parent_snapshot: prep_b.run.snapshot_id.clone(),
                        hypothesis: "other profile proposal allowed".into(),
                        applicability: "ctrl1".into(),
                        counterexample: "none".into(),
                        content: serde_json::to_string(&Strategy {
                            instruction: "other profile improver strategy".into(),
                            ..empty_root_strategy()
                        })
                        .unwrap(),
                        evidence_refs: vec![],
                        required_capabilities: vec![],
                        dependencies: vec![],
                    },
                ),
            )
            .await
            .unwrap();
            Box::pin(ReleaseStore::prepare_complete_run(
                &svc_host,
                &store,
                CompletePrepareRunRequest {
                    run_id: "eight-ctrl1-direct-b".into(),
                    profile_id: cfg_b.profile_id.clone(),
                    system_snapshot: cfg_b.system_snapshot.clone(),
                    host_surface_id: cfg_b.host_surface_id.clone(),
                    host_capabilities: cfg_b.host_capabilities.clone(),
                    task_input_digest: hash(b"eight-ctrl1-direct-b"),
                    evolution_enabled: true,
                    capability_level: evo_core::contract::CapabilityLevel::ToolOnly,
                },
            ))
            .await
            .unwrap();
        })
        .await;

        Box::pin(async {
            // Negative Control 2: same blocked `profile_id` WITHOUT a release
            // (`release_id == None` / `evolution_enabled == false`) succeeds across all entrypoints.
            let http_snap_norel = client
                .post(format!("{base_url}/v1/host/snapshot"))
                .bearer_auth(TOK_HOST)
                .json(&json!({"run_id": prep_a_norel.run.id}))
                .send()
                .await
                .unwrap();
            assert_eq!(http_snap_norel.status(), reqwest::StatusCode::OK);
            Box::pin(service.prepare_complete(&agent_ctx, req_a_norel.clone(), &cfg_a_norel))
                .await
                .unwrap();
            Box::pin(service.prepare_complete(
                &agent_ctx,
                Prepare {
                    request_key: "eight-ctrl2-new-a-norel".into(),
                    goal: "evolution_enabled false allowed on blocked profile".into(),
                    capabilities: vec![],
                },
                &cfg_a_norel,
            ))
            .await
            .unwrap();
            Box::pin(service.record_application(
                &svc_host,
                &prep_a_norel.run.id,
                evidence_for_snapshot(&snap_a_norel),
            ))
            .await
            .unwrap();
            Box::pin(service.feedback(
                &agent_ctx,
                Feedback {
                    request_key: "eight-ctrl2-fb-a-norel".into(),
                    run_id: prep_a_norel.run.id.clone(),
                    outcome: Outcome::Success,
                    details: "release-less feedback allowed".into(),
                    failure_class: FailureClass::Unknown,
                },
            ))
            .await
            .unwrap();
            Box::pin(service.record_service_facts(&svc_host, &prep_a_norel.run.id))
                .await
                .unwrap();
            Box::pin(
                service.propose(
                    &agent_ctx,
                    Proposal {
                        request_key: "eight-ctrl2-prop-a-norel".into(),
                        run_id: prep_a_norel.run.id.clone(),
                        kind: ArtifactKind::Improver,
                        parent_snapshot: prep_a_norel.run.snapshot_id.clone(),
                        hypothesis: "release-less proposal allowed".into(),
                        applicability: "ctrl2".into(),
                        counterexample: "none".into(),
                        content: serde_json::to_string(&Strategy {
                            instruction: "release-less improver strategy".into(),
                            ..empty_root_strategy()
                        })
                        .unwrap(),
                        evidence_refs: vec![],
                        required_capabilities: vec![],
                        dependencies: vec![],
                    },
                ),
            )
            .await
            .unwrap();
            let direct_norel = Box::pin(ReleaseStore::prepare_complete_run(
                &svc_host,
                &store,
                CompletePrepareRunRequest {
                    run_id: "eight-ctrl2-direct-a-norel".into(),
                    profile_id: cfg_a_norel.profile_id.clone(),
                    system_snapshot: cfg_a_norel.system_snapshot.clone(),
                    host_surface_id: cfg_a_norel.host_surface_id.clone(),
                    host_capabilities: cfg_a_norel.host_capabilities.clone(),
                    task_input_digest: hash(b"eight-ctrl2-direct-a-norel"),
                    evolution_enabled: false,
                    capability_level: evo_core::contract::CapabilityLevel::ToolOnly,
                },
            ))
            .await
            .unwrap();
            assert_eq!(direct_norel.release_id, None);
        })
        .await;

        server_handle.abort();
        store.close().await;
    })
    .await;

    // Negative Control 3: restore `regver_v2` and restart; all eight entrypoints
    // on `broken_profile_id` resume succeeding cleanly.
    {
        let mut conn =
            SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(&db_path))
                .await
                .unwrap();
        sqlx::query(
            "INSERT INTO objects(namespace,kind,id,owner,body,revision) VALUES(?,'artifact',?,?,?,?)",
        )
        .bind(NS)
        .bind(&regver_v2_id)
        .bind(&v2_owner)
        .bind(&v2_body)
        .bind(v2_rev)
        .execute(&mut conn)
        .await
        .unwrap();
        conn.close().await.unwrap();
    }
    Box::pin(async {
        let store = Store::open(&db_path).await.unwrap();
        let (service, report) = Box::pin(
            HostService::new(store.clone(), svc_host.clone())
                .unwrap()
                .validate_startup_pointer_registration_chains(&svc_admin),
        )
        .await
        .unwrap();
        assert!(report.failures.is_empty());
        assert!(
            !store
                .is_release_profile_blocked(NS, broken_profile_id)
                .unwrap()
        );

        let (server_handle, base_url) =
            spawn_in_process_http_router(service.clone(), cfg_a.clone()).await;

        let http_snap_ok = client
            .post(format!("{base_url}/v1/host/snapshot"))
            .bearer_auth(TOK_HOST)
            .json(&json!({"run_id": prep_a_rel.run.id}))
            .send()
            .await
            .unwrap();
        assert_eq!(http_snap_ok.status(), reqwest::StatusCode::OK);

        let replayed_ok = Box::pin(service.prepare_complete(&agent_ctx, req_a_rel, &cfg_a))
            .await
            .unwrap();
        assert_eq!(replayed_ok.skills.len(), 1);
        assert_eq!(replayed_ok.skills[0].content, ACTIVE_SKILL_CONTENT);

        let new_ok = Box::pin(service.prepare_complete(
            &agent_ctx,
            Prepare {
                request_key: "eight-ctrl3-repaired-new".into(),
                goal: "repaired profile delivers active release".into(),
                capabilities: vec![],
            },
            &cfg_a,
        ))
        .await
        .unwrap();
        assert_eq!(new_ok.skills.len(), 1);
        assert_eq!(new_ok.skills[0].content, ACTIVE_SKILL_CONTENT);

        Box::pin(service.record_application(
            &svc_host,
            &prep_a_rel.run.id,
            evidence_for_snapshot(&snap_a_rel),
        ))
        .await
        .unwrap();
        Box::pin(service.feedback(
            &agent_ctx,
            Feedback {
                request_key: "eight-ctrl3-repaired-fb".into(),
                run_id: prep_a_rel.run.id.clone(),
                outcome: Outcome::Success,
                details: "repaired profile feedback succeeds".into(),
                failure_class: FailureClass::Unknown,
            },
        ))
        .await
        .unwrap();
        Box::pin(service.record_service_facts(&svc_host, &prep_a_rel.run.id))
            .await
            .unwrap();
        Box::pin(
            service.propose(
                &agent_ctx,
                Proposal {
                    request_key: "eight-ctrl3-repaired-prop".into(),
                    run_id: prep_a_rel.run.id.clone(),
                    kind: ArtifactKind::Improver,
                    parent_snapshot: prep_a_rel.run.snapshot_id.clone(),
                    hypothesis: "repaired profile proposal succeeds".into(),
                    applicability: "ctrl3".into(),
                    counterexample: "none".into(),
                    content: serde_json::to_string(&Strategy {
                        instruction: "repaired profile improver strategy".into(),
                        ..empty_root_strategy()
                    })
                    .unwrap(),
                    evidence_refs: vec![],
                    required_capabilities: vec![],
                    dependencies: vec![],
                },
            ),
        )
        .await
        .unwrap();

        let direct_replay_ok = Box::pin(ReleaseStore::prepare_complete_run(
            &svc_host,
            &store,
            direct_req_a.clone(),
        ))
        .await
        .unwrap();
        assert_eq!(
            direct_replay_ok.release_id.as_deref(),
            Some("rel-serve-chain-v1")
        );
        let mut direct_new_ok_req = direct_req_a;
        direct_new_ok_req.run_id = "eight-ctrl3-direct-a-new".into();
        let direct_new_ok = Box::pin(ReleaseStore::prepare_complete_run(
            &svc_host,
            &store,
            direct_new_ok_req,
        ))
        .await
        .unwrap();
        assert_eq!(
            direct_new_ok.release_id.as_deref(),
            Some("rel-serve-chain-v1")
        );

        server_handle.abort();
        store.close().await;
    })
    .await;

    println!("{DONE_MARKER_EIGHT}");
}
