//! Root run, scratch copy only. Complete host (rsia.registered_formal_host.v2) chain.
//! REAL: bootstrap, register_provider, register_meter, freeze_profile, empty_root,
//! register_control, stage (operator socket, real uids); compile, holdout, ticket
//! (public functions); grade and finalize (shipped binary as the grader); approve,
//! canary, activate (operator socket); prepare, run-snapshot read and
//! record_applied_request (public functions). Principal actions and the principal
//! set observation are written by the real authority, none by this test.
//! The second candidate, its activation and the rollback follow the same split
//! (rollback is real, through the operator socket).
//! IMITATED, exactly as the v1 reproduction does: provider executions and their
//! captures (no provider is contacted; budget calls are reserved and settled by
//! this process), resource-meter records and the episode cost record (written and
//! witnessed by this process as Host).
//! Reproduction only: one evaluated external-host candidate is approved, taken
//! to canary and activated through the real operator socket; `prepare` is read
//! after each step. Needs root (operator processes run under the registered
//! principals' uids) and a larger test thread stack (RUST_MIN_STACK).
#![allow(dead_code, unused)]
#[path = "support/trusted_compiler_inputs.rs"]
mod trusted_compiler_inputs;

use evo_core::contract::{
    CompileParts, HostCapabilities, ImproverPatch, PatchOp, Profile, ResolvedBundle, SkillPatch,
    SkillSnapshot, compile_bundle,
};
use evo_core::evaluation::{
    ExperimentPlan, FixedOptimizerArm, FixedOptimizerSpec, FormalExperimentPlanV41,
    FormalStatisticalUnit, Money, OptimizationBudgetPlan, OptimizerComparisonContract, ProfileKind,
    RootStageBudgetPlanV1, Verdict,
};
use evo_core::evidence::{ExecutionAttestation, Purpose, TaskOrigin};
use evo_core::holdout::{
    AnchorCoverageMatrix, CriticalCapabilityCoverage, FrozenCandidatePair, HoldoutManifest,
    SequentialMode,
};
use evo_core::optimization::{OptimizationTrace, TraceOutcome};
use evo_core::sequential::{AlphaAllocation, FormalClaimKind, ResearchFamilyAlphaPlan};
use evo_core::{Context, Error, Role, Strategy, fingerprint, hash};
use evo_engine::evidence::{StoredRunRecord, StoredTraceAuthority, store_trace_authority};
use evo_engine::formal_authority::{
    CONTROL_PRINCIPAL_ACTION_SCHEMA, FormalAuthorityIssuer, FormalOperatorCommand, FormalRegistry,
    FrozenCompilerProfile, IndependentGradeCapture, IssuedFormalAuthority, METER_SCHEMA,
    PRINCIPAL_ACTION_SCHEMA, PRINCIPALS_SCHEMA, RegisteredFormalHost, RegisteredPrincipal,
    RegisteredPrincipalSet, RegisteredResourceInstrumentation, TypedContentClosure,
    TypedContentEdge, TypedContentRef, content_digest, read_typed_closure,
};
use evo_engine::release_store::{ReleaseCandidateRecord, ReleaseStore};
use evo_engine::streaming_evaluator::{
    AnchorEvidenceStatus, CostEvidenceScope, DependencyEvidenceStatus, EvaluationEvidenceScope,
    ExecutionSide, FixedGraderMethod, FixedGraderSpec, FrozenOracleEntry,
    IndependentEvaluationControl, IndependentGraderReceiptV2, IssueTicketRequest,
    ProtectedInputRef, ReadEvaluationTicket as EvaluationTicketV2, RegisteredEvaluationControl,
    StartExecutionRequest, TargetState, TicketLifecycle, VerifiedReportVariant,
    verified_report_view_in_session,
};
use evo_storage::budget::{
    BudgetCallFence, BudgetCallReservation, BudgetStage, RootBudgetAuthorization,
    RootStagePlanBindRequest, UsageCharge,
};
use evo_storage::{Session, Store};
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use evo_core::evaluation::CompleteEpisodeCostMeasurements;
use evo_engine::formal_authority::{
    CompilerInputRequest, EpisodeCostRecord, FormalProviderCaptureRecord,
    RegisteredExternalProvider, prepare_formal_task, resolve_current_compiler_inputs,
};
use evo_engine::release_store::{
    CurrentReleaseCandidateRecord, CurrentStageBundleRequest, TypedSourceRef,
};
use evo_engine::streaming_evaluator::{BrokerTaskView, ExecutionReceiptRequest};
use evo_storage::budget::{BudgetArtifact, BudgetExecutionProvenance, ModelCallSettlementEvidence};
#[allow(async_fn_in_trait)]
trait E05Reserve {
    async fn reserve_budget_call_with_e05_ticket(
        &self,
        ctx: &evo_core::Context,
        request: &evo_storage::budget::BudgetCallReservation,
        sources: &[String],
    ) -> evo_core::Result<evo_storage::budget::BudgetCallRecord>;
}

impl E05Reserve for evo_storage::Store {
    async fn reserve_budget_call_with_e05_ticket(
        &self,
        ctx: &evo_core::Context,
        request: &evo_storage::budget::BudgetCallReservation,
        sources: &[String],
    ) -> evo_core::Result<evo_storage::budget::BudgetCallRecord> {
        let ticket_storage_id = format!(
            "e05-{}",
            evo_core::fingerprint(&("evaluation_ticket_v2", &request.dispatch_group_id)).unwrap()
        );
        let mut session = self.session().await.unwrap();
        let stored = session
            .object_row(ctx, "artifact", &ticket_storage_id)
            .await
            .unwrap()
            .unwrap_or_else(|| {
                panic!(
                    "no ticket row {} group {}",
                    ticket_storage_id, request.dispatch_group_id
                )
            });
        let ticket_body: serde_json::Value = serde_json::from_str(&stored.body).unwrap();
        let witness = evo_storage::budget::StagePlanAttribution::E05Ticket(
            evo_storage::budget::E05TicketWitness {
                ticket_kind: "evaluation_ticket_v2".into(),
                ticket_id: request.dispatch_group_id.clone(),
                ticket_storage_id,
                ticket_digest: evo_core::canonical_fingerprint(&ticket_body).unwrap(),
            },
        );
        let result = session
            .reserve_budget_call_with_stage_plan_typed(ctx, request, sources, &witness)
            .await
            .unwrap();
        match result {
            Ok(call) => {
                session.commit().await.unwrap();
                Ok(call)
            }
            Err(refusal) => Err(refusal.into_reservation_error()),
        }
    }
}

macro_rules! provider_view {
    ($p:expr) => {
        ProviderView {
            id: $p.id.clone(),
            digest: fingerprint($p).unwrap(),
            provider_model: $p.provider_model.clone(),
            model_digest: $p.model_digest.clone(),
            currency: $p.currency.clone(),
            pricing_version: $p.pricing_version.clone(),
        }
    };
}

const MANDATORY: &str = "fixture-mandatory-context";
const NS: &str = "n";
const ADMIN: &str = "fixture-admin";
const GRADER: &str = "grader";
const HOST: &str = "host";
const PROPOSER: &str = "proposer";
const BILLING: &str = "billing-1";
const TICKET: &str = "ticket-ag095";
const CONTROL_ID: &str = "control-ag095";
const HOLDOUT_ID: &str = "holdout-ag095";
const ATTEMPT: &str = "attempt-1";
const GRADER_KEY: &str = "RSIA_AG095_GRADER_CREDENTIAL";
const GRADER_SECRET: &str = "ag095-grader-private-fixture-credential-32-bytes";
const ROTATING: u32 = 20;
const CONTROL_KIND: &str = "registered_evaluation_control_v41";
const TICKET_KIND: &str = "evaluation_ticket_v2";
const FORMAL_KIND: &str = "formal_evaluation_v2";
const GRADER_RECEIPT_KIND: &str = "independent_grader_receipt_v2";
const EXECUTION_RECEIPT_KIND: &str = "execution_receipt_v2";
const HOLDOUT_KIND: &str = "protected_holdout_v41";
const OUTPUT_KIND: &str = "evaluation_execution_output_v1";
const RESOURCE_KIND: &str = "evaluation_resource_evidence_v1";
const EDGES_DIFFER: &str = "formal fact dependency edges differ";
const CYCLE: &str = "typed content dependency cycle";
const AUTHORITY_MISSING: &str = "issued formal authority missing for external-host report";

fn d(label: &str) -> String {
    hash(label.as_bytes())
}

fn ctx(role: Role, actor: &str) -> Context {
    Context::new(NS, actor, role).unwrap()
}

fn storage_id(record_kind: &str, logical_id: &str) -> String {
    format!("e05-{}", fingerprint(&(record_kind, logical_id)).unwrap())
}

fn grade_capture_id(target: &str) -> String {
    format!(
        "formal-grade-{}",
        &fingerprint(&(TICKET, target)).unwrap()[..32]
    )
}

fn task_input(target: &str) -> String {
    format!("ag095 protected task {target}")
}

fn money(amount: &str) -> Money {
    Money {
        currency: "USD".into(),
        pricing_version: "pricing-v1".into(),
        amount: amount.into(),
    }
}

fn optimizer(arm: FixedOptimizerArm, implementation: &str) -> FixedOptimizerSpec {
    FixedOptimizerSpec {
        arm,
        implementation_digest: d(implementation),
        initial_s0_digest: d("s0"),
        base_model_digest: d("model"),
        tools_digest: d("tools"),
        authorized_materials_digest: d("materials"),
        task_partition_digest: d("partition"),
        context_limit_tokens: 4096,
        root_budget_scope_id: BILLING.into(),
        budget_limit: money("0.001"),
    }
}

fn principal(uid: u32, actor: &str, secret: &str) -> RegisteredPrincipal {
    RegisteredPrincipal {
        uid,
        actor: actor.into(),
        principal: hash(secret.as_bytes()),
        credential_digest: hash(secret.as_bytes()),
    }
}

async fn witness<T: Serialize>(
    s: &mut Session,
    role: Role,
    actor: &str,
    kind: &str,
    id: &str,
    body: &T,
) {
    let prefix = match role {
        Role::Admin => "formal.admin.content.v1",
        Role::Host => "formal.host.content.v1",
        Role::Evaluator => "formal.evaluator.content.v1",
        _ => unreachable!("no content witness for {role:?}"),
    };
    let operation = format!("{prefix}.{}", fingerprint(&(NS, kind, id)).unwrap());
    let entity = fingerprint(&(NS, kind, id, content_digest(body).unwrap())).unwrap();
    s.audit(&ctx(role, actor), &operation, &entity)
        .await
        .unwrap();
}

async fn put_witnessed<T: Serialize>(
    s: &mut Session,
    role: Role,
    actor: &str,
    kind: &str,
    id: &str,
    body: &T,
) {
    s.put(&ctx(role, actor), kind, id, actor, body)
        .await
        .unwrap();
    witness(s, role, actor, kind, id, body).await;
}

struct Fx {
    _db_dir: tempfile::TempDir,
    db: PathBuf,
    host: RegisteredFormalHost,
    set: RegisteredPrincipalSet,
    candidate: ReleaseCandidateRecord,
    graded: BTreeMap<String, String>,
    producer_outputs: Value,
}

#[allow(clippy::too_many_arguments)]
async fn principal_action(
    s: &mut Session,
    host: &RegisteredFormalHost,
    set: &RegisteredPrincipalSet,
    role: Role,
    kind: &str,
    id: &str,
    subject_content_digest: String,
    operation: &str,
) {
    let p = match role {
        Role::Host => &set.host,
        Role::Evaluator => &set.grader,
        Role::Admin => &set.administrator,
        Role::Worker => &set.worker,
        _ => unreachable!(),
    };
    let control_action = role == Role::Evaluator && operation == "register_control";
    let action_id = format!(
        "principal-action-{}",
        if control_action {
            fingerprint(&(kind, id, role, CONTROL_PRINCIPAL_ACTION_SCHEMA)).unwrap()
        } else {
            fingerprint(&(kind, id, role)).unwrap()
        }
    );
    let authenticated_request_digest = if control_action {
        let stored: Value = s.need(&ctx(role, &p.actor), kind, id).await.unwrap();
        let control: RegisteredEvaluationControl =
            serde_json::from_value(stored["payload"].clone()).unwrap();
        fingerprint(&FormalOperatorCommand::RegisterControl {
            control: Box::new(control),
        })
        .unwrap()
    } else {
        subject_content_digest.clone()
    };
    let action = json!({
        "id": action_id,
        "schema_version": if control_action { CONTROL_PRINCIPAL_ACTION_SCHEMA } else { PRINCIPAL_ACTION_SCHEMA },
        "namespace": NS,
        "host_registration_id": host.id,
        "host_digest": fingerprint(host).unwrap(),
        "principal_set_digest": set.binding_digest().unwrap(),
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
        "peer_gid": if control_action { json!(42) } else { Value::Null },
        "peer_pid": Value::Null,
        "authority_pid": std::process::id(),
        "authority_uid": set.grader.uid,
        "authority_executable_digest": host.grader_code_digest,
    });
    put_witnessed(s, Role::Evaluator, GRADER, "artifact", &action_id, &action).await;
    let grader = ctx(Role::Evaluator, GRADER);
    s.put_edge(&grader, "artifact", &action_id, "artifact", &set.id)
        .await
        .unwrap();
    s.put_edge(&grader, kind, id, "artifact", &action_id)
        .await
        .unwrap();
}

async fn stored_digest(s: &mut Session, kind: &str, id: &str) -> String {
    let body: Value = s.need(&ctx(Role::Admin, ADMIN), kind, id).await.unwrap();
    content_digest(&body).unwrap()
}

fn source(id: &str) -> StoredTraceAuthority {
    let body = format!("trusted development body for {id}");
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
            excerpt: body.clone(),
            seed: 1,
        },
        excerpt_start: 0,
        excerpt_end: body.len(),
    }
}

fn compile(
    profile: &Profile,
    root_skill: &SkillSnapshot,
    root_strategy: &Strategy,
    frozen: &FrozenCompilerProfile,
    skill_patch: &SkillPatch,
    improver_patch: &ImproverPatch,
) -> ResolvedBundle {
    compile_bundle(CompileParts {
        profile,
        parent: root_skill,
        baseline: &frozen.baseline_skill,
        parent_strategy: root_strategy,
        baseline_strategy: &frozen.baseline_strategy,
        skill_patch,
        improver_patch,
        caps: &frozen.capabilities,
        revoked: &Default::default(),
    })
    .unwrap()
}

fn spawn_grader_command(fx: &IngressFx, command: Value) -> std::process::Child {
    let mut child = Command::new(env!("CARGO_BIN_EXE_formal_local_host"))
        .current_dir(&fx.workspace)
        .env_clear()
        .env(GRADER_KEY, GRADER_SECRET)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    assert_ne!(child.id(), std::process::id());
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(&command).unwrap())
        .unwrap();
    child
}

async fn finalize(db: &Path) -> Result<Value, String> {
    let store = Store::open(db).await.unwrap();
    let result = IndependentEvaluationControl::finalize_complete(
        &ctx(Role::Evaluator, GRADER),
        &store,
        TICKET,
        evo_core::now().unwrap(),
    )
    .await;
    store.close().await;
    result
        .map(|formal| serde_json::to_value(formal).unwrap())
        .map_err(|error| match error {
            Error::Forbidden => "forbidden".into(),
            Error::Conflict(_) => "conflict".into(),
            other => panic!("unexpected finalization error: {other:?}"),
        })
}

async fn historical_fixture(phase: &str) -> Fx {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("history.sqlite3");
    Store::open(&db).await.unwrap().close().await;
    let metadata = trusted_compiler_inputs::restore_legacy_external_history(&db, phase)
        .await
        .unwrap();
    let store = Store::open(&db).await.unwrap();
    let mut session = store.session().await.unwrap();
    let grader = ctx(Role::Evaluator, GRADER);
    let host = session
        .need(&grader, "artifact", metadata["host_id"].as_str().unwrap())
        .await
        .unwrap();
    let candidate = session
        .need(
            &grader,
            "artifact",
            metadata["candidate_id"].as_str().unwrap(),
        )
        .await
        .unwrap();
    drop(session);
    store.close().await;
    Fx {
        _db_dir: dir,
        db,
        host,
        set: serde_json::from_value(metadata["principal_set"].clone()).unwrap(),
        candidate,
        graded: serde_json::from_value(metadata["graded"].clone()).unwrap(),
        producer_outputs: metadata["outputs"].clone(),
    }
}

async fn historical_formal(fx: &Fx) -> Value {
    assert_eq!(fx.producer_outputs["formal"]["variant"], "complete_batch");
    let store = Store::open(&fx.db).await.unwrap();
    let mut session = store.session().await.unwrap();
    let row: Value = session
        .need(
            &ctx(Role::Evaluator, GRADER),
            "artifact",
            &storage_id(FORMAL_KIND, TICKET),
        )
        .await
        .unwrap();
    drop(session);
    store.close().await;
    row["payload"].clone()
}

async fn historical_view(
    reader: &Context,
    store: &Store,
) -> evo_engine::streaming_evaluator::VerifiedFormalReportView {
    let mut session = store.session().await.unwrap();
    let history = evo_engine::streaming_evaluator::read_verified_formal_report_in_session(
        reader,
        &mut session,
        TICKET,
    )
    .await
    .unwrap();
    assert_eq!(
        history.state(),
        evo_storage::PersistentContractState::Legacy
    );
    assert!(
        matches!(history.current_view(), Err(Error::Conflict(message)) if message == "source_legacy: formal report is not Current input")
    );
    let original = history.historical_view().clone();
    drop(session);
    let current = IndependentEvaluationControl::verified_report_view(reader, store, TICKET)
        .await
        .unwrap();
    assert!(!current.promotion_eligible);
    assert!(
        current
            .ineligibility_reasons
            .iter()
            .any(|reason| reason == "source_legacy")
    );
    original
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TicketOrder {
    RequestedBeforeStage(&'static str),
    StagedBeforeIssue,
}
const CANDIDATE_RECORD_MISSING: &str = "formal_candidate_record_missing_at_issue";

async fn request_ticket(store: &Store) -> Result<EvaluationTicketV2, Error> {
    IndependentEvaluationControl::issue_ticket(
        &ctx(Role::Evaluator, GRADER),
        store,
        IssueTicketRequest {
            ticket_id: TICKET.into(),
            registration_id: CONTROL_ID.into(),
            holdout_id: HOLDOUT_ID.into(),
            issued_at_unix_seconds: 5,
        },
    )
    .await
}

async fn assert_issue_refused_before_stage(
    store: &Store,
    db: &Path,
    holdout: evo_engine::streaming_evaluator::ProtectedHoldoutRecordV2,
) {
    let grader = ctx(Role::Evaluator, GRADER);
    IndependentEvaluationControl::register_current_holdout(&grader, store, holdout)
        .await
        .unwrap();
    let before = catalog(db);
    let result = request_ticket(store)
        .await
        .map(|ticket| ticket.candidate_dependency_binding.is_some());
    let unchanged = catalog(db) == before;
    let status = IndependentEvaluationControl::status(&grader, store, TICKET)
        .await
        .map(|status| status.ticket.candidate_dependency_binding.is_some());
    println!(
        "AG100_T95 issue_bound={result:?} catalog_unchanged={unchanged} status_bound={status:?}"
    );
    assert!(
        matches!(&result, Err(Error::Conflict(message)) if message == CANDIDATE_RECORD_MISSING),
        "{result:?}"
    );
    assert!(unchanged, "a refused issue wrote state");
    assert!(matches!(status, Err(Error::NotFound)), "{status:?}");
}

struct IngressFx {
    _db_dir: tempfile::TempDir,
    db: PathBuf,
    _workspace: tempfile::TempDir,
    workspace: PathBuf,
    host: RegisteredFormalHost,
    set: RegisteredPrincipalSet,
}

fn current_ingress_control(
    old: &RegisteredEvaluationControl,
) -> evo_engine::streaming_evaluator::RegisteredEvaluationControlV3 {
    evo_engine::streaming_evaluator::RegisteredEvaluationControlV3 {
        schema_version: evo_engine::streaming_evaluator::RegisteredEvaluationControlV3::SCHEMA
            .into(),
        id: old.id.clone(),
        v1_plan_snapshot: old.v1_plan_snapshot.clone(),
        formal_plan: old.formal_plan.clone(),
        alpha_plan: old.alpha_plan.clone(),
        optimizer_comparison: old.optimizer_comparison.clone(),
        optimization_budget: old.optimization_budget.clone(),
        early_stop_plan: old.early_stop_plan.clone(),
        anchor_matrix: old.anchor_matrix.clone(),
        attempt_id: old.attempt_id.clone(),
        fixed_sample_claim_id: old.fixed_sample_claim_id.clone(),
        billing_scope: old.billing_scope.clone(),
        executor_actor: old.executor_actor.clone(),
        evaluator_actor: old.evaluator_actor.clone(),
        proposer_actor: old.proposer_actor.clone(),
        approver_actor: old.approver_actor.clone(),
        oracle_digest: old.oracle_digest.clone(),
        grader_digest: old.grader_digest.clone(),
        fixed_grader: old.fixed_grader.clone(),
        evidence_scope: old.evidence_scope,
        created_at_unix_seconds: old.created_at_unix_seconds,
        max_regression: evo_core::evaluation::FixedRegressionThreshold::new(0.125).unwrap(),
    }
}
const AUTHORITY_SOCKET_READY: std::time::Duration = std::time::Duration::from_secs(60);
fn await_authority_socket(
    mut authority: std::process::Child,
    socket: &std::path::Path,
) -> std::process::Child {
    let started = std::time::Instant::now();
    while !socket.exists() {
        if let Some(status) = authority.try_wait().unwrap() {
            let output = authority.wait_with_output().unwrap();
            panic!(
                "authority setup failed {status}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        let elapsed = started.elapsed();
        if elapsed >= AUTHORITY_SOCKET_READY {
            authority.kill().unwrap();
            let output = authority.wait_with_output().unwrap();
            panic!(
                "authority socket setup timeout after {elapsed:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    authority
}
async fn register_current_ingress(
    fx: &IngressFx,
    control: &evo_engine::streaming_evaluator::RegisteredEvaluationControlV3,
) {
    std::fs::set_permissions(&fx.db, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::set_permissions(
        fx.db.parent().unwrap(),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let socket_dir = tempfile::Builder::new()
        .prefix("ag192-ingress-")
        .tempdir_in(std::env::temp_dir())
        .unwrap();
    let socket = std::fs::canonicalize(socket_dir.path())
        .unwrap()
        .join("authority.sock");
    let authority = await_authority_socket(
        spawn_grader_command(
            fx,
            json!({"operation":"authority","database":fx.db,"host":fx.host,"principals":fx.set,"socket":socket,"connections":1}),
        ),
        &socket,
    );
    let command = FormalOperatorCommand::RegisterControlCurrent {
        control: Box::new(control.clone()),
    };
    let operator = spawn_grader_command(
        fx,
        json!({"operation":"operator","socket":socket,"expected_authority_uid":fx.host.grader_uid,"credential_environment_key":GRADER_KEY,"command":command}),
    );
    let response = operator.wait_with_output().unwrap();
    let serving = authority.wait_with_output().unwrap();
    assert!(
        response.status.success(),
        "{}",
        String::from_utf8_lossy(&response.stderr)
    );
    assert!(
        serving.status.success(),
        "{}",
        String::from_utf8_lossy(&serving.stderr)
    );
    let response: Value = serde_json::from_slice(&response.stdout).unwrap();
    assert_eq!(response["status"], "complete");
    let store = Store::open(&fx.db).await.unwrap();
    let progress = IndependentEvaluationControl::registration_progress(
        &ctx(Role::Evaluator, GRADER),
        &store,
        &control.id,
        HOLDOUT_ID,
    )
    .await
    .unwrap();
    assert_eq!(progress.control_digest, Some(control.digest().unwrap()));
    assert_eq!(progress.holdout_digest, None);
    store.close().await;
}

async fn prepare_current(order: TicketOrder, snapshot: &Path) -> Current {
    let db_dir = tempfile::tempdir().unwrap();
    let db = db_dir.path().join("ag095.sqlite3");
    let workspace_dir = tempfile::tempdir().unwrap();
    let workspace = std::fs::canonicalize(workspace_dir.path()).unwrap();
    std::fs::set_permissions(&workspace, std::fs::Permissions::from_mode(0o700)).unwrap();
    let grader_uid = std::fs::metadata(&workspace).unwrap().uid();
    let mut other_uids = (10_001_u32..).filter(|uid| *uid != grader_uid);
    let (host_uid, admin_uid, worker_uid) = (
        other_uids.next().unwrap(),
        other_uids.next().unwrap(),
        other_uids.next().unwrap(),
    );
    let grader_code = hash(&std::fs::read(env!("CARGO_BIN_EXE_formal_local_host")).unwrap());

    let base = trusted_compiler_inputs::inputs(
        NS,
        "ag095-profile",
        SkillSnapshot::empty(),
        Strategy::default(),
        HostCapabilities {
            available: Default::default(),
            granted: Default::default(),
        },
        &env_digest(),
    );
    let set = RegisteredPrincipalSet {
        id: format!("formal-principals-{}", base.host.id),
        schema_version: PRINCIPALS_SCHEMA.into(),
        namespace: NS.into(),
        host_registration_id: base.host.id.clone(),
        version: 1,
        host: principal(
            host_uid,
            HOST,
            "ag095-host-private-fixture-credential-32-bytes",
        ),
        grader: principal(grader_uid, GRADER, GRADER_SECRET),
        administrator: principal(
            admin_uid,
            ADMIN,
            "ag095-admin-private-fixture-credential-32b",
        ),
        worker: principal(
            worker_uid,
            PROPOSER,
            "ag095-worker-private-fixture-credential-32b",
        ),
    };
    let mut host = base.host.clone();
    host.host_uid = host_uid;
    host.grader_uid = grader_uid;
    host.administrator_uid = admin_uid;
    host.grader_workspace = workspace.to_str().unwrap().into();
    host.grader_code_digest = grader_code;
    host.grader_credential_environment_key = GRADER_KEY.into();
    host.host_principal = set.host.principal.clone();
    host.grader_principal = set.grader.principal.clone();
    host.administrator_principal = set.administrator.principal.clone();
    host.worker_principal = set.worker.principal.clone();
    host.credential_binding_digest = set.binding_digest().unwrap();
    set.validate(&host).unwrap();
    let mut provider = base.provider.clone();
    provider.credential_principal = host.host_principal.clone();
    provider.pricing_version = "pricing-v1".into();
    let meter = RegisteredResourceInstrumentation {
        id: "ag095-meter".into(),
        schema_version: METER_SCHEMA.into(),
        namespace: NS.into(),
        host_registration_id: host.id.clone(),
        endpoint: "https://meter.fixture.invalid/v1/episodes".into(),
        credential_environment_key: "RSIA_AG095_UNUSED_METER_CREDENTIAL".into(),
        credential_principal: d("ag095-meter-credential"),
        instrumentation_code_digest: d("ag095-meter-code"),
        authorized_by: ADMIN.into(),
    };
    let mut frozen = base.frozen.clone();
    frozen.resource_instrumentation_id = Some(meter.id.clone());
    let mut root = base.root.clone();
    root.profile_digest = fingerprint(&frozen).unwrap();
    let profile = Profile {
        id: frozen.profile_id.clone(),
        evolution_enabled: true,
        parent_digest: root.digest().unwrap(),
        baseline_digest: frozen.baseline_digest().unwrap(),
    };
    let store = Store::open(&db).await.unwrap();
    let admin = ctx(Role::Admin, ADMIN);
    FormalRegistry::register_host(&admin, &store, host.clone())
        .await
        .unwrap();
    FormalRegistry::register_provider(&admin, &store, provider.clone())
        .await
        .unwrap();
    FormalRegistry::register_resource_instrumentation(&admin, &store, meter.clone())
        .await
        .unwrap();
    FormalRegistry::freeze_profile(&admin, &store, frozen.clone())
        .await
        .unwrap();
    let parent_identity = FormalRegistry::authorize_empty_root(&admin, &store, root.clone())
        .await
        .unwrap();
    assert_eq!(parent_identity, profile.parent_digest);
    store
        .authorize_root_budget(
            &admin,
            &RootBudgetAuthorization {
                root_budget_id: "root-ag095".into(),
                billing_scope: BILLING.into(),
                allowed_namespaces: vec![NS.into()],
                currency: "USD".into(),
                pricing_version: "pricing-v1".into(),
                payment_subject: "fixture-only".into(),
                authorization_receipt_digest: d("admin-budget-receipt"),
                per_call_cap_micros: 100,
                total_limit_micros: 1_000,
                created_at: 1,
            },
        )
        .await
        .unwrap();

    let candidate_id = d("ag095-candidate");
    let host_ctx = ctx(Role::Host, HOST);
    for id in ["S1", "S2"] {
        let authority = source(id);
        store_trace_authority(&store, &host_ctx, &authority)
            .await
            .unwrap();
    }
    let mut s = store.session().await.unwrap();
    s.bump_watermark(&host_ctx, &d("ag095-initial-watermark"))
        .await
        .unwrap();
    s.commit().await.unwrap();

    let mut v1 = ExperimentPlan::first_low_risk("formal-e05", 60).unwrap();
    v1.n_planned = ROTATING as usize;
    v1.profile = ProfileKind::QualityGain;
    v1.monetary_budget = money("0.001");
    v1.frozen = true;
    v1.frozen_at = Some(1);
    v1.validate().unwrap();
    let alpha = ResearchFamilyAlphaPlan::new(
        "family-e05",
        "0.05",
        vec![
            AlphaAllocation {
                claim_id: "fixed-gain".into(),
                attempt_id: ATTEMPT.into(),
                kind: FormalClaimKind::FixedSampleGain,
                alpha: "0.04".into(),
            },
            AlphaAllocation {
                claim_id: "early-reject".into(),
                attempt_id: ATTEMPT.into(),
                kind: FormalClaimKind::SequentialReject,
                alpha: "0.01".into(),
            },
        ],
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
    let mut budget = OptimizationBudgetPlan::unfunded(BILLING, "fixture-only", "USD").unwrap();
    budget.root_total = money("0.001");
    budget.admin_authorization_receipt_digest = Some(d("admin-budget-receipt"));
    for stage in &mut budget.stages {
        stage.per_call_limit.pricing_version = "pricing-v1".into();
        stage.experiment_total.pricing_version = "pricing-v1".into();
    }
    budget.validate().unwrap();
    let comparison = OptimizerComparisonContract::new(
        optimizer(FixedOptimizerArm::CSimple, "simple"),
        optimizer(FixedOptimizerArm::CSkillopt, "skillopt"),
        FixedOptimizerArm::CSkillopt,
    )
    .unwrap();
    let formal_plan = FormalExperimentPlanV41::new(
        &v1,
        d("preregistration"),
        &alpha,
        &comparison,
        &budget,
        anchors.digest().unwrap(),
        d("sampling"),
        d("common-mean"),
        FormalStatisticalUnit::IndependentTaskCluster,
        ROTATING,
    )
    .unwrap();
    let grader_spec = FixedGraderSpec {
        schema_version: FixedGraderSpec::SCHEMA.into(),
        version: "exact-json-v1".into(),
        method: FixedGraderMethod::ExactJsonAnswerV1,
    };
    let control = RegisteredEvaluationControl {
        schema_version: match order {
            TicketOrder::RequestedBeforeStage(schema) => schema,
            TicketOrder::StagedBeforeIssue => RegisteredEvaluationControl::SCHEMA,
        }
        .into(),
        id: CONTROL_ID.into(),
        v1_plan_snapshot: v1.clone(),
        formal_plan,
        alpha_plan: alpha.clone(),
        optimizer_comparison: comparison,
        optimization_budget: budget,
        early_stop_plan: None,
        anchor_matrix: anchors.clone(),
        attempt_id: ATTEMPT.into(),
        fixed_sample_claim_id: "fixed-gain".into(),
        billing_scope: BILLING.into(),
        executor_actor: HOST.into(),
        evaluator_actor: GRADER.into(),
        proposer_actor: PROPOSER.into(),
        approver_actor: ADMIN.into(),
        oracle_digest: d("oracle-version"),
        grader_digest: fingerprint(&grader_spec).unwrap(),
        fixed_grader: grader_spec,
        evidence_scope: EvaluationEvidenceScope::RegisteredExternalHost,
        created_at_unix_seconds: 2,
    };
    control.validate().unwrap();
    let current = current_ingress_control(&control);
    let grader = ctx(Role::Evaluator, GRADER);
    let worker = ctx(Role::Worker, PROPOSER);
    let candidate_id = d("ag095-candidate");
    let mut s = store.session().await.unwrap();
    let watermark = s.watermark(&host_ctx).await.unwrap().unwrap().0 as u64;
    let request = CompilerInputRequest {
        profile: profile.clone(),
        search_parent: root.skill.clone(),
        baseline: frozen.baseline_skill.clone(),
        search_parent_strategy: root.strategy.clone(),
        expected_parent_strategy_digest: Some(fingerprint(&root.strategy).unwrap()),
        baseline_strategy: frozen.baseline_strategy.clone(),
        capabilities: frozen.capabilities.clone(),
        environment_digest: env_digest(),
        purpose: Purpose::Development,
        revoke_watermark: watermark,
    };
    let verified = Box::pin(resolve_current_compiler_inputs(&mut s, &worker, &request))
        .await
        .unwrap();
    let candidate_bundle = verified
        .compile(
            &SkillPatch {
                content: PatchOp::Set {
                    value: MARKER.into(),
                },
                ..Default::default()
            },
            &ImproverPatch::default(),
        )
        .unwrap();
    let baseline_bundle = verified
        .compile(
            &SkillPatch {
                content: PatchOp::ResetToBaseline,
                applicability: PatchOp::ResetToBaseline,
                counterexample: PatchOp::ResetToBaseline,
                required_capabilities: PatchOp::ResetToBaseline,
                dependencies: PatchOp::ResetToBaseline,
            },
            &ImproverPatch {
                instruction: PatchOp::ResetToBaseline,
                max_candidates: PatchOp::ResetToBaseline,
                max_rounds: PatchOp::ResetToBaseline,
            },
        )
        .unwrap();
    s.commit().await.unwrap();
    let refs: Vec<_> = ["S1", "S2"]
        .iter()
        .map(|id| TypedSourceRef {
            kind: "run".into(),
            id: (*id).into(),
            content_digest: source(id).trace.source_digest,
        })
        .collect();
    let mut s = store.session().await.unwrap();
    let observation = json!({
        "id": set.id,
        "schema_version": "rsia.formal_principal_set_observation.v1",
        "namespace": NS,
        "host_digest": fingerprint(&host).unwrap(),
        "principals": set,
        "grader_pid": std::process::id(),
        "grader_uid": host.grader_uid,
        "grader_executable_digest": host.grader_code_digest,
        "grader_workspace": host.grader_workspace,
    });
    put_witnessed(
        &mut s,
        Role::Admin,
        ADMIN,
        "artifact",
        &set.id,
        &observation,
    )
    .await;
    witness(
        &mut s,
        Role::Evaluator,
        GRADER,
        "artifact",
        &set.id,
        &observation,
    )
    .await;
    let profile_selection = format!("formal-profile-{}", frozen.profile_id);
    for (kind, id, operation) in [
        ("artifact", host.id.as_str(), "bootstrap"),
        ("artifact", provider.id.as_str(), "register_provider"),
        ("artifact", meter.id.as_str(), "register_meter"),
        ("artifact", frozen.id.as_str(), "freeze_profile"),
        ("artifact", profile_selection.as_str(), "freeze_profile"),
        ("artifact", root.id.as_str(), "empty_root"),
        (
            "formal_parent",
            profile.parent_digest.as_str(),
            "empty_root",
        ),
    ] {
        let subject = stored_digest(&mut s, kind, id).await;
        principal_action(
            &mut s,
            &host,
            &set,
            Role::Admin,
            kind,
            id,
            subject,
            operation,
        )
        .await;
    }
    s.commit().await.unwrap();
    store.close().await;
    let ingress = IngressFx {
        _db_dir: db_dir,
        db: db.clone(),
        _workspace: workspace_dir,
        workspace: workspace.clone(),
        host: host.clone(),
        set: set.clone(),
    };
    {
        let binding_store = Store::open(&db).await.unwrap();
        binding_store
            .bind_root_stage_plan(
                &admin,
                &RootStagePlanBindRequest {
                    billing_scope: current.billing_scope.clone(),
                    expected_seq: 0,
                    plan: RootStageBudgetPlanV1::from_optimization_budget(
                        current.optimization_budget.clone(),
                    ),
                },
            )
            .await
            .unwrap();
        binding_store.close().await;
    }
    register_current_ingress(&ingress, &current).await;
    let store = Store::open(&db).await.unwrap();
    let grader = ctx(Role::Evaluator, GRADER);
    let worker = ctx(Role::Worker, PROPOSER);
    let ordered_clusters: Vec<_> = (0..ROTATING).map(|i| format!("cluster-{i}")).collect();
    let pair = FrozenCandidatePair::new(
        v1.digest().unwrap(),
        candidate_id.clone(),
        candidate_bundle.parent_digest.clone(),
        3,
    )
    .unwrap();
    let manifest = HoldoutManifest::issue_after_candidates_frozen(
        &pair,
        "family-e05",
        alpha.digest().unwrap(),
        SequentialMode::Disabled,
        "epoch-1",
        "slice-1",
        ordered_clusters.clone(),
        ordered_clusters
            .iter()
            .map(|id| d(&format!("source-{id}")))
            .collect(),
        "sampler-v1",
        d("oracle-version"),
        anchors.digest().unwrap(),
        control.grader_digest.clone(),
        env_digest(),
        d("private-seed"),
        4,
    )
    .unwrap();
    let rotating_inputs: Vec<_> = ordered_clusters
        .iter()
        .enumerate()
        .map(|(index, cluster)| ProtectedInputRef {
            target_id: format!("r{index}"),
            cluster_or_anchor_id: cluster.clone(),
            input_artifact_id: format!("input-r{index}"),
            input_digest: hash(task_input(&format!("r{index}")).as_bytes()),
        })
        .collect();
    let anchor_inputs = vec![ProtectedInputRef {
        target_id: "a0".into(),
        cluster_or_anchor_id: "anchor-1".into(),
        input_artifact_id: "input-a0".into(),
        input_digest: hash(task_input("a0").as_bytes()),
    }];
    let oracle_entries: Vec<_> = rotating_inputs
        .iter()
        .chain(anchor_inputs.iter())
        .map(|input| FrozenOracleEntry {
            target_id: input.target_id.clone(),
            expected_answer_json: json!("ok").to_string(),
        })
        .collect();
    let holdout = evo_engine::streaming_evaluator::ProtectedHoldoutRecordV2 {
        schema_version: evo_engine::streaming_evaluator::ProtectedHoldoutRecordV2::SCHEMA.into(),
        id: HOLDOUT_ID.into(),
        registration_id: CONTROL_ID.into(),
        frozen_configuration_digest: current.frozen_configuration().unwrap().digest().unwrap(),
        pair,
        manifest,
        candidate_bundle_digest: candidate_bundle.digest.clone(),
        baseline_bundle_digest: baseline_bundle.digest.clone(),
        rotating_inputs,
        anchor_inputs,
        oracle_payload_digest: fingerprint(&oracle_entries).unwrap(),
        oracle_entries,
    };
    IndependentEvaluationControl::register_current_holdout(&grader, &store, holdout.clone())
        .await
        .unwrap();
    store.close().await;
    let host_value = serde_json::to_value(&host).unwrap();
    let set_value = serde_json::to_value(&set).unwrap();
    let staged = operator_command(&db, &host_value, &set_value, "worker", WORKER_SECRET,
        json!({"operation":"stage","request":{"candidate_id":candidate_id,"bundle":candidate_bundle,
            "environment_digest":env_digest(),"proposer_actor":PROPOSER,"sources":refs,"revoke_watermark":watermark}}))
        .unwrap_or_else(|e| panic!("stage_current refused: {e}"));
    println!("PROBE staged through operator");
    let store = Store::open(&db).await.unwrap();
    let candidate: CurrentReleaseCandidateRecord = {
        let mut s = store.session().await.unwrap();
        s.need(&grader, "artifact", &candidate_id).await.unwrap()
    };
    let ticket = request_ticket(&store).await.unwrap();
    let tid = ticket.id.clone();
    {
        let mut s = store.session().await.unwrap();
        let r = s
            .object_row(&grader, "artifact", &storage_id(TICKET_KIND, tid.as_str()))
            .await
            .unwrap();
        println!(
            "PROBE ticket {} row={} expect {}",
            ticket.id,
            r.is_some(),
            storage_id(TICKET_KIND, tid.as_str())
        );
    }
    let targets: Vec<String> = (0..ROTATING)
        .map(|i| format!("r{i}"))
        .chain(["a0".to_string()])
        .collect();
    let mut executed = Vec::new();
    let mut captures = Vec::new();
    for (index, target) in targets.iter().enumerate() {
        let baseline_answer = if target == "a0" { "ok" } else { "wrong" };
        let ordinal = u32::try_from(index).unwrap() * 2;
        let (cr, cc) = execute(
            &store,
            &ticket,
            &provider_view!(&provider),
            &host.clone().into(),
            &candidate,
            target,
            ExecutionSide::Candidate,
            &json!({"answer":"ok"}).to_string(),
            ordinal,
            BILLING,
        )
        .await;
        let (br, bc) = execute(
            &store,
            &ticket,
            &provider_view!(&provider),
            &host.clone().into(),
            &candidate,
            target,
            ExecutionSide::Baseline,
            &json!({"answer":baseline_answer}).to_string(),
            ordinal + 1,
            BILLING,
        )
        .await;
        executed.push((target.clone(), cr, br));
        captures.extend([cc, bc]);
    }
    store.close().await;
    println!("PROBE executed {}", executed.len());
    for (index, (target, cr, br)) in executed.iter().enumerate() {
        let child = spawn_grader_command(
            &ingress,
            json!({"operation":"grade","database":db.to_str().unwrap(),"namespace":NS,
            "actor":GRADER,"receipt_id":format!("grade-{target}"),"ticket_id":tid.as_str(),"target_id":target,
            "candidate_execution_receipt_id":cr,"baseline_execution_receipt_id":br,
            "issued_at_unix_seconds":500 + i64::try_from(index).unwrap()}),
        );
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "grader {target}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    println!("PROBE graded");
    let store = Store::open(&db).await.unwrap();
    persist_captures(&store, &candidate, &captures).await;
    store
        .stop_dispatch_group(&admin, BILLING, tid.as_str(), "ag095_batch_closeout", 1_900)
        .await
        .unwrap();
    let mut s = store.session().await.unwrap();
    let seal = s
        .seal_root_budget(&admin, BILLING, "ag095_episode_seal", 2_000)
        .await
        .unwrap();
    s.commit().await.unwrap();
    assert!(seal.monetary_complete, "{:?}", seal.unresolved);
    let request = json!({"schema_version":"rsia.episode_resource_measurement_request.v1",
        "namespace":NS,"ticket_id":tid.as_str(),"episode_id":ATTEMPT,
        "billing_scope":BILLING,"root_budget_id":seal.root.root_budget_id,
        "root_snapshot_digest":seal.snapshot_digest,"host_registration_id":host.id,
        "call_count":seal.call_count,"dispatch_group_count":seal.dispatch_group_count,
        "stage_totals":seal.stage_totals});
    let request_digest = fingerprint(&request).unwrap();
    let response_utf8 = serde_json::to_string(&json!({
        "schema_version":"rsia.episode_resource_measurements.v1","id":"ag095-meter-reading",
        "request_digest":request_digest,"episode_id":ATTEMPT,
        "root_budget_id":seal.root.root_budget_id,"root_snapshot_digest":seal.snapshot_digest,
        "instrumentation_code_digest":meter.instrumentation_code_digest,
        "complete_episode_root":true,"cpu_nanoseconds":1,"storage_byte_seconds":2,
        "retained_history_bytes":3,"human_nanoseconds":4,"gray_release_nanoseconds":5}))
    .unwrap();
    let mut s = store.session().await.unwrap();
    let mut sources = Vec::new();
    for (dimension, unit, amount) in [
        ("cpu", "nanoseconds", 1),
        ("storage", "byte_seconds", 2),
        ("history", "bytes", 3),
        ("human", "nanoseconds", 4),
        ("gray_release", "nanoseconds", 5),
    ] {
        let id = format!("formal-meter-{tid}-{dimension}");
        let record = json!({"id":id,"schema_version":"rsia.trusted_resource_meter.v1",
            "episode_id":ATTEMPT,"ticket_id":tid.as_str(),"billing_scope":BILLING,
            "root_snapshot_digest":seal.snapshot_digest,"host_registration_id":host.id,
            "meter_registration_id":meter.id,"meter_registration_digest":fingerprint(&meter).unwrap(),
            "observed_pid":std::process::id(),"observed_uid":host.host_uid,
            "dimension":dimension,"unit":unit,"amount":amount,
            "response_utf8":response_utf8,"response_digest":hash(response_utf8.as_bytes()),
            "request_digest":request_digest});
        put_witnessed(&mut s, Role::Host, HOST, "artifact", &id, &record).await;
        for to in [meter.id.as_str(), host.id.as_str()] {
            s.put_edge(&host_ctx, "artifact", &id, "artifact", to)
                .await
                .unwrap();
        }
        sources.push(TypedContentRef {
            kind: "artifact".into(),
            id,
            schema_version: "rsia.trusted_resource_meter.v1".into(),
            content_digest: content_digest(&record).unwrap(),
        });
    }
    let cost = EpisodeCostRecord {
        id: format!("formal-cost-{tid}"),
        schema_version: "rsia.complete_episode_cost.v1".into(),
        ticket_id: tid.as_str().into(),
        profile_registration_id: frozen.id.clone(),
        measurements: CompleteEpisodeCostMeasurements {
            episode_id: ATTEMPT.into(),
            cpu_nanoseconds: Some(1),
            storage_byte_seconds: Some(2),
            retained_history_bytes: Some(3),
            human_nanoseconds: Some(4),
            gray_release_nanoseconds: Some(5),
            measurement_sources: sources.iter().map(|r| r.id.clone()).collect(),
        },
        measurement_sources: sources,
        observed_by: HOST.into(),
        observed_pid: std::process::id(),
        observed_uid: host.host_uid,
    };
    put_witnessed(&mut s, Role::Host, HOST, "artifact", &cost.id, &cost).await;
    for source in &cost.measurement_sources {
        s.put_edge(&host_ctx, "artifact", &cost.id, &source.kind, &source.id)
            .await
            .unwrap();
    }
    s.commit().await.unwrap();
    store.close().await;
    let store = Store::open(&db).await.unwrap();
    store.close().await;
    let child = spawn_grader_command(
        &ingress,
        json!({"operation":"finalize","database":db.to_str().unwrap(),"namespace":NS,"actor":GRADER,"ticket_id":tid}),
    );
    let out = child.wait_with_output().unwrap();
    println!(
        "PROBE finalize status={} out={} err={}",
        out.status,
        String::from_utf8_lossy(&out.stdout)
            .chars()
            .take(300)
            .collect::<String>(),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success());
    let store = Store::open(&db).await.unwrap();
    println!("PROBE finalized");
    {
        let out_dir = snapshot;
        store.close().await;
        for entry in std::fs::read_dir(db.parent().unwrap()).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_file() {
                std::fs::copy(entry.path(), out_dir.join(entry.file_name())).unwrap();
            }
        }
        std::fs::write(out_dir.join("meta.json"), serde_json::to_vec(&json!({"host":host,"set":set,"candidate":candidate.id,"ticket":tid,"bundle":candidate.bundle_digest})).unwrap()).unwrap();
    }
    Current {
        ingress,
        store_path: db,
        candidate,
        release_id: None,
        set,
        host,
    }
}

struct Current {
    ingress: IngressFx,
    store_path: PathBuf,
    candidate: CurrentReleaseCandidateRecord,
    release_id: Option<String>,
    set: RegisteredPrincipalSet,
    host: RegisteredFormalHost,
}
async fn prepare_in(order: TicketOrder) -> Fx {
    assert!(matches!(order, TicketOrder::StagedBeforeIssue));
    historical_fixture("P").await
}

fn copy_database(fx: &Fx) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    for entry in std::fs::read_dir(fx.db.parent().unwrap()).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            std::fs::copy(entry.path(), dir.path().join(entry.file_name())).unwrap();
        }
    }
    let db = dir.path().join(fx.db.file_name().unwrap());
    (dir, db)
}

async fn stored_receipt(store: &Store, receipt_id: &str) -> Value {
    let mut s = store.session().await.unwrap();
    let envelope: Value = s
        .need(
            &ctx(Role::Evaluator, GRADER),
            "artifact",
            &storage_id(GRADER_RECEIPT_KIND, receipt_id),
        )
        .await
        .unwrap();
    s.commit().await.unwrap();
    envelope["payload"].clone()
}

async fn edit_stored_receipt(
    db: &Path,
    receipt_id: &str,
    edit: impl FnOnce(&mut Map<String, Value>),
) {
    let store = Store::open(db).await.unwrap();
    let grader = ctx(Role::Evaluator, GRADER);
    let id = storage_id(GRADER_RECEIPT_KIND, receipt_id);
    let mut s = store.session().await.unwrap();
    let mut envelope: Value = s.need(&grader, "artifact", &id).await.unwrap();
    edit(envelope["payload"].as_object_mut().unwrap());
    s.put(&grader, "artifact", &id, GRADER, &envelope)
        .await
        .unwrap();
    s.commit().await.unwrap();
    store.close().await;
}

type ReceiptEdit = Box<dyn FnOnce(&mut Map<String, Value>)>;

async fn rebind_capture(db: &Path, target: &str, digest: String) {
    let store = Store::open(db).await.unwrap();
    let grader = ctx(Role::Evaluator, GRADER);
    let id = grade_capture_id(target);
    let mut s = store.session().await.unwrap();
    let mut capture: IndependentGradeCapture = s.need(&grader, "artifact", &id).await.unwrap();
    assert_ne!(capture.grader_receipt_digest, digest);
    capture.grader_receipt_digest = digest;
    put_witnessed(&mut s, Role::Evaluator, GRADER, "artifact", &id, &capture).await;
    s.commit().await.unwrap();
    store.close().await;
}

async fn assert_nothing_issued(db: &Path) {
    let store = Store::open(db).await.unwrap();
    let grader = ctx(Role::Evaluator, GRADER);
    let mut s = store.session().await.unwrap();
    assert!(
        s.get::<Value>(&grader, "artifact", &format!("formal-authority-{TICKET}"))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.get::<Value>(&grader, "artifact", &storage_id(FORMAL_KIND, TICKET))
            .await
            .unwrap()
            .is_none()
    );
    let envelope: Value = s
        .need(&grader, "artifact", &storage_id(TICKET_KIND, TICKET))
        .await
        .unwrap();
    let ticket: EvaluationTicketV2 = serde_json::from_value(envelope["payload"].clone()).unwrap();
    assert_eq!(ticket.lifecycle, TicketLifecycle::ReadyForFinal);
    s.commit().await.unwrap();
    store.close().await;
}

fn task_view(ticket: &EvaluationTicketV2, target_id: &str, side: ExecutionSide) -> BrokerTaskView {
    let target = ticket
        .targets
        .iter()
        .find(|target| target.target_id == target_id)
        .unwrap();
    let bundle_digest = match side {
        ExecutionSide::Candidate => ticket.candidate_bundle_digest.clone(),
        ExecutionSide::Baseline => ticket.baseline_bundle_digest.clone(),
    };
    let request_digest = fingerprint(&(
        "rsia.evaluation_execution_request.v1",
        &ticket.id,
        &target.target_id,
        &target.input_digest,
        side,
        &bundle_digest,
        &ticket.environment_digest,
        &ticket.manifest_digest,
    ))
    .unwrap();
    BrokerTaskView {
        ticket_id: ticket.id.clone(),
        target_id: target_id.into(),
        input_artifact_id: target.input_artifact_id.clone(),
        input_digest: target.input_digest.clone(),
        side,
        bundle_digest,
        environment_digest: ticket.environment_digest.clone(),
        request_digest,
    }
}

struct ProviderView {
    id: String,
    digest: String,
    provider_model: String,
    model_digest: String,
    currency: String,
    pricing_version: String,
}

async fn execute(
    store: &Store,
    ticket: &EvaluationTicketV2,
    provider: &ProviderView,
    host_registration: &evo_engine::formal_authority::LoadedRegisteredFormalHost,
    candidate: &CurrentReleaseCandidateRecord,
    target: &str,
    side: ExecutionSide,
    output: &str,
    ordinal: u32,
    billing: &str,
) -> (String, FormalProviderCaptureRecord) {
    let host = ctx(Role::Host, HOST);
    let tid = ticket.id.clone();
    let view = task_view(ticket, target, side);
    let request = prepare_formal_task(
        &host,
        store,
        view.clone(),
        MANDATORY.into(),
        task_input(target),
    )
    .await
    .unwrap();
    let now = 10 + i64::from(ordinal) * 5;
    let call_id = format!(
        "formal-call-{}",
        &hash(view.request_digest.as_bytes())[..32]
    );
    let call = store
        .reserve_budget_call_with_e05_ticket(
            &host,
            &BudgetCallReservation {
                billing_scope: billing.into(),
                call_id: call_id.clone(),
                dispatch_group_id: tid.as_str().into(),
                stage: BudgetStage::TaskExecution,
                actual_input_digest: view.request_digest.clone(),
                request_artifact: Some(
                    BudgetArtifact::from_serializable("rsia.formal_task_request.v1", &request)
                        .unwrap(),
                ),
                max_cost_micros: 100,
                lease_token: hash(format!("{NS}:{call_id}:{now}").as_bytes()),
                lease_until: now + 1_000,
                now,
            },
            &candidate
                .sources
                .iter()
                .map(|source| source.id.clone())
                .collect::<Vec<_>>(),
        )
        .await
        .unwrap();
    let fence = BudgetCallFence {
        billing_scope: billing.into(),
        call_id: call_id.clone(),
        actual_input_digest: view.request_digest.clone(),
        lease_token: call.lease_token.clone(),
        lease_epoch: call.lease_epoch,
        now,
    };
    let decision = IndependentEvaluationControl::start_execution(
        &host,
        store,
        StartExecutionRequest {
            ticket_id: tid.as_str().into(),
            target_id: target.into(),
            side,
            fence: fence.clone(),
        },
    )
    .await
    .unwrap();
    assert!(decision.new_dispatch);
    let dispatch_id = decision.call.dispatch_id.clone().unwrap();
    let mut messages = vec![json!({"role":"system","content":MANDATORY})];
    for instruction in &request.projection.instructions {
        messages.push(json!({"role":"system","content":instruction}));
    }
    messages.push(json!({"role":"user","content":request.task_input_utf8}));
    let provider_request_id = format!("ag095-provider-{ordinal}");
    let response = json!({"id":provider_request_id,"model":provider.provider_model,
        "choices":[{"message":{"content":output}}],
        "usage":{"prompt_tokens":7,"completion_tokens":3}});
    let response_utf8 = serde_json::to_string(&response).unwrap();
    let usage_record_id = format!(
        "usage-{}",
        &fingerprint(&(provider_request_id.as_str(), &response["usage"])).unwrap()[..32]
    );
    let capture = FormalProviderCaptureRecord {
        id: format!("formal-capture-{}", &hash(dispatch_id.as_bytes())[..32]),
        schema_version: "rsia.actual_formal_provider_capture.v1".into(),
        provider_registration_id: provider.id.clone(),
        provider_registration_digest: provider.digest.clone(),
        host_registration_id: host_registration.id.clone(),
        host_registration_digest: fingerprint(host_registration).unwrap(),
        host_principal: host_registration.host_principal.clone(),
        host_pid: std::process::id(),
        host_uid: host_registration.host_uid,
        host_code_digest: host_registration.code_digest.clone(),
        host_workspace: host_registration.host_workspace.clone(),
        dispatch_id: dispatch_id.clone(),
        request_digest: view.request_digest.clone(),
        application_digest: fingerprint(&messages).unwrap(),
        bundle_digest: view.bundle_digest.clone(),
        input_digest: view.input_digest.clone(),
        output_digest: hash(output.as_bytes()),
        provider_request_id: provider_request_id.clone(),
        usage_record_id: usage_record_id.clone(),
        provider_response_digest: hash(response_utf8.as_bytes()),
        provider_response_utf8: response_utf8,
        actual_model_digest: provider.model_digest.clone(),
        input_tokens: 7,
        output_tokens: 3,
        actual_cost_micros: 1,
        currency: provider.currency.clone(),
        pricing_version: provider.pricing_version.clone(),
    };
    let capture_digest = fingerprint(&capture).unwrap();
    let settled = store
        .settle_model_budget_call(
            &host,
            &BudgetCallFence {
                now: now + 1,
                ..fence.clone()
            },
            &UsageCharge {
                amount_micros: capture.actual_cost_micros,
                currency: capture.currency.clone(),
                pricing_version: capture.pricing_version.clone(),
                provider_request_id: provider_request_id.clone(),
                usage_record_id,
                output_digest: Some(capture.output_digest.clone()),
            },
            &ModelCallSettlementEvidence {
                provenance: BudgetExecutionProvenance::ExternalProvider,
                actual_model_digest: Some(capture.actual_model_digest.clone()),
                transport_artifact: BudgetArtifact::from_serializable(
                    "rsia.actual_formal_provider_capture.v1",
                    &capture,
                )
                .unwrap(),
                usable_response: Some(
                    BudgetArtifact::from_serializable(
                        "rsia.formal_provider_response.v1",
                        &json!({"schema_version":"rsia.formal_provider_response.v1",
                            "request_digest":view.request_digest,"output":output,
                            "capture_id":capture.id,"capture_digest":capture_digest}),
                    )
                    .unwrap(),
                ),
                blocked_response: BudgetArtifact::from_serializable(
                    "rsia.blocked_formal_provider_response.v1",
                    &json!({"schema_version":"rsia.blocked_formal_provider_response.v1",
                        "request_digest":view.request_digest,"output_digest":capture.output_digest,
                        "capture_id":capture.id,"capture_digest":capture_digest,
                        "reason":"formal_response_not_usable"}),
                )
                .unwrap(),
                forced_block_reason: None,
            },
        )
        .await
        .unwrap();
    assert!(settled.response_usable);
    store
        .close_budget_call_execution(
            &host,
            billing,
            &call_id,
            &dispatch_id,
            "formal_provider_capture_persisted",
            now + 2,
        )
        .await
        .unwrap();
    let receipt = IndependentEvaluationControl::record_execution_receipt(
        &host,
        store,
        ExecutionReceiptRequest {
            receipt_id: format!("formal-execution-{}", &hash(dispatch_id.as_bytes())[..32]),
            ticket_id: tid.as_str().into(),
            target_id: target.into(),
            side,
            request_digest: view.request_digest,
            output_artifact_id: format!("formal-output-{}", &hash(dispatch_id.as_bytes())[..32]),
            output_utf8: output.into(),
            budget_call_id: call_id,
            latency_micros: 100,
            issued_at_unix_seconds: now + 3,
        },
    )
    .await
    .unwrap();
    (receipt.receipt_id, capture)
}

async fn persist_captures(
    store: &Store,
    candidate: &CurrentReleaseCandidateRecord,
    captures: &[FormalProviderCaptureRecord],
) {
    let host = ctx(Role::Host, HOST);
    let mut s = store.session().await.unwrap();
    for capture in captures {
        put_witnessed(&mut s, Role::Host, HOST, "artifact", &capture.id, capture).await;
        for id in [
            candidate.id.as_str(),
            capture.provider_registration_id.as_str(),
            capture.host_registration_id.as_str(),
        ] {
            s.put_edge(&host, "artifact", &capture.id, "artifact", id)
                .await
                .unwrap();
        }
    }
    s.commit().await.unwrap();
}

const MARKER: &str = "QZMARK7F3A candidate skill body";

fn catalog(db: &Path) -> String {
    own_sqlite(
        db,
        r#"
import sqlite3,sys,json
con=sqlite3.connect('file:'+sys.argv[1]+'?mode=ro',uri=True)
result=[]
for (table,) in con.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").fetchall():
    quoted='"'+table.replace('"','""')+'"'
    columns=[row[1] for row in con.execute('PRAGMA table_info('+quoted+')')]
    rows=[]
    for row in con.execute('SELECT * FROM '+quoted):
        rows.append(json.dumps([[type(value).__name__,value.hex() if isinstance(value,bytes) else value] for value in row],sort_keys=True))
    result.append([table,columns,sorted(rows)])
print(json.dumps(result,sort_keys=True))
"#,
        &[],
    )
}

fn own_sqlite(db: &Path, script: &str, args: &[&str]) -> String {
    let output = Command::new("python3")
        .args(["-B", "-c", script])
        .arg(db)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

const ADMIN_SECRET: &str = "ag095-admin-private-fixture-credential-32b";
const WORKER_SECRET: &str = "ag095-worker-private-fixture-credential-32b";

fn env_snapshot() -> evo_core::contract::SystemSnapshotV3 {
    let source = evo_core::contract::ToolSourceV1 {
        schema_version: evo_core::contract::TOOL_SOURCE_SCHEMA.into(),
        domain: "mcp_protocol".into(),
        producer_id: "rmcp.ToolRouter.list_all".into(),
        producer_version: "rmcp-3.3.0".into(),
        definitions: serde_json::from_str(include_str!(
            "fixtures/ag168-actual-mcp-descriptors.json"
        ))
        .unwrap(),
    };
    evo_core::contract::SystemSnapshotV3 {
        schema_version: "rsia.system_snapshot.v3".into(),
        profile_id: "ag095-profile".into(),
        host_id: "reference-host".into(),
        host_version: "1.0.0".into(),
        model_id: "disabled".into(),
        tools: source.names().unwrap(),
        tool_source: source,
        mandatory_context_digest: d("mandatory"),
    }
}

fn env_digest() -> String {
    env_snapshot()
        .environment_digest(&HostCapabilities {
            available: Default::default(),
            granted: Default::default(),
        })
        .unwrap()
}

fn operator_command(
    db: &Path,
    host: &Value,
    set: &Value,
    role: &str,
    secret: &str,
    command: Value,
) -> Result<Value, String> {
    let workspace = PathBuf::from(host["grader_workspace"].as_str().unwrap());
    let socket_dir = tempfile::Builder::new()
        .prefix("cg-sock-")
        .tempdir_in(std::env::temp_dir())
        .unwrap();
    std::fs::set_permissions(socket_dir.path(), std::fs::Permissions::from_mode(0o710)).unwrap();
    let socket = std::fs::canonicalize(socket_dir.path())
        .unwrap()
        .join("authority.sock");
    let bin_dir = tempfile::Builder::new()
        .prefix("cg-bin-")
        .tempdir_in(std::env::temp_dir())
        .unwrap();
    std::fs::set_permissions(bin_dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let client = bin_dir.path().join("operator");
    std::fs::copy(env!("CARGO_BIN_EXE_formal_local_host"), &client).unwrap();
    std::fs::set_permissions(&client, std::fs::Permissions::from_mode(0o755)).unwrap();
    let run =
        |program: &Path, cwd: &Path, key: &str, value: &str, uid: Option<u32>, input: Value| {
            use std::os::unix::process::CommandExt;
            let mut cmd = Command::new(program);
            cmd.current_dir(cwd)
                .env_clear()
                .env(key, value)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            if let Some(uid) = uid {
                cmd.uid(uid).gid(0);
            }
            let mut child = cmd.spawn().unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(&serde_json::to_vec(&input).unwrap())
                .unwrap();
            child
        };
    let authority = run(
        Path::new(env!("CARGO_BIN_EXE_formal_local_host")),
        &workspace,
        GRADER_KEY,
        GRADER_SECRET,
        None,
        json!({"operation":"authority","database":db,"host":host,"principals":set,"socket":socket,"connections":1}),
    );
    let authority = await_authority_socket(authority, &socket);
    let uid = set[role]["uid"].as_u64().unwrap() as u32;
    let operator = run(
        &client,
        &std::env::temp_dir(),
        "CG_KEY",
        secret,
        Some(uid),
        json!({"operation":"operator","socket":socket,"expected_authority_uid":host["grader_uid"],"credential_environment_key":"CG_KEY","command":command}),
    );
    let response = operator.wait_with_output().unwrap();
    let serving = authority.wait_with_output().unwrap();
    assert!(
        serving.status.success(),
        "{}",
        String::from_utf8_lossy(&serving.stderr)
    );
    if response.status.success() {
        Ok(serde_json::from_slice(&response.stdout).unwrap())
    } else {
        Err(String::from_utf8_lossy(&response.stderr).trim().to_owned())
    }
}

fn restore(snapshot: &Path) -> (tempfile::TempDir, PathBuf, Value) {
    let meta: Value =
        serde_json::from_slice(&std::fs::read(snapshot.join("meta.json")).unwrap()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    for entry in std::fs::read_dir(snapshot).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("ag095.sqlite3") {
            std::fs::copy(entry.path(), dir.path().join(&name)).unwrap();
            std::fs::set_permissions(
                dir.path().join(&name),
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
        }
    }
    let workspace = PathBuf::from(meta["host"]["grader_workspace"].as_str().unwrap());
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::set_permissions(&workspace, std::fs::Permissions::from_mode(0o700)).unwrap();
    let db = std::fs::canonicalize(dir.path())
        .unwrap()
        .join("ag095.sqlite3");
    (dir, db, meta)
}

fn op(db: &Path, meta: &Value, role: &str, command: Value) -> Result<Value, String> {
    let secret = if role == "worker" {
        WORKER_SECRET
    } else {
        ADMIN_SECRET
    };
    let shown = command["operation"].as_str().unwrap().to_owned();
    let result = operator_command(db, &meta["host"], &meta["set"], role, secret, command);
    match &result {
        Ok(v) => println!(
            "OP {shown} -> {}",
            v.to_string().chars().take(160).collect::<String>()
        ),
        Err(e) => println!("OP {shown} -> refused {e}"),
    }
    result
}

async fn register_surface(store: &Store) {
    use evo_core::contract::{
        HostSurfaceClassificationV2, HostSurfaceRegistrationV2, ReviewedHostSourceEnvelopeV1,
        SurfaceCoverage,
    };
    let source = ReviewedHostSourceEnvelopeV1 {
        schema_version: "rsia.host_source_envelope.v1".into(),
        source_kind: "reviewed_fixture".into(),
        source_schema: "rsia.host_reviewed_declarations.v1".into(),
        extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
        original_utf8: concat!(
            "{\"schema_version\":\"rsia.host_reviewed_declarations.v1\",",
            "\"host\":\"reference-host\",\"host_version\":\"1.0.0\",\"declarations\":[",
            "{\"name\":\"model\",\"value_type\":\"string\",\"enum_values\":[],",
            "\"default\":{\"kind\":\"none\"}}]}"
        )
        .into(),
    };
    let registration = HostSurfaceRegistrationV2 {
        adapter_version: "1.0.0".into(),
        classifications: vec![HostSurfaceClassificationV2 {
            name: "model".into(),
            coverage: SurfaceCoverage::RuntimeOwned,
            mapped_field: None,
            consumer: None,
            reason: "model identity remains host-owned in this ToolOnly fixture".into(),
            renamed_from: None,
            test_ref: None,
            capability: None,
        }],
        retired: vec![],
    };
    ReleaseStore::register_host_surface_from_source(
        &ctx(Role::Admin, ADMIN),
        store,
        "reference-surface",
        source,
        registration,
        None,
    )
    .await
    .unwrap();
}

async fn try_prepare(db: &Path, key: &str) -> String {
    use evo_core::contract::CapabilityLevel;
    let store = Store::open(db).await.unwrap();
    let service =
        evo_engine::service::HostService::new(store.clone(), ctx(Role::Host, "gateway-host"))
            .unwrap();
    let config = evo_engine::service::CompleteHostPrepareConfig {
        profile_id: "ag095-profile".into(),
        system_snapshot: env_snapshot(),
        host_surface_id: "reference-surface".into(),
        host_capabilities: HostCapabilities {
            available: Default::default(),
            granted: Default::default(),
        },
        evolution_enabled: true,
        capability_level: CapabilityLevel::ToolOnly,
    };
    let request = evo_core::Prepare {
        request_key: key.into(),
        goal: "cleanup probe goal".into(),
        capabilities: vec![],
    };
    let out = match service
        .prepare_complete(&ctx(Role::Agent, "agent-a"), request, &config)
        .await
    {
        Ok(p) => format!(
            "Ok skills={} contains_candidate_body={} limitations={:?}",
            p.skills.len(),
            p.skills.iter().any(|s| s.content.contains(MARKER)),
            p.limitations
        ),
        Err(e) => format!("Err {e:?}"),
    };
    drop(service);
    store.close().await;
    format!("prepare[{key}] -> {out}")
}

async fn binding_diff(db: &Path, meta: &Value, label: &str) {
    let store = Store::open(db).await.unwrap();
    let mut s = store.session().await.unwrap();
    let id = format!("formal-bundle-{}", meta["bundle"].as_str().unwrap());
    let grader = ctx(Role::Evaluator, GRADER);
    let record: Value = s.need(&grader, "artifact", &id).await.unwrap();
    let input: CompilerInputRequest = serde_json::from_value(record["input"].clone()).unwrap();
    match Box::pin(resolve_current_compiler_inputs(
        &mut s,
        &ctx(Role::Admin, ADMIN),
        &input,
    ))
    .await
    {
        Err(e) => println!("binding[{label}] resolve -> Err {e:?}"),
        Ok(now) => {
            let now = serde_json::to_value(now.binding()).unwrap();
            let old = &record["binding"];
            if &now == old {
                println!("binding[{label}] identical");
            } else {
                for (key, value) in old.as_object().unwrap() {
                    if now.get(key) != Some(value) {
                        let a = value.to_string();
                        let b = now.get(key).map(|v| v.to_string()).unwrap_or_default();
                        println!(
                            "binding[{label}] field {key} differs: stored_len={} now_len={}",
                            a.len(),
                            b.len()
                        );
                        if let (Some(x), Some(y)) =
                            (value["nodes"].as_array(), now[key]["nodes"].as_array())
                        {
                            for n in y.iter().filter(|n| !x.contains(n)).take(6) {
                                println!("   only-now {n}");
                            }
                            for n in x.iter().filter(|n| !y.contains(n)).take(6) {
                                println!("   only-stored {n}");
                            }
                        }
                    }
                }
            }
        }
    }
    drop(s);
    store.close().await;
}

fn field_diff(db: &Path) -> String {
    let script = r#"
import json, sqlite3, sys
c = sqlite3.connect(sys.argv[1])
def walk(a, b, path):
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b)): walk(a.get(k), b.get(k), path + '.' + k)
    elif a != b:
        print(path, 'stored=', json.dumps(a)[:80], 'now=', json.dumps(b)[:80])
print(c.execute("select group_concat(id||' epoch='||json_extract(body,'$.epoch')||' active='||coalesce(json_extract(body,'$.active_release_id'),'null')) from objects where kind='pointer'").fetchone()[0] or 'no pointer row')
"#;
    let out = Command::new("python3")
        .args(["-B", "-I", "-c", script])
        .arg(db)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

async fn binding_leaves(db: &Path, meta: &Value, label: &str) {
    fn walk(a: &Value, b: &Value, path: String) {
        match (a, b) {
            (Value::Object(x), Value::Object(y)) => {
                let keys: BTreeSet<_> = x.keys().chain(y.keys()).collect();
                for k in keys {
                    walk(
                        x.get(k).unwrap_or(&Value::Null),
                        y.get(k).unwrap_or(&Value::Null),
                        format!("{path}.{k}"),
                    );
                }
            }
            _ if a != b => println!("    differs {path}: stored={a} now={b}"),
            _ => {}
        }
    }
    let store = Store::open(db).await.unwrap();
    let mut s = store.session().await.unwrap();
    let id = format!("formal-bundle-{}", meta["bundle"].as_str().unwrap());
    let record: Value = s
        .need(&ctx(Role::Evaluator, GRADER), "artifact", &id)
        .await
        .unwrap();
    let input: CompilerInputRequest = serde_json::from_value(record["input"].clone()).unwrap();
    let now = Box::pin(resolve_current_compiler_inputs(
        &mut s,
        &ctx(Role::Admin, ADMIN),
        &input,
    ))
    .await
    .unwrap();
    println!("binding[{label}] stored vs resolved now:");
    walk(
        &record["binding"],
        &serde_json::to_value(now.binding()).unwrap(),
        "binding".into(),
    );
    drop(s);
    store.close().await;
}

#[tokio::test]
async fn activated_first_release_prepare() {
    let snapshot = tempfile::tempdir().unwrap();
    prepare_current(TicketOrder::StagedBeforeIssue, snapshot.path()).await;
    let (_dir, db, meta) = restore(snapshot.path());
    let store = Store::open(&db).await.unwrap();
    register_surface(&store).await;
    store.close().await;

    let report = |v: Result<Value, String>| v.unwrap()["value"].clone();
    let release = report(op(
        &db,
        &meta,
        "administrator",
        json!({"operation":"approve","candidate_id":meta["candidate"],"report_id":meta["ticket"]}),
    ));
    let id = release["id"].as_str().unwrap().to_owned();
    println!("after approve : {}", field_diff(&db));
    println!("after approve : {}", try_prepare(&db, "approved").await);
    binding_leaves(&db, &meta, "approved").await;

    report(op(
        &db,
        &meta,
        "administrator",
        json!({"operation":"canary","release_id":id}),
    ));
    println!("after canary  : {}", field_diff(&db));
    println!("after canary  : {}", try_prepare(&db, "canary").await);

    report(op(
        &db,
        &meta,
        "administrator",
        json!({"operation":"activate","release_id":id,"expected_pointer_epoch":0}),
    ));
    println!("after activate: {}", field_diff(&db));
    binding_leaves(&db, &meta, "activated").await;
    let delivered = try_prepare(&db, "activated").await;
    println!("after activate: {delivered}");
    assert!(
        delivered.contains("contains_candidate_body=true"),
        "the activated release is not delivered: {delivered}"
    );
}

// ---- Complete host chain (rsia.registered_formal_host.v2 + complete profile). ----
// Every registration goes through the operator socket; nothing is written by hand.

fn v2_snapshot() -> evo_core::contract::SystemSnapshotV3 {
    evo_core::contract::SystemSnapshotV3 {
        schema_version: "rsia.system_snapshot.v3".into(),
        profile_id: "ag095-profile".into(),
        host_id: "reference-host".into(),
        host_version: "1.0.0".into(),
        model_id: "fixture-model".into(),
        tools: vec![],
        tool_source: evo_core::model_protocol::registered_chat_wire_v1_tool_source(),
        mandatory_context_digest: hash(MANDATORY.as_bytes()),
    }
}

fn v2_env_digest() -> String {
    v2_snapshot()
        .environment_digest(&HostCapabilities {
            available: Default::default(),
            granted: Default::default(),
        })
        .unwrap()
}

fn op2(
    db: &Path,
    host: &Value,
    set: &Value,
    role: &str,
    secret: &str,
    command: &FormalOperatorCommand,
) -> Value {
    let command = serde_json::to_value(command).unwrap();
    let name = command["operation"].as_str().unwrap().to_owned();
    let out = operator_command(db, host, set, role, secret, command)
        .unwrap_or_else(|e| panic!("STEP {name} refused: {e}"));
    println!("STEP {name} ok");
    out
}

/// `formal_local_host execute` as the registered host OS user in its workspace.
fn execute_as_host(client: &Path, workspace: &Path, uid: u32, command: &Value) -> String {
    use std::os::unix::process::CommandExt;
    let mut cmd = Command::new(client);
    cmd.current_dir(workspace)
        .env_clear()
        .env(PROVIDER_KEY, HOST_SECRET)
        .uid(uid)
        .gid(uid)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(command).unwrap())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    format!(
        "status={:?} stdout={} stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).trim(),
        String::from_utf8_lossy(&out.stderr).trim()
    )
}

const PROVIDER_KEY: &str = "RSIA_AG095_PROVIDER_CREDENTIAL";
const HOST_SECRET: &str = "ag095-host-private-fixture-credential-32-bytes";

#[tokio::test]
async fn complete_host_chain() {
    use evo_engine::formal_authority::{
        FrozenCompilerProfileV2, LoadedFrozenCompilerProfile, RegisteredFormalHostV2,
    };
    let db_dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(db_dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let db = db_dir.path().join("ag095.sqlite3");
    let workspace_dir = tempfile::tempdir().unwrap();
    let workspace = std::fs::canonicalize(workspace_dir.path()).unwrap();
    std::fs::set_permissions(&workspace, std::fs::Permissions::from_mode(0o700)).unwrap();
    let grader_uid = std::fs::metadata(&workspace).unwrap().uid();
    let (host_uid, admin_uid, worker_uid) = (10_001_u32, 10_002_u32, 10_003_u32);
    let host_dir = tempfile::tempdir().unwrap();
    let host_workspace = std::fs::canonicalize(host_dir.path()).unwrap();
    std::fs::set_permissions(&host_workspace, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::os::unix::fs::chown(&host_workspace, Some(host_uid), Some(host_uid)).unwrap();
    let binary = std::fs::read(env!("CARGO_BIN_EXE_formal_local_host")).unwrap();
    let code = hash(&binary);
    let base = trusted_compiler_inputs::inputs(
        NS,
        "ag095-profile",
        SkillSnapshot::empty(),
        Strategy::default(),
        HostCapabilities {
            available: Default::default(),
            granted: Default::default(),
        },
        &v2_env_digest(),
    );
    let mut set = RegisteredPrincipalSet {
        id: String::new(),
        schema_version: PRINCIPALS_SCHEMA.into(),
        namespace: NS.into(),
        host_registration_id: String::new(),
        version: 1,
        host: principal(host_uid, HOST, HOST_SECRET),
        grader: principal(grader_uid, GRADER, GRADER_SECRET),
        administrator: principal(admin_uid, ADMIN, ADMIN_SECRET),
        worker: principal(worker_uid, PROPOSER, WORKER_SECRET),
    };
    let mut value = serde_json::to_value(&base.host).unwrap();
    value["schema_version"] = json!("rsia.registered_formal_host.v2");
    value["snapshot"] = serde_json::to_value(v2_snapshot()).unwrap();
    let mut host: RegisteredFormalHostV2 = serde_json::from_value(value).unwrap();
    host.host_id = "reference-host".into();
    host.host_version = "1.0.0".into();
    host.host_uid = host_uid;
    host.grader_uid = grader_uid;
    host.administrator_uid = admin_uid;
    host.code_digest = code.clone();
    host.grader_code_digest = code.clone();
    host.host_workspace = host_workspace.to_str().unwrap().into();
    host.grader_workspace = workspace.to_str().unwrap().into();
    host.grader_credential_environment_key = GRADER_KEY.into();
    host.host_principal = set.host.principal.clone();
    host.grader_principal = set.grader.principal.clone();
    host.administrator_principal = set.administrator.principal.clone();
    host.worker_principal = set.worker.principal.clone();
    host.authorized_by = ADMIN.into();
    host.credential_binding_digest = set.credential_binding_digest_v2().unwrap();
    host.id = host.recompute_id().unwrap();
    set.id = format!("formal-principals-{}", host.id);
    set.host_registration_id = host.id.clone();
    set.validate_complete_host(&host).unwrap();

    let mut provider = base.provider.clone();
    provider.host_registration_id = host.id.clone();
    provider.credential_principal = host.host_principal.clone();
    provider.credential_environment_key = PROVIDER_KEY.into();
    provider.transport_code_digest = code.clone();
    provider.pricing_version = "pricing-v1".into();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    provider.endpoint = format!(
        "https://127.0.0.1:{}/v1/chat/completions",
        listener.local_addr().unwrap().port()
    );
    let meter = RegisteredResourceInstrumentation {
        id: "ag095-meter".into(),
        schema_version: METER_SCHEMA.into(),
        namespace: NS.into(),
        host_registration_id: host.id.clone(),
        endpoint: "https://meter.fixture.invalid/v1/episodes".into(),
        credential_environment_key: "RSIA_AG095_UNUSED_METER_CREDENTIAL".into(),
        credential_principal: d("ag095-meter-credential"),
        instrumentation_code_digest: d("ag095-meter-code"),
        authorized_by: ADMIN.into(),
    };
    let old = &base.frozen;
    let mut frozen = FrozenCompilerProfileV2 {
        id: String::new(),
        schema_version: "rsia.frozen_compiler_profile.v2".into(),
        namespace: old.namespace.clone(),
        profile_id: old.profile_id.clone(),
        version: old.version,
        host_registration_id: host.id.clone(),
        provider_registration_id: provider.id.clone(),
        resource_instrumentation_id: Some(meter.id.clone()),
        system_snapshot: v2_snapshot(),
        capabilities: old.capabilities.clone(),
        environment_digest: v2_env_digest(),
        baseline_skill: old.baseline_skill.clone(),
        baseline_strategy: old.baseline_strategy.clone(),
        dependencies: old.dependencies.clone(),
        purpose: old.purpose,
        application_order: old.application_order.clone(),
        authorized_by: ADMIN.into(),
    };
    frozen.id = frozen.recompute_id().unwrap();
    let baseline_digest = LoadedFrozenCompilerProfile::from(frozen.clone())
        .baseline_digest()
        .unwrap();
    let mut root = base.root.clone();
    root.profile_registration_id = frozen.id.clone();
    root.profile_digest = fingerprint(&frozen).unwrap();
    root.host_registration_id = host.id.clone();
    let profile = Profile {
        id: frozen.profile_id.clone(),
        evolution_enabled: true,
        parent_digest: root.digest().unwrap(),
        baseline_digest,
    };
    let host_value = serde_json::to_value(&host).unwrap();
    let set_value = serde_json::to_value(&set).unwrap();
    let admin_op = |command: FormalOperatorCommand| {
        op2(&db, &host_value, &set_value, "administrator", ADMIN_SECRET, &command)
    };
    admin_op(FormalOperatorCommand::Bootstrap);
    let mut source_view: Option<ProviderView> = None;
    // AG095_PROVIDER=source registers the source-bound provider instead.
    if std::env::var("AG095_PROVIDER").as_deref() == Ok("source") {
        let mut parameters = serde_json::to_value(&provider).unwrap();
        parameters["schema_version"] = json!("rsia.registered_external_provider.v2");
        parameters["service_category"] = json!("model");
        parameters["protocol_id"] = json!("chat_completions_nonstream_v1");
        parameters["sampling_profile"] = json!("temperature_zero_v1");
        parameters["sampling_digest"] = json!(evo_core::model_protocol::sampling_digest_v1(
            evo_core::model_protocol::ModelProtocolId::ChatCompletionsNonstreamV1,
            evo_core::model_protocol::SamplingProfileId::TemperatureZeroV1,
        )
        .unwrap());
        parameters["request_timeout_seconds"] = json!(5);
        let parameters: evo_engine::formal_authority::RegisteredExternalProviderV2 =
            serde_json::from_value(parameters).unwrap();
        let source = evo_engine::formal_authority::RegisteredExternalProviderV3::from_configuration(
            parameters,
        )
        .unwrap();
        println!("STATE provider={}", source.schema_version);
        source_view = Some(provider_view!(&source));
        admin_op(FormalOperatorCommand::RegisterProviderSource {
            provider: Box::new(source),
        });
    } else {
        println!("STATE provider={}", provider.schema_version);
        admin_op(FormalOperatorCommand::RegisterProvider { provider: Box::new(provider.clone()) });
    }
    admin_op(FormalOperatorCommand::RegisterMeter { meter: Box::new(meter.clone()) });
    admin_op(FormalOperatorCommand::FreezeProfileComplete { profile: Box::new(frozen.clone()) });
    admin_op(FormalOperatorCommand::EmptyRoot { root: Box::new(root.clone()) });
    let store = Store::open(&db).await.unwrap();
    let admin = ctx(Role::Admin, ADMIN);
    store
        .authorize_root_budget(
            &admin,
            &RootBudgetAuthorization {
                root_budget_id: "root-ag095".into(),
                billing_scope: BILLING.into(),
                allowed_namespaces: vec![NS.into()],
                currency: "USD".into(),
                pricing_version: "pricing-v1".into(),
                payment_subject: "fixture-only".into(),
                authorization_receipt_digest: d("admin-budget-receipt"),
                per_call_cap_micros: 100,
                total_limit_micros: 1_000,
                created_at: 1,
            },
        )
        .await
        .unwrap();
    let candidate_id = d("ag095-candidate");
    let host_ctx = ctx(Role::Host, HOST);
    for id in ["S1", "S2"] {
        let authority = source(id);
        store_trace_authority(&store, &host_ctx, &authority)
            .await
            .unwrap();
    }
    let mut s = store.session().await.unwrap();
    s.bump_watermark(&host_ctx, &d("ag095-initial-watermark"))
        .await
        .unwrap();
    s.commit().await.unwrap();

    let mut v1 = ExperimentPlan::first_low_risk("formal-e05", 60).unwrap();
    v1.n_planned = ROTATING as usize;
    v1.profile = ProfileKind::QualityGain;
    v1.monetary_budget = money("0.001");
    v1.frozen = true;
    v1.frozen_at = Some(1);
    v1.validate().unwrap();
    let alpha = ResearchFamilyAlphaPlan::new(
        "family-e05",
        "0.05",
        vec![
            AlphaAllocation {
                claim_id: "fixed-gain".into(),
                attempt_id: ATTEMPT.into(),
                kind: FormalClaimKind::FixedSampleGain,
                alpha: "0.04".into(),
            },
            AlphaAllocation {
                claim_id: "early-reject".into(),
                attempt_id: ATTEMPT.into(),
                kind: FormalClaimKind::SequentialReject,
                alpha: "0.01".into(),
            },
        ],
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
    let mut budget = OptimizationBudgetPlan::unfunded(BILLING, "fixture-only", "USD").unwrap();
    budget.root_total = money("0.001");
    budget.admin_authorization_receipt_digest = Some(d("admin-budget-receipt"));
    for stage in &mut budget.stages {
        stage.per_call_limit.pricing_version = "pricing-v1".into();
        stage.experiment_total.pricing_version = "pricing-v1".into();
    }
    budget.validate().unwrap();
    let comparison = OptimizerComparisonContract::new(
        optimizer(FixedOptimizerArm::CSimple, "simple"),
        optimizer(FixedOptimizerArm::CSkillopt, "skillopt"),
        FixedOptimizerArm::CSkillopt,
    )
    .unwrap();
    let formal_plan = FormalExperimentPlanV41::new(
        &v1,
        d("preregistration"),
        &alpha,
        &comparison,
        &budget,
        anchors.digest().unwrap(),
        d("sampling"),
        d("common-mean"),
        FormalStatisticalUnit::IndependentTaskCluster,
        ROTATING,
    )
    .unwrap();
    let grader_spec = FixedGraderSpec {
        schema_version: FixedGraderSpec::SCHEMA.into(),
        version: "exact-json-v1".into(),
        method: FixedGraderMethod::ExactJsonAnswerV1,
    };
    let control = RegisteredEvaluationControl {
        schema_version: match TicketOrder::StagedBeforeIssue {
            TicketOrder::RequestedBeforeStage(schema) => schema,
            TicketOrder::StagedBeforeIssue => RegisteredEvaluationControl::SCHEMA,
        }
        .into(),
        id: CONTROL_ID.into(),
        v1_plan_snapshot: v1.clone(),
        formal_plan,
        alpha_plan: alpha.clone(),
        optimizer_comparison: comparison,
        optimization_budget: budget,
        early_stop_plan: None,
        anchor_matrix: anchors.clone(),
        attempt_id: ATTEMPT.into(),
        fixed_sample_claim_id: "fixed-gain".into(),
        billing_scope: BILLING.into(),
        executor_actor: HOST.into(),
        evaluator_actor: GRADER.into(),
        proposer_actor: PROPOSER.into(),
        approver_actor: ADMIN.into(),
        oracle_digest: d("oracle-version"),
        grader_digest: fingerprint(&grader_spec).unwrap(),
        fixed_grader: grader_spec,
        evidence_scope: EvaluationEvidenceScope::RegisteredExternalHost,
        created_at_unix_seconds: 2,
    };
    control.validate().unwrap();
    let current = current_ingress_control(&control);
    let grader = ctx(Role::Evaluator, GRADER);
    let worker = ctx(Role::Worker, PROPOSER);
    let candidate_id = d("ag095-candidate");
    let mut s = store.session().await.unwrap();
    let watermark = s.watermark(&host_ctx).await.unwrap().unwrap().0 as u64;
    let request = CompilerInputRequest {
        profile: profile.clone(),
        search_parent: root.skill.clone(),
        baseline: frozen.baseline_skill.clone(),
        search_parent_strategy: root.strategy.clone(),
        expected_parent_strategy_digest: Some(fingerprint(&root.strategy).unwrap()),
        baseline_strategy: frozen.baseline_strategy.clone(),
        capabilities: frozen.capabilities.clone(),
        environment_digest: v2_env_digest(),
        purpose: Purpose::Development,
        revoke_watermark: watermark,
    };
    let verified = Box::pin(resolve_current_compiler_inputs(&mut s, &worker, &request))
        .await
        .unwrap();
    let candidate_bundle = verified
        .compile(
            &SkillPatch {
                content: PatchOp::Set {
                    value: MARKER.into(),
                },
                ..Default::default()
            },
            &ImproverPatch::default(),
        )
        .unwrap();
    let baseline_bundle = verified
        .compile(
            &SkillPatch {
                content: PatchOp::ResetToBaseline,
                applicability: PatchOp::ResetToBaseline,
                counterexample: PatchOp::ResetToBaseline,
                required_capabilities: PatchOp::ResetToBaseline,
                dependencies: PatchOp::ResetToBaseline,
            },
            &ImproverPatch {
                instruction: PatchOp::ResetToBaseline,
                max_candidates: PatchOp::ResetToBaseline,
                max_rounds: PatchOp::ResetToBaseline,
            },
        )
        .unwrap();
    s.commit().await.unwrap();
    let refs: Vec<_> = ["S1", "S2"]
        .iter()
        .map(|id| TypedSourceRef {
            kind: "run".into(),
            id: (*id).into(),
            content_digest: source(id).trace.source_digest,
        })
        .collect();
    store.close().await;
    {
        let binding_store = Store::open(&db).await.unwrap();
        binding_store
            .bind_root_stage_plan(
                &admin,
                &RootStagePlanBindRequest {
                    billing_scope: current.billing_scope.clone(),
                    expected_seq: 0,
                    plan: RootStageBudgetPlanV1::from_optimization_budget(
                        current.optimization_budget.clone(),
                    ),
                },
            )
            .await
            .unwrap();
        binding_store.close().await;
    }
    op2(&db, &host_value, &set_value, "grader", GRADER_SECRET,
        &FormalOperatorCommand::RegisterControlCurrent { control: Box::new(current.clone()) });
    let store = Store::open(&db).await.unwrap();
    let grader = ctx(Role::Evaluator, GRADER);
    let worker = ctx(Role::Worker, PROPOSER);
    let ordered_clusters: Vec<_> = (0..ROTATING).map(|i| format!("cluster-{i}")).collect();
    let pair = FrozenCandidatePair::new(
        v1.digest().unwrap(),
        candidate_id.clone(),
        candidate_bundle.parent_digest.clone(),
        3,
    )
    .unwrap();
    let manifest = HoldoutManifest::issue_after_candidates_frozen(
        &pair,
        "family-e05",
        alpha.digest().unwrap(),
        SequentialMode::Disabled,
        "epoch-1",
        "slice-1",
        ordered_clusters.clone(),
        ordered_clusters
            .iter()
            .map(|id| d(&format!("source-{id}")))
            .collect(),
        "sampler-v1",
        d("oracle-version"),
        anchors.digest().unwrap(),
        control.grader_digest.clone(),
        v2_env_digest(),
        d("private-seed"),
        4,
    )
    .unwrap();
    let rotating_inputs: Vec<_> = ordered_clusters
        .iter()
        .enumerate()
        .map(|(index, cluster)| ProtectedInputRef {
            target_id: format!("r{index}"),
            cluster_or_anchor_id: cluster.clone(),
            input_artifact_id: format!("input-r{index}"),
            input_digest: hash(task_input(&format!("r{index}")).as_bytes()),
        })
        .collect();
    let anchor_inputs = vec![ProtectedInputRef {
        target_id: "a0".into(),
        cluster_or_anchor_id: "anchor-1".into(),
        input_artifact_id: "input-a0".into(),
        input_digest: hash(task_input("a0").as_bytes()),
    }];
    let oracle_entries: Vec<_> = rotating_inputs
        .iter()
        .chain(anchor_inputs.iter())
        .map(|input| FrozenOracleEntry {
            target_id: input.target_id.clone(),
            expected_answer_json: json!("ok").to_string(),
        })
        .collect();
    let holdout = evo_engine::streaming_evaluator::ProtectedHoldoutRecordV2 {
        schema_version: evo_engine::streaming_evaluator::ProtectedHoldoutRecordV2::SCHEMA.into(),
        id: HOLDOUT_ID.into(),
        registration_id: CONTROL_ID.into(),
        frozen_configuration_digest: current.frozen_configuration().unwrap().digest().unwrap(),
        pair,
        manifest,
        candidate_bundle_digest: candidate_bundle.digest.clone(),
        baseline_bundle_digest: baseline_bundle.digest.clone(),
        rotating_inputs,
        anchor_inputs,
        oracle_payload_digest: fingerprint(&oracle_entries).unwrap(),
        oracle_entries,
    };
    IndependentEvaluationControl::register_current_holdout(&grader, &store, holdout.clone())
        .await
        .unwrap();
    store.close().await;
    let staged = operator_command(&db, &host_value, &set_value, "worker", WORKER_SECRET,
        json!({"operation":"stage","request":{"candidate_id":candidate_id,"bundle":candidate_bundle,
            "environment_digest":v2_env_digest(),"proposer_actor":PROPOSER,"sources":refs,"revoke_watermark":watermark}}))
        .unwrap_or_else(|e| panic!("stage_current refused: {e}"));
    println!("PROBE staged through operator");
    let store = Store::open(&db).await.unwrap();
    let candidate: CurrentReleaseCandidateRecord = {
        let mut s = store.session().await.unwrap();
        s.need(&grader, "artifact", &candidate_id).await.unwrap()
    };
    let phase = std::env::var("AG095_PHASE").ok();
    if let Some(phase) = &phase {
        store.close().await;
        save_control(&format!("{phase}-staged"), &db,
            &json!({"host":host,"set":set,"candidate":candidate.id,"ticket":TICKET,"bundle":candidate.bundle_digest}), &[]);
    }
    let store = Store::open(&db).await.unwrap();
    let ticket = request_ticket(&store).await.unwrap();
    if let Some(phase) = &phase {
        store.close().await;
        save_control(&format!("{phase}-ticket"), &db,
            &json!({"host":host,"set":set,"candidate":candidate.id,"ticket":ticket.id,"bundle":candidate.bundle_digest}), &[]);
    }
    let store = Store::open(&db).await.unwrap();
    let tid = ticket.id.clone();
    {
        let mut s = store.session().await.unwrap();
        let r = s
            .object_row(&grader, "artifact", &storage_id(TICKET_KIND, tid.as_str()))
            .await
            .unwrap();
        println!(
            "PROBE ticket {} row={} expect {}",
            ticket.id,
            r.is_some(),
            storage_id(TICKET_KIND, tid.as_str())
        );
    }
    store.close().await;
    let store = Store::open(&db).await.unwrap();
    let stored: Value = {
        let mut s = store.session().await.unwrap();
        s.need(&grader, "artifact", &format!("formal-bundle-{}", candidate.bundle_digest))
            .await
            .unwrap()
    };
    println!("STEP compiled record schema_version={}", stored["schema_version"]);
    assert_eq!(stored["schema_version"], "rsia.authenticated_bundle.v3");
    println!("STEP ticket ok id={}", tid.as_str());
    let view = task_view(&ticket, "r0", ExecutionSide::Candidate);
    store.close().await;

    let bin_dir = tempfile::Builder::new().prefix("cg-exec-").tempdir().unwrap();
    std::fs::set_permissions(bin_dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let client = bin_dir.path().join("host");
    std::fs::copy(env!("CARGO_BIN_EXE_formal_local_host"), &client).unwrap();
    std::fs::set_permissions(&client, std::fs::Permissions::from_mode(0o755)).unwrap();
    let command = |database: &Path| {
        json!({"operation":"execute","database":database,"namespace":NS,"actor":HOST,
            "provider_registration_id":provider.id,"task":view,"mandatory_context":MANDATORY,
            "task_input_utf8":task_input("r0"),"billing_scope":BILLING,"currency":"USD",
            "pricing_version":"pricing-v1","max_cost_micros":100,"lease_seconds":600})
    };
    let meta = std::fs::metadata(db.parent().unwrap()).unwrap();
    println!(
        "STATE database directory uid={} mode={:o}; host uid={host_uid} grader uid={grader_uid}",
        meta.uid(),
        meta.permissions().mode() & 0o7777
    );
    let first = execute_as_host(&client, &host_workspace, host_uid, &command(&db));
    println!("STEP execute (the authority's database) -> {first}");
    println!("STEP execute reached the provider socket: {}", listener.accept().is_ok());

    // Diagnosis only, on a throwaway copy owned by the host user; the chain
    // above is not continued from it.
    let copy_dir = tempfile::tempdir().unwrap();
    for entry in std::fs::read_dir(db.parent().unwrap()).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            let to = copy_dir.path().join(entry.file_name());
            std::fs::copy(entry.path(), &to).unwrap();
            std::fs::set_permissions(&to, std::fs::Permissions::from_mode(0o600)).unwrap();
            std::os::unix::fs::chown(&to, Some(host_uid), Some(host_uid)).unwrap();
        }
    }
    std::fs::set_permissions(copy_dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    std::os::unix::fs::chown(copy_dir.path(), Some(host_uid), Some(host_uid)).unwrap();
    let copy = std::fs::canonicalize(copy_dir.path()).unwrap().join("ag095.sqlite3");
    let second = execute_as_host(&client, &host_workspace, host_uid, &command(&copy));
    println!("DIAGNOSIS execute (host-owned copy) -> {second}");
    println!("DIAGNOSIS reached the provider socket: {}", listener.accept().is_ok());

    let from_source = source_view.is_some();
    let view_of_provider = source_view.unwrap_or_else(|| provider_view!(&provider));
    println!("IMITATED begin: provider executions and captures, resource-meter records, episode cost");
    let loaded_host: evo_engine::formal_authority::LoadedRegisteredFormalHost = host.clone().into();
    let provider = provider.clone();
    let meter = meter.clone();
    let host_ctx = ctx(Role::Host, HOST);
    let admin = ctx(Role::Admin, ADMIN);
    let store = Store::open(&db).await.unwrap();
    let targets: Vec<String> = (0..ROTATING)
        .map(|i| format!("r{i}"))
        .chain(["a0".to_string()])
        .collect();
    let mut executed = Vec::new();
    let mut captures = Vec::new();
    for (index, target) in targets.iter().enumerate() {
        let baseline_answer = if target == "a0" { "ok" } else { "wrong" };
        let ordinal = u32::try_from(index).unwrap() * 2;
        let (cr, cc) = execute(
            &store,
            &ticket,
            &view_of_provider,
            &loaded_host,
            &candidate,
            target,
            ExecutionSide::Candidate,
            &json!({"answer":"ok"}).to_string(),
            ordinal,
            BILLING,
        )
        .await;
        let (br, bc) = execute(
            &store,
            &ticket,
            &view_of_provider,
            &loaded_host,
            &candidate,
            target,
            ExecutionSide::Baseline,
            &json!({"answer":baseline_answer}).to_string(),
            ordinal + 1,
            BILLING,
        )
        .await;
        executed.push((target.clone(), cr, br));
        captures.extend([cc, bc]);
    }
    store.close().await;
    println!("PROBE executed {}", executed.len());
    for (index, (target, cr, br)) in executed.iter().enumerate() {
        let child = grader_child(
            &workspace,
            json!({"operation":"grade","database":db.to_str().unwrap(),"namespace":NS,
            "actor":GRADER,"receipt_id":format!("grade-{target}"),"ticket_id":tid.as_str(),"target_id":target,
            "candidate_execution_receipt_id":cr,"baseline_execution_receipt_id":br,
            "issued_at_unix_seconds":500 + i64::try_from(index).unwrap()}),
        );
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "grader {target}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    println!("PROBE graded");
    let store = Store::open(&db).await.unwrap();
    persist_captures(&store, &candidate, &captures).await;
    store
        .stop_dispatch_group(&admin, BILLING, tid.as_str(), "ag095_batch_closeout", 1_900)
        .await
        .unwrap();
    let mut s = store.session().await.unwrap();
    let seal = s
        .seal_root_budget(&admin, BILLING, "ag095_episode_seal", 2_000)
        .await
        .unwrap();
    s.commit().await.unwrap();
    assert!(seal.monetary_complete, "{:?}", seal.unresolved);
    let request = json!({"schema_version":"rsia.episode_resource_measurement_request.v1",
        "namespace":NS,"ticket_id":tid.as_str(),"episode_id":ATTEMPT,
        "billing_scope":BILLING,"root_budget_id":seal.root.root_budget_id,
        "root_snapshot_digest":seal.snapshot_digest,"host_registration_id":host.id,
        "call_count":seal.call_count,"dispatch_group_count":seal.dispatch_group_count,
        "stage_totals":seal.stage_totals});
    let request_digest = fingerprint(&request).unwrap();
    let response_utf8 = serde_json::to_string(&json!({
        "schema_version":"rsia.episode_resource_measurements.v1","id":"ag095-meter-reading",
        "request_digest":request_digest,"episode_id":ATTEMPT,
        "root_budget_id":seal.root.root_budget_id,"root_snapshot_digest":seal.snapshot_digest,
        "instrumentation_code_digest":meter.instrumentation_code_digest,
        "complete_episode_root":true,"cpu_nanoseconds":1,"storage_byte_seconds":2,
        "retained_history_bytes":3,"human_nanoseconds":4,"gray_release_nanoseconds":5}))
    .unwrap();
    let mut s = store.session().await.unwrap();
    let mut sources = Vec::new();
    for (dimension, unit, amount) in [
        ("cpu", "nanoseconds", 1),
        ("storage", "byte_seconds", 2),
        ("history", "bytes", 3),
        ("human", "nanoseconds", 4),
        ("gray_release", "nanoseconds", 5),
    ] {
        let id = format!("formal-meter-{tid}-{dimension}");
        let record = json!({"id":id,"schema_version":"rsia.trusted_resource_meter.v1",
            "episode_id":ATTEMPT,"ticket_id":tid.as_str(),"billing_scope":BILLING,
            "root_snapshot_digest":seal.snapshot_digest,"host_registration_id":host.id,
            "meter_registration_id":meter.id,"meter_registration_digest":fingerprint(&meter).unwrap(),
            "observed_pid":std::process::id(),"observed_uid":host.host_uid,
            "dimension":dimension,"unit":unit,"amount":amount,
            "response_utf8":response_utf8,"response_digest":hash(response_utf8.as_bytes()),
            "request_digest":request_digest});
        put_witnessed(&mut s, Role::Host, HOST, "artifact", &id, &record).await;
        for to in [meter.id.as_str(), host.id.as_str()] {
            s.put_edge(&host_ctx, "artifact", &id, "artifact", to)
                .await
                .unwrap();
        }
        sources.push(TypedContentRef {
            kind: "artifact".into(),
            id,
            schema_version: "rsia.trusted_resource_meter.v1".into(),
            content_digest: content_digest(&record).unwrap(),
        });
    }
    let cost = EpisodeCostRecord {
        id: format!("formal-cost-{tid}"),
        schema_version: "rsia.complete_episode_cost.v1".into(),
        ticket_id: tid.as_str().into(),
        profile_registration_id: frozen.id.clone(),
        measurements: CompleteEpisodeCostMeasurements {
            episode_id: ATTEMPT.into(),
            cpu_nanoseconds: Some(1),
            storage_byte_seconds: Some(2),
            retained_history_bytes: Some(3),
            human_nanoseconds: Some(4),
            gray_release_nanoseconds: Some(5),
            measurement_sources: sources.iter().map(|r| r.id.clone()).collect(),
        },
        measurement_sources: sources,
        observed_by: HOST.into(),
        observed_pid: std::process::id(),
        observed_uid: host.host_uid,
    };
    put_witnessed(&mut s, Role::Host, HOST, "artifact", &cost.id, &cost).await;
    for source in &cost.measurement_sources {
        s.put_edge(&host_ctx, "artifact", &cost.id, &source.kind, &source.id)
            .await
            .unwrap();
    }
    s.commit().await.unwrap();
    store.close().await;
    let store = Store::open(&db).await.unwrap();
    store.close().await;
    println!("IMITATED end");
    let out = grader_child(&workspace, json!({"operation":"finalize","database":db.to_str().unwrap(),"namespace":NS,"actor":GRADER,"ticket_id":tid}))
        .wait_with_output()
        .unwrap();
    println!("STEP finalize (binary, grader) status={:?} stderr={}", out.status.code(), String::from_utf8_lossy(&out.stderr).trim());
    assert!(out.status.success());

    let meta = json!({"host":host,"set":set,"candidate":candidate.id,"ticket":tid,"bundle":candidate.bundle_digest});
    let store = Store::open(&db).await.unwrap();
    register_surface(&store).await;
    store.close().await;
    let admin_value = |command: Value| op(&db, &meta, "administrator", command).unwrap()["value"].clone();
    let release = admin_value(json!({"operation":"approve","candidate_id":meta["candidate"],"report_id":meta["ticket"]}));
    let id = release["id"].as_str().unwrap().to_owned();
    println!("STEP approve ok release={id}");
    admin_value(json!({"operation":"canary","release_id":id}));
    println!("STEP canary ok");
    admin_value(json!({"operation":"activate","release_id":id,"expected_pointer_epoch":0}));
    println!("STEP activate ok");

    // Snapshot right after activation, for the read without the change.
    let snapshot = PathBuf::from(std::env::var("AG095_SNAPSHOT").unwrap());
    std::fs::create_dir_all(&snapshot).unwrap();
    for entry in std::fs::read_dir(db.parent().unwrap()).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            std::fs::copy(entry.path(), snapshot.join(entry.file_name())).unwrap();
        }
    }
    std::fs::write(snapshot.join("meta.json"), serde_json::to_vec(&meta).unwrap()).unwrap();

    let run_applied = prepare_and_record(&db, &meta, "activated").await.unwrap();
    if let Some(phase) = &phase {
        save_control(&format!("{phase}-activated"), &db, &meta, &[("R1", run_applied.clone())]);
        return;
    }
    if from_source {
        save_control("a-source-db", &db, &meta, &[("R1", run_applied.clone())]);
        return;
    }
    let none = HostCapabilities { available: Default::default(), granted: Default::default() };
    let (result, run_unapplied) = v2_prepare(&db, "r1-unapplied", v2_snapshot(), none).await;
    println!("STEP [activated] second R1 run (no applied request yet) -> {result}");
    let run_unapplied = run_unapplied.unwrap();
    closure_subset(&db, &meta).await;
    let mut other_model = v2_snapshot();
    other_model.model_id = "other-model".into();
    let none = HostCapabilities { available: Default::default(), granted: Default::default() };
    println!("STEP prepare different model -> {}", v2_prepare(&db, "other-model", other_model, none).await.0);
    let one: BTreeSet<String> = ["net.fetch".to_string()].into_iter().collect();
    let some = HostCapabilities { available: one.clone(), granted: one };
    println!("STEP prepare different capabilities -> {}", v2_prepare(&db, "other-caps", v2_snapshot(), some).await.0);

    // ---- Second candidate, same empty root, its own preregistration. ----
    println!("STEP [second] begin: new family, attempt, billing scope, root budget, holdout clusters");
    let (r1_id, r1_bundle) = (id.clone(), meta["bundle"].clone());
    let store = Store::open(&db).await.unwrap();
    store
        .authorize_root_budget(
            &admin,
            &RootBudgetAuthorization {
                root_budget_id: "root-ag095-2".into(),
                billing_scope: BILLING2.into(),
                allowed_namespaces: vec![NS.into()],
                currency: "USD".into(),
                pricing_version: "pricing-v1".into(),
                payment_subject: "fixture-only".into(),
                authorization_receipt_digest: d("admin-budget-receipt"),
                per_call_cap_micros: 100,
                total_limit_micros: 1_000,
                created_at: 1,
            },
        )
        .await
        .unwrap();
    let mut v1 = ExperimentPlan::first_low_risk("formal-e05", 60).unwrap();
    v1.n_planned = ROTATING as usize;
    v1.profile = ProfileKind::QualityGain;
    v1.monetary_budget = money("0.001");
    v1.frozen = true;
    v1.frozen_at = Some(1);
    v1.validate().unwrap();
    let alpha = ResearchFamilyAlphaPlan::new(
        "family-e05-2",
        "0.05",
        vec![
            AlphaAllocation {
                claim_id: "fixed-gain".into(),
                attempt_id: ATTEMPT2.into(),
                kind: FormalClaimKind::FixedSampleGain,
                alpha: "0.04".into(),
            },
            AlphaAllocation {
                claim_id: "early-reject".into(),
                attempt_id: ATTEMPT2.into(),
                kind: FormalClaimKind::SequentialReject,
                alpha: "0.01".into(),
            },
        ],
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
    let mut budget = OptimizationBudgetPlan::unfunded(BILLING2, "fixture-only", "USD").unwrap();
    budget.root_total = money("0.001");
    budget.admin_authorization_receipt_digest = Some(d("admin-budget-receipt"));
    for stage in &mut budget.stages {
        stage.per_call_limit.pricing_version = "pricing-v1".into();
        stage.experiment_total.pricing_version = "pricing-v1".into();
    }
    budget.validate().unwrap();
    let comparison = OptimizerComparisonContract::new(
        FixedOptimizerSpec { root_budget_scope_id: BILLING2.into(), ..optimizer(FixedOptimizerArm::CSimple, "simple") },
        FixedOptimizerSpec { root_budget_scope_id: BILLING2.into(), ..optimizer(FixedOptimizerArm::CSkillopt, "skillopt") },
        FixedOptimizerArm::CSkillopt,
    )
    .unwrap();
    let formal_plan = FormalExperimentPlanV41::new(
        &v1,
        d("preregistration-2"),
        &alpha,
        &comparison,
        &budget,
        anchors.digest().unwrap(),
        d("sampling"),
        d("common-mean"),
        FormalStatisticalUnit::IndependentTaskCluster,
        ROTATING,
    )
    .unwrap();
    let grader_spec = FixedGraderSpec {
        schema_version: FixedGraderSpec::SCHEMA.into(),
        version: "exact-json-v1".into(),
        method: FixedGraderMethod::ExactJsonAnswerV1,
    };
    let control = RegisteredEvaluationControl {
        schema_version: match TicketOrder::StagedBeforeIssue {
            TicketOrder::RequestedBeforeStage(schema) => schema,
            TicketOrder::StagedBeforeIssue => RegisteredEvaluationControl::SCHEMA,
        }
        .into(),
        id: CONTROL2.into(),
        v1_plan_snapshot: v1.clone(),
        formal_plan,
        alpha_plan: alpha.clone(),
        optimizer_comparison: comparison,
        optimization_budget: budget,
        early_stop_plan: None,
        anchor_matrix: anchors.clone(),
        attempt_id: ATTEMPT2.into(),
        fixed_sample_claim_id: "fixed-gain".into(),
        billing_scope: BILLING2.into(),
        executor_actor: HOST.into(),
        evaluator_actor: GRADER.into(),
        proposer_actor: PROPOSER.into(),
        approver_actor: ADMIN.into(),
        oracle_digest: d("oracle-version"),
        grader_digest: fingerprint(&grader_spec).unwrap(),
        fixed_grader: grader_spec,
        evidence_scope: EvaluationEvidenceScope::RegisteredExternalHost,
        created_at_unix_seconds: 2,
    };
    control.validate().unwrap();
    let current = current_ingress_control(&control);
    let grader = ctx(Role::Evaluator, GRADER);
    let worker = ctx(Role::Worker, PROPOSER);
    let candidate_id = d("ag095-candidate-2");
    let mut s = store.session().await.unwrap();
    let watermark = s.watermark(&host_ctx).await.unwrap().unwrap().0 as u64;
    let request = CompilerInputRequest {
        profile: profile.clone(),
        search_parent: root.skill.clone(),
        baseline: frozen.baseline_skill.clone(),
        search_parent_strategy: root.strategy.clone(),
        expected_parent_strategy_digest: Some(fingerprint(&root.strategy).unwrap()),
        baseline_strategy: frozen.baseline_strategy.clone(),
        capabilities: frozen.capabilities.clone(),
        environment_digest: v2_env_digest(),
        purpose: Purpose::Development,
        revoke_watermark: watermark,
    };
    let verified = Box::pin(resolve_current_compiler_inputs(&mut s, &worker, &request))
        .await
        .unwrap();
    let candidate_bundle = verified
        .compile(
            &SkillPatch {
                content: PatchOp::Set {
                    value: MARKER2.into(),
                },
                ..Default::default()
            },
            &ImproverPatch::default(),
        )
        .unwrap();
    let baseline_bundle = verified
        .compile(
            &SkillPatch {
                content: PatchOp::ResetToBaseline,
                applicability: PatchOp::ResetToBaseline,
                counterexample: PatchOp::ResetToBaseline,
                required_capabilities: PatchOp::ResetToBaseline,
                dependencies: PatchOp::ResetToBaseline,
            },
            &ImproverPatch {
                instruction: PatchOp::ResetToBaseline,
                max_candidates: PatchOp::ResetToBaseline,
                max_rounds: PatchOp::ResetToBaseline,
            },
        )
        .unwrap();
    s.commit().await.unwrap();
    let refs: Vec<_> = ["S1", "S2"]
        .iter()
        .map(|id| TypedSourceRef {
            kind: "run".into(),
            id: (*id).into(),
            content_digest: source(id).trace.source_digest,
        })
        .collect();
    store.close().await;
    {
        let binding_store = Store::open(&db).await.unwrap();
        binding_store
            .bind_root_stage_plan(
                &admin,
                &RootStagePlanBindRequest {
                    billing_scope: current.billing_scope.clone(),
                    expected_seq: 0,
                    plan: RootStageBudgetPlanV1::from_optimization_budget(
                        current.optimization_budget.clone(),
                    ),
                },
            )
            .await
            .unwrap();
        binding_store.close().await;
    }
    op2(&db, &host_value, &set_value, "grader", GRADER_SECRET,
        &FormalOperatorCommand::RegisterControlCurrent { control: Box::new(current.clone()) });
    let store = Store::open(&db).await.unwrap();
    let grader = ctx(Role::Evaluator, GRADER);
    let worker = ctx(Role::Worker, PROPOSER);
    let ordered_clusters: Vec<_> = (0..ROTATING).map(|i| format!("cluster2-{i}")).collect();
    let pair = FrozenCandidatePair::new(
        v1.digest().unwrap(),
        candidate_id.clone(),
        candidate_bundle.parent_digest.clone(),
        3,
    )
    .unwrap();
    let manifest = HoldoutManifest::issue_after_candidates_frozen(
        &pair,
        "family-e05-2",
        alpha.digest().unwrap(),
        SequentialMode::Disabled,
        "epoch-2",
        "slice-2",
        ordered_clusters.clone(),
        ordered_clusters
            .iter()
            .map(|id| d(&format!("source-{id}")))
            .collect(),
        "sampler-v1",
        d("oracle-version"),
        anchors.digest().unwrap(),
        control.grader_digest.clone(),
        v2_env_digest(),
        d("private-seed-2"),
        4,
    )
    .unwrap();
    let rotating_inputs: Vec<_> = ordered_clusters
        .iter()
        .enumerate()
        .map(|(index, cluster)| ProtectedInputRef {
            target_id: format!("s{index}"),
            cluster_or_anchor_id: cluster.clone(),
            input_artifact_id: format!("input-s{index}"),
            input_digest: hash(task_input(&format!("s{index}")).as_bytes()),
        })
        .collect();
    let anchor_inputs = vec![ProtectedInputRef {
        target_id: "a0".into(),
        cluster_or_anchor_id: "anchor-1".into(),
        input_artifact_id: "input-a0".into(),
        input_digest: hash(task_input("a0").as_bytes()),
    }];
    let oracle_entries: Vec<_> = rotating_inputs
        .iter()
        .chain(anchor_inputs.iter())
        .map(|input| FrozenOracleEntry {
            target_id: input.target_id.clone(),
            expected_answer_json: json!("ok").to_string(),
        })
        .collect();
    let holdout = evo_engine::streaming_evaluator::ProtectedHoldoutRecordV2 {
        schema_version: evo_engine::streaming_evaluator::ProtectedHoldoutRecordV2::SCHEMA.into(),
        id: HOLDOUT2.into(),
        registration_id: CONTROL2.into(),
        frozen_configuration_digest: current.frozen_configuration().unwrap().digest().unwrap(),
        pair,
        manifest,
        candidate_bundle_digest: candidate_bundle.digest.clone(),
        baseline_bundle_digest: baseline_bundle.digest.clone(),
        rotating_inputs,
        anchor_inputs,
        oracle_payload_digest: fingerprint(&oracle_entries).unwrap(),
        oracle_entries,
    };
    IndependentEvaluationControl::register_current_holdout(&grader, &store, holdout.clone())
        .await
        .unwrap();
    store.close().await;
    let staged = operator_command(&db, &host_value, &set_value, "worker", WORKER_SECRET,
        json!({"operation":"stage","request":{"candidate_id":candidate_id,"bundle":candidate_bundle,
            "environment_digest":v2_env_digest(),"proposer_actor":PROPOSER,"sources":refs,"revoke_watermark":watermark}}))
        .unwrap_or_else(|e| panic!("stage_current refused: {e}"));
    println!("PROBE [second] staged through operator");
    let store = Store::open(&db).await.unwrap();
    let candidate: CurrentReleaseCandidateRecord = {
        let mut s = store.session().await.unwrap();
        s.need(&grader, "artifact", &candidate_id).await.unwrap()
    };
    let ticket = IndependentEvaluationControl::issue_ticket(&ctx(Role::Evaluator, GRADER), &store, IssueTicketRequest { ticket_id: "ticket-ag095-2".into(), registration_id: CONTROL2.into(), holdout_id: HOLDOUT2.into(), issued_at_unix_seconds: 6 }).await.unwrap_or_else(|e| panic!("STEP second issue_ticket refused: {e:?}"));
    let tid = ticket.id.clone();
    {
        let mut s = store.session().await.unwrap();
        let r = s
            .object_row(&grader, "artifact", &storage_id(TICKET_KIND, tid.as_str()))
            .await
            .unwrap();
        println!(
            "PROBE ticket {} row={} expect {}",
            ticket.id,
            r.is_some(),
            storage_id(TICKET_KIND, tid.as_str())
        );
    }
    store.close().await;
    let store = Store::open(&db).await.unwrap();
    let stored: Value = {
        let mut s = store.session().await.unwrap();
        s.need(&grader, "artifact", &format!("formal-bundle-{}", candidate.bundle_digest))
            .await
            .unwrap()
    };
    println!("STEP [second] compiled record schema_version={}", stored["schema_version"]);
    assert_eq!(stored["schema_version"], "rsia.authenticated_bundle.v3");
    println!("STEP [second] ticket ok id={}", tid.as_str());
    let view = task_view(&ticket, "s0", ExecutionSide::Candidate);
    store.close().await;

    println!("IMITATED [second] begin: provider executions and captures, resource-meter records, episode cost");
    let loaded_host: evo_engine::formal_authority::LoadedRegisteredFormalHost = host.clone().into();
    let host_ctx = ctx(Role::Host, HOST);
    let admin = ctx(Role::Admin, ADMIN);
    let store = Store::open(&db).await.unwrap();
    let targets: Vec<String> = (0..ROTATING)
        .map(|i| format!("s{i}"))
        .chain(["a0".to_string()])
        .collect();
    let mut executed = Vec::new();
    let mut captures = Vec::new();
    for (index, target) in targets.iter().enumerate() {
        let baseline_answer = if target == "a0" { "ok" } else { "wrong" };
        let ordinal = 100 + u32::try_from(index).unwrap() * 2;
        let (cr, cc) = execute(
            &store,
            &ticket,
            &view_of_provider,
            &loaded_host,
            &candidate,
            target,
            ExecutionSide::Candidate,
            &json!({"answer":"ok"}).to_string(),
            ordinal,
            BILLING2,
        )
        .await;
        let (br, bc) = execute(
            &store,
            &ticket,
            &view_of_provider,
            &loaded_host,
            &candidate,
            target,
            ExecutionSide::Baseline,
            &json!({"answer":baseline_answer}).to_string(),
            ordinal + 1,
            BILLING2,
        )
        .await;
        executed.push((target.clone(), cr, br));
        captures.extend([cc, bc]);
    }
    store.close().await;
    println!("PROBE [second] executed {}", executed.len());
    for (index, (target, cr, br)) in executed.iter().enumerate() {
        let child = grader_child(
            &workspace,
            json!({"operation":"grade","database":db.to_str().unwrap(),"namespace":NS,
            "actor":GRADER,"receipt_id":format!("grade2-{target}"),"ticket_id":tid.as_str(),"target_id":target,
            "candidate_execution_receipt_id":cr,"baseline_execution_receipt_id":br,
            "issued_at_unix_seconds":1_500 + i64::try_from(index).unwrap()}),
        );
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "grader {target}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    println!("PROBE [second] graded");
    let store = Store::open(&db).await.unwrap();
    persist_captures(&store, &candidate, &captures).await;
    store
        .stop_dispatch_group(&admin, BILLING2, tid.as_str(), "ag095_batch_closeout", 2_900)
        .await
        .unwrap();
    let mut s = store.session().await.unwrap();
    let seal = s
        .seal_root_budget(&admin, BILLING2, "ag095_episode_seal", 3_000)
        .await
        .unwrap();
    s.commit().await.unwrap();
    assert!(seal.monetary_complete, "{:?}", seal.unresolved);
    let request = json!({"schema_version":"rsia.episode_resource_measurement_request.v1",
        "namespace":NS,"ticket_id":tid.as_str(),"episode_id":ATTEMPT2,
        "billing_scope":BILLING2,"root_budget_id":seal.root.root_budget_id,
        "root_snapshot_digest":seal.snapshot_digest,"host_registration_id":host.id,
        "call_count":seal.call_count,"dispatch_group_count":seal.dispatch_group_count,
        "stage_totals":seal.stage_totals});
    let request_digest = fingerprint(&request).unwrap();
    let response_utf8 = serde_json::to_string(&json!({
        "schema_version":"rsia.episode_resource_measurements.v1","id":"ag095-meter-reading",
        "request_digest":request_digest,"episode_id":ATTEMPT2,
        "root_budget_id":seal.root.root_budget_id,"root_snapshot_digest":seal.snapshot_digest,
        "instrumentation_code_digest":meter.instrumentation_code_digest,
        "complete_episode_root":true,"cpu_nanoseconds":1,"storage_byte_seconds":2,
        "retained_history_bytes":3,"human_nanoseconds":4,"gray_release_nanoseconds":5}))
    .unwrap();
    let mut s = store.session().await.unwrap();
    let mut sources = Vec::new();
    for (dimension, unit, amount) in [
        ("cpu", "nanoseconds", 1),
        ("storage", "byte_seconds", 2),
        ("history", "bytes", 3),
        ("human", "nanoseconds", 4),
        ("gray_release", "nanoseconds", 5),
    ] {
        let id = format!("formal-meter-{tid}-{dimension}");
        let record = json!({"id":id,"schema_version":"rsia.trusted_resource_meter.v1",
            "episode_id":ATTEMPT2,"ticket_id":tid.as_str(),"billing_scope":BILLING2,
            "root_snapshot_digest":seal.snapshot_digest,"host_registration_id":host.id,
            "meter_registration_id":meter.id,"meter_registration_digest":fingerprint(&meter).unwrap(),
            "observed_pid":std::process::id(),"observed_uid":host.host_uid,
            "dimension":dimension,"unit":unit,"amount":amount,
            "response_utf8":response_utf8,"response_digest":hash(response_utf8.as_bytes()),
            "request_digest":request_digest});
        put_witnessed(&mut s, Role::Host, HOST, "artifact", &id, &record).await;
        for to in [meter.id.as_str(), host.id.as_str()] {
            s.put_edge(&host_ctx, "artifact", &id, "artifact", to)
                .await
                .unwrap();
        }
        sources.push(TypedContentRef {
            kind: "artifact".into(),
            id,
            schema_version: "rsia.trusted_resource_meter.v1".into(),
            content_digest: content_digest(&record).unwrap(),
        });
    }
    let cost = EpisodeCostRecord {
        id: format!("formal-cost-{tid}"),
        schema_version: "rsia.complete_episode_cost.v1".into(),
        ticket_id: tid.as_str().into(),
        profile_registration_id: frozen.id.clone(),
        measurements: CompleteEpisodeCostMeasurements {
            episode_id: ATTEMPT2.into(),
            cpu_nanoseconds: Some(1),
            storage_byte_seconds: Some(2),
            retained_history_bytes: Some(3),
            human_nanoseconds: Some(4),
            gray_release_nanoseconds: Some(5),
            measurement_sources: sources.iter().map(|r| r.id.clone()).collect(),
        },
        measurement_sources: sources,
        observed_by: HOST.into(),
        observed_pid: std::process::id(),
        observed_uid: host.host_uid,
    };
    put_witnessed(&mut s, Role::Host, HOST, "artifact", &cost.id, &cost).await;
    for source in &cost.measurement_sources {
        s.put_edge(&host_ctx, "artifact", &cost.id, &source.kind, &source.id)
            .await
            .unwrap();
    }
    s.commit().await.unwrap();
    store.close().await;
    let store = Store::open(&db).await.unwrap();
    store.close().await;
    println!("IMITATED [second] end");
    let out = grader_child(&workspace, json!({"operation":"finalize","database":db.to_str().unwrap(),"namespace":NS,"actor":GRADER,"ticket_id":tid}))
        .wait_with_output()
        .unwrap();
    println!("STEP [second] finalize (binary, grader) status={:?} stderr={}", out.status.code(), String::from_utf8_lossy(&out.stderr).trim());
    assert!(out.status.success());

    let meta2 = json!({"host":host,"set":set,"candidate":candidate.id,"ticket":tid,"bundle":candidate.bundle_digest});
    let admin_value = |command: Value| {
        op(&db, &meta2, "administrator", command)
            .unwrap_or_else(|e| panic!("STEP [second] refused: {e}"))["value"]
            .clone()
    };
    let release = admin_value(json!({"operation":"approve","candidate_id":meta2["candidate"],"report_id":meta2["ticket"]}));
    let r2_id = release["id"].as_str().unwrap().to_owned();
    println!("STEP [second] approve ok release={r2_id}");
    admin_value(json!({"operation":"canary","release_id":r2_id}));
    println!("STEP [second] canary ok");
    let epoch = pointer_epoch(&db).await;
    admin_value(json!({"operation":"activate","release_id":r2_id,"expected_pointer_epoch":epoch}));
    println!("STEP [second] activate ok (expected_pointer_epoch={epoch}); releases R1={r1_id} R2={r2_id}");
    let runs = [("R1 applied", run_applied.clone()), ("R1 unapplied", run_unapplied.clone())];
    save_control("v3-second-after-r2", &db, &meta2, &runs);

    let none = || HostCapabilities { available: Default::default(), granted: Default::default() };
    let (result, run_r2) = v2_prepare(&db, "after-r2", v2_snapshot(), none()).await;
    println!("STEP [R2 active] public prepare -> {result}");
    let run_r2 = run_r2.unwrap();
    read_run(&db, "R2 active", "R1 applied", &run_applied, &r1_id, &r1_bundle).await;
    read_run(&db, "R2 active", "R1 unapplied", &run_unapplied, &r1_id, &r1_bundle).await;
    read_run(&db, "R2 active", "R2", &run_r2, &r2_id, &meta2["bundle"]).await;
    apply(&db, "R2 active", "R1 unapplied", &run_unapplied).await;
    apply(&db, "R2 active", "R1 applied (second time)", &run_applied).await;

    let epoch = pointer_epoch(&db).await;
    admin_value(json!({"operation":"rollback","profile_id":"ag095-profile","target_release_id":r1_id,
        "expected_pointer_epoch":epoch,"environment_digest":v2_env_digest()}));
    println!("STEP [rollback] rollback to R1 ok (expected_pointer_epoch={epoch})");
    let runs = [("R1 applied", run_applied.clone()), ("R1 unapplied", run_unapplied.clone()), ("R2", run_r2.clone())];
    save_control("v3-second-after-rollback", &db, &meta2, &runs);
    let (result, _) = v2_prepare(&db, "after-rollback", v2_snapshot(), none()).await;
    println!("STEP [rollback] public prepare -> {result}");
    read_run(&db, "rollback", "R1 applied", &run_applied, &r1_id, &r1_bundle).await;
    read_run(&db, "rollback", "R1 unapplied", &run_unapplied, &r1_id, &r1_bundle).await;
    read_run(&db, "rollback", "R2", &run_r2, &r2_id, &meta2["bundle"]).await;
    println!("STEP [rollback] R1 stored record schema_version={}", stored_schema(&db, &meta).await);
    println!("STEP [rollback] R2 stored record schema_version={}", stored_schema(&db, &meta2).await);
}

const MARKER2: &str = "NEWMARK9C2E second candidate skill body";
const BILLING2: &str = "billing-2";
const ATTEMPT2: &str = "attempt-2";
const CONTROL2: &str = "control-ag095-2";
const HOLDOUT2: &str = "holdout-ag095-2";

async fn pointer_epoch(db: &Path) -> u64 {
    let store = Store::open(db).await.unwrap();
    let mut s = store.session().await.unwrap();
    let pointer: Value = s.need(&ctx(Role::Admin, ADMIN), "pointer", "profile-pointer-ag095-profile").await.unwrap();
    drop(s);
    store.close().await;
    pointer["epoch"].as_u64().unwrap()
}

async fn read_run(db: &Path, when: &str, label: &str, run: &str, release: &str, bundle: &Value) {
    let store = Store::open(db).await.unwrap();
    let host = ctx(Role::Host, "gateway-host");
    let service = evo_engine::service::HostService::new(store.clone(), host.clone()).unwrap();
    match service.read_run_snapshot(&host, run).await {
        Ok(frozen) => println!(
            "STEP [{when}] read frozen run {label} ok release_is_own={} bundle_is_own={}",
            frozen.release_id.as_deref() == Some(release),
            frozen.bundle_digest.as_deref() == bundle.as_str()
        ),
        Err(e) => println!("STEP [{when}] read frozen run {label} -> Err {e:?}"),
    }
    drop(service);
    store.close().await;
}

async fn apply(db: &Path, when: &str, label: &str, run: &str) {
    let store = Store::open(db).await.unwrap();
    let host = ctx(Role::Host, "gateway-host");
    let service = evo_engine::service::HostService::new(store.clone(), host.clone()).unwrap();
    let frozen = service.read_run_snapshot(&host, run).await.unwrap();
    let applied = evo_engine::release_store::ReleaseStore::record_applied_request(
        &host,
        &store,
        run,
        evo_engine::release_store::TrustedHostExecutionEvidence {
            actual_request_material: frozen.request_material.clone(),
            environment_digest: frozen.environment_digest.clone(),
            host_surface_digest: frozen.host_surface_digest.clone(),
            host_capabilities_digest: frozen.host_capabilities_digest.clone(),
            offered: vec![],
            attached: vec![],
            used: vec![],
            execution_receipt_id: None,
            truncated: false,
        },
    )
    .await;
    match applied {
        Ok(_) => println!("STEP [{when}] record_applied_request {label} ok"),
        Err(e) => println!("STEP [{when}] record_applied_request {label} -> Err {e:?}"),
    }
    drop(service);
    store.close().await;
}

fn save_control(name: &str, db: &Path, meta: &Value, runs: &[(&str, String)]) {
    let dir = PathBuf::from(std::env::var("AG095_CONTROL_DIR").unwrap()).join(name);
    std::fs::create_dir_all(&dir).unwrap();
    for entry in std::fs::read_dir(db.parent().unwrap()).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            std::fs::copy(entry.path(), dir.join(entry.file_name())).unwrap();
        }
    }
    let mut meta = meta.clone();
    meta["runs"] = json!(runs);
    std::fs::write(dir.join("meta.json"), serde_json::to_vec(&meta).unwrap()).unwrap();
}

/// Public prepare and frozen-run reads on a database saved by the chain test.
#[tokio::test]
async fn complete_host_second_control() {
    let Ok(dir) = std::env::var("AG095_READ_CONTROL") else {
        return;
    };
    for name in ["v3-second-after-r2", "v3-second-after-rollback"] {
        let (_dir, db, meta) = restore(&Path::new(&dir).join(name));
        let none = HostCapabilities { available: Default::default(), granted: Default::default() };
        let (result, _) = v2_prepare(&db, "control", v2_snapshot(), none).await;
        println!("STEP [{name}] public prepare -> {result}");
        for run in meta["runs"].as_array().unwrap() {
            let store = Store::open(&db).await.unwrap();
            let host = ctx(Role::Host, "gateway-host");
            let service = evo_engine::service::HostService::new(store.clone(), host.clone()).unwrap();
            let label = run[0].as_str().unwrap();
            match service.read_run_snapshot(&host, run[1].as_str().unwrap()).await {
                Ok(f) => println!("STEP [{name}] read frozen run {label} ok release_id={:?}", f.release_id),
                Err(e) => println!("STEP [{name}] read frozen run {label} -> Err {e:?}"),
            }
            drop(service);
            store.close().await;
        }
    }
}

fn grader_child(workspace: &Path, command: Value) -> std::process::Child {
    let mut child = Command::new(env!("CARGO_BIN_EXE_formal_local_host"))
        .current_dir(workspace)
        .env_clear()
        .env(GRADER_KEY, GRADER_SECRET)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(&command).unwrap())
        .unwrap();
    child
}

async fn stored_schema(db: &Path, meta: &Value) -> String {
    let store = Store::open(db).await.unwrap();
    let mut s = store.session().await.unwrap();
    let record: Value = s
        .need(&ctx(Role::Evaluator, GRADER), "artifact", &format!("formal-bundle-{}", meta["bundle"].as_str().unwrap()))
        .await
        .unwrap();
    drop(s);
    store.close().await;
    record["schema_version"].as_str().unwrap().to_owned()
}

async fn v2_prepare(
    db: &Path,
    key: &str,
    system_snapshot: evo_core::contract::SystemSnapshotV3,
    host_capabilities: HostCapabilities,
) -> (String, Option<String>) {
    let store = Store::open(db).await.unwrap();
    let service = evo_engine::service::HostService::new(store.clone(), ctx(Role::Host, "gateway-host")).unwrap();
    let config = evo_engine::service::CompleteHostPrepareConfig {
        profile_id: "ag095-profile".into(),
        system_snapshot,
        host_surface_id: "reference-surface".into(),
        host_capabilities,
        evolution_enabled: true,
        capability_level: evo_core::contract::CapabilityLevel::ToolOnly,
    };
    let request = evo_core::Prepare {
        request_key: key.into(),
        goal: "cleanup probe goal".into(),
        capabilities: vec![],
    };
    let out = match service.prepare_complete(&ctx(Role::Agent, "agent-a"), request, &config).await {
        Ok(p) => (
            format!(
                "Ok skills={} contains_candidate_body={} limitations={:?} bodies={:?}",
                p.skills.len(),
                p.skills.iter().any(|s| s.content.contains(MARKER)),
                p.limitations,
                p.skills.iter().map(|s| s.content.as_str()).collect::<Vec<_>>()
            ),
            Some(p.run.id.clone()),
        ),
        Err(e) => (format!("Err {e:?}"), None),
    };
    drop(service);
    store.close().await;
    out
}

/// prepare, read the frozen run, record the applied request.
async fn prepare_and_record(db: &Path, meta: &Value, label: &str) -> Option<String> {
    println!("STEP [{label}] stored record schema_version={}", stored_schema(db, meta).await);
    let none = HostCapabilities { available: Default::default(), granted: Default::default() };
    let (result, run) = v2_prepare(db, label, v2_snapshot(), none).await;
    println!("STEP [{label}] prepare -> {result}");
    let run = run?;
    let store = Store::open(db).await.unwrap();
    let host = ctx(Role::Host, "gateway-host");
    let service = evo_engine::service::HostService::new(store.clone(), host.clone()).unwrap();
    let frozen = match service.read_run_snapshot(&host, &run).await {
        Ok(frozen) => frozen,
        Err(e) => {
            println!("STEP [{label}] read frozen run -> Err {e:?}");
            return None;
        }
    };
    println!(
        "STEP [{label}] read frozen run ok release_id={:?} bundle_matches={}",
        frozen.release_id,
        frozen.bundle_digest.as_deref() == meta["bundle"].as_str()
    );
    let applied = evo_engine::release_store::ReleaseStore::record_applied_request(
        &host,
        &store,
        &run,
        evo_engine::release_store::TrustedHostExecutionEvidence {
            actual_request_material: frozen.request_material.clone(),
            environment_digest: frozen.environment_digest.clone(),
            host_surface_digest: frozen.host_surface_digest.clone(),
            host_capabilities_digest: frozen.host_capabilities_digest.clone(),
            offered: vec![],
            attached: vec![],
            used: vec![],
            execution_receipt_id: None,
            truncated: false,
        },
    )
    .await;
    match applied {
        Ok(_) => println!("STEP [{label}] record_applied_request ok"),
        Err(e) => println!("STEP [{label}] record_applied_request -> Err {e:?}"),
    }
    drop(service);
    store.close().await;
    Some(run)
}

async fn closure_subset(db: &Path, meta: &Value) {
    let store = Store::open(db).await.unwrap();
    let mut s = store.session().await.unwrap();
    let who = ctx(Role::Evaluator, GRADER);
    let record: Value = s
        .need(&who, "artifact", &format!("formal-bundle-{}", meta["bundle"].as_str().unwrap()))
        .await
        .unwrap();
    let issued: Value = s
        .need(&who, "artifact", &format!("formal-authority-{}", meta["ticket"].as_str().unwrap()))
        .await
        .unwrap();
    println!("STEP closure: record={} issued={}", record["schema_version"], issued["schema_version"]);
    for part in ["nodes", "edges"] {
        let inner = record["binding"]["closure"][part].as_array().unwrap();
        let outer = issued["closure"][part].as_array().unwrap();
        let missing: Vec<_> = inner.iter().filter(|n| !outer.contains(n)).collect();
        println!(
            "STEP closure {part}: binding={} issued={} binding_not_in_issued={}",
            inner.len(),
            outer.len(),
            missing.len()
        );
        for n in missing {
            println!("   missing {n}");
        }
    }
    drop(s);
    store.close().await;
}

/// Read a snapshot left by the chain test (run again with the change reverted).
#[tokio::test]
async fn complete_host_snapshot_prepare() {
    let Ok(snapshot) = std::env::var("AG095_READ_SNAPSHOT") else {
        return;
    };
    let (_dir, db, meta) = restore(Path::new(&snapshot));
    prepare_and_record(&db, &meta, "snapshot").await;
}

/// Same build as the chain: prepare on a copy of a saved database and keep the
/// resulting frozen run, so that other builds can read it.
#[tokio::test]
async fn a_freeze_v1() {
    let Ok(snapshot) = std::env::var("AG095_FREEZE_FROM") else {
        return;
    };
    let (_dir, db, meta) = restore(Path::new(&snapshot));
    let run = prepare_and_record(&db, &meta, "freeze").await.unwrap();
    save_control("a-v1-db", &db, &meta, &[("R1", run)]);
}

fn sha<T: Serialize>(value: &T) -> String {
    hash(&serde_json::to_vec(value).unwrap())
}

/// Public reads of history on a copy of a saved database.
#[tokio::test]
async fn a_read() {
    let Ok(dir) = std::env::var("AG095_A_DB") else {
        return;
    };
    let (_dir, db, meta) = restore(Path::new(&dir));
    println!("STEP [A] stored record schema_version={}", stored_schema(&db, &meta).await);
    let store = Store::open(&db).await.unwrap();
    let ticket = meta["ticket"].as_str().unwrap();
    let grader = ctx(Role::Evaluator, GRADER);
    match IndependentEvaluationControl::status(&grader, &store, ticket).await {
        Ok(v) => println!("STEP [A] ticket status ok sha256={}", sha(&v)),
        Err(e) => println!("STEP [A] ticket status -> Err {e:?}"),
    }
    match IndependentEvaluationControl::verified_report_view(&ctx(Role::Admin, ADMIN), &store, ticket).await {
        Ok(v) => println!("STEP [A] report view ok sha256={}", sha(&v)),
        Err(e) => println!("STEP [A] report view -> Err {e:?}"),
    }
    let mut s = store.session().await.unwrap();
    match evo_engine::formal_authority::read_typed_closure(
        &mut s, &grader, &[("artifact".into(), format!("formal-authority-{ticket}"))]).await {
        Ok(v) => println!("STEP [A] dependency closure ok nodes={} sha256={}", v.nodes.len(), sha(&v)),
        Err(e) => println!("STEP [A] dependency closure -> Err {e:?}"),
    }
    drop(s);
    for run in meta["runs"].as_array().unwrap() {
        let host = ctx(Role::Host, "gateway-host");
        let service = evo_engine::service::HostService::new(store.clone(), host.clone()).unwrap();
        let label = run[0].as_str().unwrap();
        match service.read_run_snapshot(&host, run[1].as_str().unwrap()).await {
            Ok(f) => println!("STEP [A] read frozen run {label} ok sha256={}", sha(&f)),
            Err(e) => println!("STEP [A] read frozen run {label} -> Err {e:?}"),
        }
    }
    store.close().await;
    let none = HostCapabilities { available: Default::default(), granted: Default::default() };
    let (result, _) = v2_prepare(&db, "a-read", v2_snapshot(), none).await;
    println!("STEP [A] public prepare -> {result}");
}

fn table_dump(db: &Path) -> String {
    hash(own_sqlite(db, r#"
import sqlite3,sys
con=sqlite3.connect('file:'+sys.argv[1]+'?mode=ro',uri=True)
for (t,) in con.execute("select name from sqlite_master where type='table' order by name").fetchall():
    print(t, sorted(map(repr, con.execute('select * from "%s"'%t).fetchall())))
"#, &[]).as_bytes())
}

/// Ticket issue on a copy of a database staged before any ticket.
#[tokio::test]
async fn a_issue() {
    let Ok(dir) = std::env::var("AG095_ISSUE_DB") else {
        return;
    };
    let (_dir, db, _meta) = restore(Path::new(&dir));
    let before = table_dump(&db);
    let store = Store::open(&db).await.unwrap();
    let result = request_ticket(&store).await;
    store.close().await;
    println!("STEP [issue] -> {:?}", result.map(|t| t.id.as_str().to_owned()));
    println!("STEP [issue] tables unchanged={}", table_dump(&db) == before);
}

/// Preparing a formal task on a copy of a database with an issued ticket.
#[tokio::test]
async fn a_task() {
    let Ok(dir) = std::env::var("AG095_TASK_DB") else {
        return;
    };
    let (_dir, db, meta) = restore(Path::new(&dir));
    let store = Store::open(&db).await.unwrap();
    let mut s = store.session().await.unwrap();
    let envelope: Value = s
        .need(&ctx(Role::Evaluator, GRADER), "artifact", &storage_id(TICKET_KIND, meta["ticket"].as_str().unwrap()))
        .await
        .unwrap();
    drop(s);
    let ticket: EvaluationTicketV2 = serde_json::from_value(envelope["payload"].clone()).unwrap();
    let view = task_view(&ticket, "r0", ExecutionSide::Candidate);
    match prepare_formal_task(&ctx(Role::Host, HOST), &store, view, MANDATORY.into(), task_input("r0")).await {
        Ok(r) => println!("STEP [task] prepare_formal_task ok model_digest={}", r.model_digest),
        Err(e) => println!("STEP [task] prepare_formal_task -> Err {e:?}"),
    }
    let profile: Value = {
        let mut s = store.session().await.unwrap();
        s.need(&ctx(Role::Admin, ADMIN), "artifact", &format!("formal-bundle-{}", meta["bundle"].as_str().unwrap())).await.unwrap()
    };
    let profile_id = profile["binding"]["profile_registration_id"].as_str().unwrap().to_owned();
    let provider_id = {
        let mut s = store.session().await.unwrap();
        let profile: Value = s.need(&ctx(Role::Admin, ADMIN), "artifact", &profile_id).await.unwrap();
        profile["provider_registration_id"].as_str().unwrap().to_owned()
    };
    match evo_engine::formal_authority::RegisteredExternalTransport::connect(&ctx(Role::Host, HOST), &store, &provider_id).await {
        Ok(_) => println!("STEP [task] connect ok"),
        Err(e) => println!("STEP [task] connect -> Err {e:?}"),
    }
    store.close().await;
}

/// The same build's authority receiving a self-consistent registration that
/// carries another build's transport digest. IMITATED: nothing.
#[tokio::test]
async fn a_reregister() {
    let Ok(dir) = std::env::var("AG095_REREGISTER_DB") else {
        return;
    };
    let (_dir, db, meta) = restore(Path::new(&dir));
    let store = Store::open(&db).await.unwrap();
    let mut s = store.session().await.unwrap();
    let admin = ctx(Role::Admin, ADMIN);
    let bundle: Value = s.need(&admin, "artifact", &format!("formal-bundle-{}", meta["bundle"].as_str().unwrap())).await.unwrap();
    let profile: Value = s.need(&admin, "artifact", bundle["binding"]["profile_registration_id"].as_str().unwrap()).await.unwrap();
    let mut provider: Value = s.need(&admin, "artifact", profile["provider_registration_id"].as_str().unwrap()).await.unwrap();
    drop(s);
    store.close().await;
    let submit = |id: &str, digest: Option<String>| {
        let mut provider = provider.clone();
        provider["id"] = json!(id);
        if let Some(digest) = digest {
            provider["transport_code_digest"] = json!(digest);
            provider["model_identity_material"]["transport_code_digest"] = json!(digest);
            provider["model_digest"] = json!(evo_core::canonical_fingerprint(&provider["model_identity_material"]).unwrap());
        }
        let before = table_dump(&db);
        let result = operator_command(&db, &meta["host"], &meta["set"], "administrator", ADMIN_SECRET,
            json!({"operation":"register_provider","provider":provider}));
        println!("STEP [reregister] {id} -> {:?}", result.map(|v| v["status"].clone()));
        println!("STEP [reregister] {id} tables unchanged={}", table_dump(&db) == before);
    };
    submit("ag095-provider-other-build", Some(hash(b"another build")));
    submit("ag095-provider-this-build", None);
}

/// C: edit a field of the stored compiled record's binding, recompute its seal,
/// then run public prepare. IMITATED: the edit itself (direct store write).
#[tokio::test]
async fn c_resealed_binding() {
    use evo_engine::formal_authority::FormalCompilerInputBinding;
    let Ok(snapshot) = std::env::var("AG095_RESEAL") else {
        return;
    };
    for field in [
        "none",
        "live_profile_pointer_digest",
        "capabilities_digest",
        "environment_digest",
        "profile_digest",
        "parent_strategy_digest",
        "baseline_skill_digest",
        "watermark",
        "application_order",
        "closure_node",
    ] {
        let (_dir, db, meta) = restore(Path::new(&snapshot));
        let store = Store::open(&db).await.unwrap();
        let who = ctx(Role::Admin, ADMIN);
        let id = format!("formal-bundle-{}", meta["bundle"].as_str().unwrap());
        let mut s = store.session().await.unwrap();
        let mut record: Value = s.need(&who, "artifact", &id).await.unwrap();
        let mut binding: FormalCompilerInputBinding =
            serde_json::from_value(record["binding"].clone()).unwrap();
        let seal = |binding: &FormalCompilerInputBinding| {
            let mut copy = binding.clone();
            copy.binding_digest.clear();
            fingerprint(&copy).unwrap()
        };
        assert_eq!(seal(&binding), binding.binding_digest, "seal rule");
        let other = d("c-resealed-edit");
        match field {
            "none" => {}
            "live_profile_pointer_digest" => binding.live_profile_pointer_digest = Some(other),
            "capabilities_digest" => binding.capabilities_digest = other,
            "environment_digest" => binding.environment_digest = other,
            "profile_digest" => binding.profile_digest = other,
            "parent_strategy_digest" => binding.parent_strategy_digest = other,
            "baseline_skill_digest" => binding.baseline_skill_digest = other,
            "watermark" => binding.watermark = binding.watermark.map(|(n, _)| (n, other)),
            "application_order" => binding.application_order.reverse(),
            "closure_node" => {
                binding.closure.nodes[0].content_digest = other;
                binding.closure.digest =
                    fingerprint(&(&binding.closure.nodes, &binding.closure.edges)).unwrap();
            }
            _ => unreachable!(),
        }
        binding.binding_digest = seal(&binding);
        if field != "none" {
            record["binding"] = serde_json::to_value(&binding).unwrap();
            let owner = s.object_row(&who, "artifact", &id).await.unwrap().unwrap().owner;
            s.put(&who, "artifact", &id, &owner, &record).await.unwrap();
        }
        s.commit().await.unwrap();
        store.close().await;
        let none = HostCapabilities { available: Default::default(), granted: Default::default() };
        let (result, _) = v2_prepare(&db, "c-reseal", v2_snapshot(), none).await;
        println!("STEP [C] resealed {field} -> {result}");
    }
}
