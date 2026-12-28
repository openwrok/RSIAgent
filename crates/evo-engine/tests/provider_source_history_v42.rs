//! A source-bound provider registered by another build is history for this one.
//! The record is still read, and nothing new is sent through it or spent on it.
//!
//! The databases under `fixtures/provider_other_build/` were not written by
//! hand. A complete-host evaluation chain was run by a build of this kernel
//! whose `formal_authority.rs` carried one added comment line, and the database
//! was saved before the ticket, after the ticket and after activation.
//! Registrations, staging, approval, canary and activation went through the real
//! operator socket under separate user ids. Provider executions and captures,
//! meter records and the episode cost record were written by the generator: no
//! provider was contacted.
//!
//! The saved transport digest is that of the edited `formal_authority.rs`. The
//! digest now covers `bounded_chat.rs`, so the record is still another build's.
use async_trait::async_trait;
use evo_core::contract::{CapabilityLevel, HostCapabilities, Profile, SystemSnapshotV3};
use evo_core::evidence::Purpose;
use evo_core::optimization::{
    ModelInputPart, ModelInputRole, ModelRequest, ModelRequestContext, ModelStage,
};
use evo_core::skill_edit::{EvidenceRef, skill_snapshot_digest};
use evo_core::{Context, Error, Result, Role, fingerprint, hash};
use evo_engine::broker::{
    BrokerConfig, ModelTransport, PersistentModelBroker, TransportCompletion,
};
use evo_engine::dispatch::{EvaluationStartRequest, IssueTicketRequestWire, ManagementDispatcher};
use evo_engine::formal_authority::{
    CompilerInputRequest, EmptyRootAuthorization, FormalOperatorCommand, FrozenCompilerProfileV2,
    LoadedFrozenCompilerProfile, RegisteredExternalProviderV3, RegisteredExternalTransport,
    content_digest, prepare_formal_task, read_typed_closure, resolve_current_compiler_inputs,
};
use evo_engine::model::{
    CurrentBoundModelRequest, CurrentCompilerInputUse, ModelExecutionProvenance, ModelPort,
    ModelResponse, ReadBoundModelRequest,
};
use evo_engine::service::{CompleteHostPrepareConfig, HostService};
use evo_engine::streaming_evaluator::{
    BrokerTaskView, ExecutionSide, IndependentEvaluationControl, IssueTicketRequest,
    StartExecutionRequest,
};
use evo_storage::budget::{
    BudgetCallFence, BudgetCallRecord, BudgetCallReservation, BudgetCallState, BudgetStage,
    E05TicketWitness, RootBudgetAuthorization, StagePlanAttribution,
};
use evo_storage::{Session, Store};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::Notify;

const NS: &str = "n";
const GRADER: &str = "grader";
const ADMIN: &str = "fixture-admin";
const REQUESTED_TICKET: &str = "ticket-ag095";
const MANDATORY: &str = "fixture-mandatory-context";
const OTHER_BUILD: &str = "provider was registered by another build; register it again";
const PROVIDER_SCHEMA: &str = "rsia.registered_external_provider.v3";

fn ctx(role: Role, actor: &str) -> Context {
    Context::new(NS, actor, role).unwrap()
}

/// The identifiers the generator's chain produced.
fn saved(key: &str) -> String {
    let meta: Value =
        serde_json::from_str(include_str!("fixtures/provider_other_build/meta.json")).unwrap();
    meta[key].as_str().unwrap().into()
}

fn ticket_record_id() -> String {
    format!(
        "e05-{}",
        fingerprint(&("evaluation_ticket_v2", saved("ticket_id"))).unwrap()
    )
}

fn current_digest() -> String {
    hash(include_bytes!("../src/bounded_chat.rs"))
}

struct Fixture {
    _directory: tempfile::TempDir,
    database: PathBuf,
}

impl Fixture {
    /// A private copy of one saved stage of the chain.
    fn copy(stage: &str) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("history.sqlite3");
        std::fs::copy(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/provider_other_build")
                .join(format!("{stage}.sqlite3")),
            &database,
        )
        .unwrap();
        Self {
            _directory: directory,
            database,
        }
    }

    async fn open(&self) -> Store {
        Store::open(&self.database).await.unwrap()
    }

    /// Every row of every table.
    fn rows(&self) -> String {
        let script = "import sqlite3,sys\n\
            con=sqlite3.connect('file:'+sys.argv[1]+'?mode=ro',uri=True)\n\
            names=con.execute(\"select name from sqlite_master where type='table' order by name\")\n\
            for (t,) in names.fetchall():\n\
            \x20   print(t, sorted(map(repr, con.execute('select * from \"%s\"'%t).fetchall())))\n";
        let output = std::process::Command::new("python3")
            .args(["-B", "-c", script])
            .arg(&self.database)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }
}

/// The one stored record with this schema.
async fn only(store: &Store, schema: &str) -> Value {
    let mut session = store.session().await.unwrap();
    let mut found: Vec<Value> = session
        .list::<Value>(&ctx(Role::Admin, ADMIN), "artifact")
        .await
        .unwrap()
        .into_iter()
        .filter(|body| body["schema_version"] == schema)
        .collect();
    assert_eq!(found.len(), 1, "{schema}");
    found.pop().unwrap()
}

/// The stored provider, which carries another build's source digest.
async fn other_build_provider(store: &Store) -> Value {
    let provider = only(store, PROVIDER_SCHEMA).await;
    assert_ne!(provider["transport_code_digest"], current_digest());
    provider
}

async fn issue(store: &Store) -> Result<()> {
    IndependentEvaluationControl::issue_ticket(
        &ctx(Role::Evaluator, GRADER),
        store,
        IssueTicketRequest {
            ticket_id: REQUESTED_TICKET.into(),
            registration_id: "control-ag095".into(),
            holdout_id: "holdout-ag095".into(),
            issued_at_unix_seconds: 5,
        },
    )
    .await
    .map(|_| ())
}

#[track_caller]
fn assert_other_build<T: std::fmt::Debug>(result: Result<T>) {
    assert!(
        matches!(&result, Err(Error::Conflict(message)) if message == OTHER_BUILD),
        "{result:?}"
    );
}

async fn frozen_run(store: &Store) -> Result<Value> {
    let host = ctx(Role::Host, "gateway-host");
    let service = HostService::new(store.clone(), host.clone()).unwrap();
    service
        .read_run_snapshot(&host, &saved("run_id"))
        .await
        .map(|run| serde_json::to_value(run).unwrap())
}

/// The public prepare of an activated release, and the delivered skill count.
async fn prepare(store: &Store) -> Result<usize> {
    let service = HostService::new(store.clone(), ctx(Role::Host, "gateway-host")).unwrap();
    let config = CompleteHostPrepareConfig {
        profile_id: "ag095-profile".into(),
        system_snapshot: SystemSnapshotV3 {
            schema_version: "rsia.system_snapshot.v3".into(),
            profile_id: "ag095-profile".into(),
            host_id: "reference-host".into(),
            host_version: "1.0.0".into(),
            model_id: "fixture-model".into(),
            tools: vec![],
            tool_source: evo_core::model_protocol::registered_chat_wire_v1_tool_source(),
            mandatory_context_digest: hash(MANDATORY.as_bytes()),
        },
        host_surface_id: "reference-surface".into(),
        host_capabilities: HostCapabilities {
            available: Default::default(),
            granted: Default::default(),
        },
        evolution_enabled: true,
        capability_level: CapabilityLevel::ToolOnly,
    };
    let request = evo_core::Prepare {
        request_key: "history-probe".into(),
        goal: "history probe".into(),
        capabilities: vec![],
    };
    service
        .prepare_complete(&ctx(Role::Agent, "agent-a"), request, &config)
        .await
        .map(|prepared| prepared.skills.len())
}

#[tokio::test]
async fn another_builds_provider_stays_readable_and_its_release_delivers() {
    let fixture = Fixture::copy("activated");
    let store = fixture.open().await;
    other_build_provider(&store).await;
    let grader = ctx(Role::Evaluator, GRADER);
    IndependentEvaluationControl::status(&grader, &store, &saved("ticket_id"))
        .await
        .unwrap();
    let view = IndependentEvaluationControl::verified_report_view(
        &ctx(Role::Admin, ADMIN),
        &store,
        &saved("ticket_id"),
    )
    .await
    .unwrap();
    assert!(view.promotion_eligible, "{:?}", view.ineligibility_reasons);
    let mut session = store.session().await.unwrap();
    read_typed_closure(
        &mut session,
        &grader,
        &[(
            "artifact".into(),
            format!("formal-authority-{}", saved("ticket_id")),
        )],
    )
    .await
    .unwrap();
    drop(session);
    frozen_run(&store).await.unwrap();
    assert_eq!(prepare(&store).await.unwrap(), 1);
    store.close().await;
}

#[tokio::test]
async fn ticket_issue_refuses_another_builds_provider_without_writes() {
    let fixture = Fixture::copy("staged");
    let store = fixture.open().await;
    other_build_provider(&store).await;
    store.close().await;
    let before = fixture.rows();
    let store = fixture.open().await;
    let result = issue(&store).await;
    store.close().await;
    assert_other_build(result);
    assert!(fixture.rows() == before, "a refused issue wrote state");
}

#[tokio::test]
async fn formal_task_and_connection_refuse_another_builds_provider() {
    let fixture = Fixture::copy("ticket");
    let store = fixture.open().await;
    let provider = other_build_provider(&store).await;
    let provider_id = provider["id"].as_str().unwrap().to_owned();
    let envelope = ticket_envelope(&store).await;
    store.close().await;
    let before = fixture.rows();

    let store = fixture.open().await;
    let host = ctx(Role::Host, "host");
    let task = first_task(&envelope["payload"]);
    let input = "ag095 protected task r0".to_string();
    assert_other_build(prepare_formal_task(&host, &store, task, MANDATORY.into(), input).await);
    assert_other_build(
        RegisteredExternalTransport::connect(&host, &store, &provider_id)
            .await
            .map(|_| "connected"),
    );
    store.close().await;
    assert!(fixture.rows() == before, "a refused use wrote state");
}

/// The candidate side of the ticket's first rotating target.
fn first_task(ticket: &Value) -> BrokerTaskView {
    let target = ticket["targets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|target| target["target_id"] == "r0")
        .unwrap();
    let side = ExecutionSide::Candidate;
    let request_digest = fingerprint(&(
        "rsia.evaluation_execution_request.v1",
        &ticket["id"],
        &target["target_id"],
        &target["input_digest"],
        side,
        &ticket["candidate_bundle_digest"],
        &ticket["environment_digest"],
        &ticket["manifest_digest"],
    ))
    .unwrap();
    serde_json::from_value(json!({
        "ticket_id": ticket["id"],
        "target_id": target["target_id"],
        "input_artifact_id": target["input_artifact_id"],
        "input_digest": target["input_digest"],
        "side": side,
        "bundle_digest": ticket["candidate_bundle_digest"],
        "environment_digest": ticket["environment_digest"],
        "request_digest": request_digest,
    }))
    .unwrap()
}

async fn ticket_envelope(store: &Store) -> Value {
    let mut session = store.session().await.unwrap();
    session
        .need(
            &ctx(Role::Evaluator, GRADER),
            "artifact",
            &ticket_record_id(),
        )
        .await
        .unwrap()
}

fn call_id(task: &BrokerTaskView) -> String {
    format!(
        "formal-call-{}",
        &hash(task.request_digest.as_bytes())[..32]
    )
}

/// Reserve the budget of one formal call, as the broker does.
async fn reserve(store: &Store, task: &BrokerTaskView, now: i64) -> BudgetCallRecord {
    let envelope = ticket_envelope(store).await;
    let call_id = call_id(task);
    let mut session = store.session().await.unwrap();
    let call = session
        .reserve_budget_call_with_stage_plan_typed(
            &ctx(Role::Host, "host"),
            &BudgetCallReservation {
                billing_scope: "billing-1".into(),
                call_id: call_id.clone(),
                dispatch_group_id: saved("ticket_id"),
                stage: BudgetStage::TaskExecution,
                actual_input_digest: task.request_digest.clone(),
                request_artifact: None,
                max_cost_micros: 100,
                lease_token: hash(format!("{NS}:{call_id}:{now}").as_bytes()),
                lease_until: now + 1000,
                now,
            },
            &["S1".into(), "S2".into()],
            &StagePlanAttribution::E05Ticket(E05TicketWitness {
                ticket_kind: "evaluation_ticket_v2".into(),
                ticket_id: saved("ticket_id"),
                ticket_storage_id: ticket_record_id(),
                ticket_digest: evo_core::canonical_fingerprint(&envelope).unwrap(),
            }),
        )
        .await
        .unwrap()
        .map_err(|refusal| refusal.into_reservation_error())
        .unwrap();
    session.commit().await.unwrap();
    call
}

fn fence(task: &BrokerTaskView, call: &BudgetCallRecord) -> BudgetCallFence {
    BudgetCallFence {
        billing_scope: "billing-1".into(),
        call_id: call.call_id.clone(),
        actual_input_digest: task.request_digest.clone(),
        lease_token: call.lease_token.clone(),
        lease_epoch: call.lease_epoch,
        now: 10,
    }
}

async fn start(
    store: &Store,
    role: Role,
    task: &BrokerTaskView,
    call: &BudgetCallRecord,
) -> Result<bool> {
    IndependentEvaluationControl::start_execution(
        &ctx(role, "host"),
        store,
        StartExecutionRequest {
            ticket_id: saved("ticket_id"),
            target_id: task.target_id.clone(),
            side: task.side,
            fence: fence(task, call),
        },
    )
    .await
    .map(|decision| decision.new_dispatch)
}

async fn reserved_micros(store: &Store, scope: &str) -> i64 {
    let mut session = store.session().await.unwrap();
    session
        .root_budget_monetary_snapshot(&ctx(Role::Admin, ADMIN), scope)
        .await
        .unwrap()
        .root
        .reserved_micros
}

#[tokio::test]
async fn execution_start_refuses_another_builds_provider_without_writes() {
    let fixture = Fixture::copy("ticket");
    let store = fixture.open().await;
    other_build_provider(&store).await;
    let task = first_task(&ticket_envelope(&store).await["payload"]);
    // A reservation left by the build that registered the provider.
    let call = reserve(&store, &task, 10).await;
    store.close().await;
    let before = fixture.rows();

    // Both roles that may start an execution reach the provider check.
    for role in [Role::Host, Role::Worker] {
        let store = fixture.open().await;
        let result = start(&store, role, &task, &call).await;
        store.close().await;
        assert_other_build(result);
        assert!(fixture.rows() == before, "a refused start wrote state");
    }
}

/// Only the budget call is marked as dispatched here. The ticket slot is not
/// bound and there is no transport; the connect test covers the refused send.
#[tokio::test]
async fn a_dispatched_formal_call_is_neither_resent_nor_billed_again() {
    let fixture = Fixture::copy("ticket");
    let store = fixture.open().await;
    other_build_provider(&store).await;
    let task = first_task(&ticket_envelope(&store).await["payload"]);
    let call = reserve(&store, &task, 10).await;
    // The call entered the dispatched state before the build changed.
    let mut session = store.session().await.unwrap();
    let dispatched = session
        .begin_budget_dispatch(&ctx(Role::Host, "host"), &fence(&task, &call))
        .await
        .unwrap();
    assert!(dispatched.new_dispatch);
    session.commit().await.unwrap();
    let reserved = reserved_micros(&store, "billing-1").await;
    assert!(reserved > 0);

    assert_other_build(start(&store, Role::Host, &task, &call).await);
    let again = reserve(&store, &task, 20).await;
    assert_eq!(again.call_id, call.call_id);
    assert_eq!(again.state, BudgetCallState::Dispatched);
    assert_eq!(again.dispatch_id, dispatched.call.dispatch_id);
    assert_eq!(reserved_micros(&store, "billing-1").await, reserved);
    store.close().await;
}

/// Counts what is sent and never answers.
struct Silent {
    sent: Arc<AtomicUsize>,
    reached: Arc<Notify>,
}

#[async_trait]
impl ModelTransport for Silent {
    fn provenance(&self) -> Option<ModelExecutionProvenance> {
        Some(ModelExecutionProvenance::Fixture)
    }

    async fn execute(&self, _: &ModelRequest, _: &str) -> Result<TransportCompletion> {
        self.sent.fetch_add(1, Ordering::SeqCst);
        self.reached.notify_one();
        std::future::pending().await
    }
}

/// Optimization on an old profile sends nothing through the registration, so
/// another build may run it. A call left in flight is still sent only once.
#[tokio::test]
async fn a_dispatched_optimization_call_is_neither_resent_nor_billed_again() {
    let fixture = Fixture::copy("staged");
    let store = fixture.open().await;
    other_build_provider(&store).await;
    store
        .authorize_root_budget(
            &ctx(Role::Admin, ADMIN),
            &RootBudgetAuthorization {
                root_budget_id: "optimization-root".into(),
                billing_scope: "optimization".into(),
                allowed_namespaces: vec![NS.into()],
                currency: "USD".into(),
                pricing_version: "pricing-v1".into(),
                payment_subject: "fixture-only".into(),
                authorization_receipt_digest: hash(b"optimization-receipt"),
                per_call_cap_micros: 100,
                total_limit_micros: 1_000,
                created_at: 1,
            },
        )
        .await
        .unwrap();
    let frozen: FrozenCompilerProfileV2 =
        serde_json::from_value(only(&store, "rsia.frozen_compiler_profile.v2").await).unwrap();
    let root: EmptyRootAuthorization =
        serde_json::from_value(only(&store, "rsia.empty_root_authorization.v1").await).unwrap();
    let host = ctx(Role::Host, "broker");
    let mut session = store.session().await.unwrap();
    let watermark = session.watermark(&host).await.unwrap().unwrap().0 as u64;
    let run: Value = session.need(&host, "run", "S1").await.unwrap();
    let request = CompilerInputRequest {
        profile: Profile {
            id: frozen.profile_id.clone(),
            evolution_enabled: true,
            parent_digest: root.digest().unwrap(),
            baseline_digest: LoadedFrozenCompilerProfile::from(frozen.clone())
                .baseline_digest()
                .unwrap(),
        },
        search_parent: root.skill.clone(),
        baseline: frozen.baseline_skill.clone(),
        search_parent_strategy: root.strategy.clone(),
        expected_parent_strategy_digest: None,
        baseline_strategy: frozen.baseline_strategy.clone(),
        capabilities: frozen.capabilities.clone(),
        environment_digest: frozen.environment_digest.clone(),
        purpose: Purpose::Development,
        revoke_watermark: watermark,
    };
    let inputs = Box::pin(resolve_current_compiler_inputs(
        &mut session,
        &host,
        &request,
    ))
    .await
    .unwrap();
    let used = CurrentCompilerInputUse::new(request, inputs.binding().clone());
    drop(session);
    let bound = CurrentBoundModelRequest::new(
        ModelRequest::build(
            ModelRequestContext {
                request_id: "optimization-call".into(),
                namespace: NS.into(),
                purpose: Purpose::Development,
                stage: ModelStage::ReflectFailure,
                episode_id: "optimization-episode".into(),
                step: 1,
                attempt: 1,
                parent_skill_digest: skill_snapshot_digest(&root.skill).unwrap(),
                bundle_digest: hash(b"bundle"),
                source_closure: vec![EvidenceRef {
                    id: "S1".into(),
                    digest: run["trace"]["source_digest"].as_str().unwrap().into(),
                }],
                model_digest: hash(b"model"),
                tools_digest: hash(b"tools"),
                rules_digest: hash(b"rules"),
                sampling_digest: hash(b"sampling"),
                revoke_watermark: watermark,
                max_suggestions: 4,
            },
            vec![ModelInputPart {
                role: ModelInputRole::User,
                label: "task".into(),
                content: "x".into(),
            }],
        )
        .unwrap(),
        used,
    )
    .unwrap();
    let stored = || serde_json::from_value::<ReadBoundModelRequest>(json!(&bound)).unwrap();
    let sent = Arc::new(AtomicUsize::new(0));
    let reached = Arc::new(Notify::new());
    let broker = || {
        PersistentModelBroker::with_clock(
            store.clone(),
            Silent {
                sent: sent.clone(),
                reached: reached.clone(),
            },
            BrokerConfig {
                billing_scope: "optimization".into(),
                actor: "broker".into(),
                currency: "USD".into(),
                pricing_version: "pricing-v1".into(),
                max_cost_micros: 20,
                lease_seconds: 60,
            },
            Arc::new(|| 10),
        )
        .unwrap()
    };
    // The first process goes away while its call is in flight.
    {
        let first = broker();
        tokio::select! {
            result = first.dispatch_compiler_bound(stored()) => {
                panic!("the silent transport answered: {:?}", result.map(|_| ()));
            }
            () = reached.notified() => {}
        }
    }
    let reserved = reserved_micros(&store, "optimization").await;
    assert_eq!(reserved, 20);
    let resumed = broker().dispatch_compiler_bound(stored()).await;
    // The call in flight is reported as of unknown outcome, not sent again.
    assert!(
        matches!(resumed, Ok(ModelResponse::Uncertain { .. })),
        "{resumed:?}"
    );
    assert_eq!(sent.load(Ordering::SeqCst), 1);
    assert_eq!(reserved_micros(&store, "optimization").await, reserved);
    store.close().await;
}

/// `evaluation.start` without an existing ticket keeps the refusal's reason.
#[tokio::test]
async fn management_evaluation_start_reports_the_refusal_as_a_conflict() {
    let fixture = Fixture::copy("staged");
    let store = fixture.open().await;
    other_build_provider(&store).await;
    let grader = ctx(Role::Evaluator, GRADER);
    let dispatcher = ManagementDispatcher::new(store.clone(), vec![grader.clone()]).unwrap();
    let queued = dispatcher
        .submit(
            &grader,
            "evaluation.start",
            serde_json::to_value(EvaluationStartRequest {
                schema_version: "rsia.management.evaluation_start.v1".into(),
                request_key: "other-build".into(),
                ticket: IssueTicketRequestWire {
                    ticket_id: REQUESTED_TICKET.into(),
                    registration_id: "control-ag095".into(),
                    holdout_id: "holdout-ag095".into(),
                    issued_at_unix_seconds: 5,
                },
            })
            .unwrap(),
        )
        .await
        .unwrap();
    let id = queued.identity().id.to_owned();
    let job = tokio::time::timeout(std::time::Duration::from_secs(60), async {
        loop {
            let job = serde_json::to_value(dispatcher.status(&grader, &id).await.unwrap()).unwrap();
            if !matches!(job["state"].as_str().unwrap(), "queued" | "running") {
                break job;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(job["state"], "failed", "{job}");
    assert_eq!(job["error_code"], "conflict", "{job}");
    store.close().await;
}

#[tokio::test]
async fn an_edge_added_to_an_issued_dependency_stops_delivery() {
    let fixture = Fixture::copy("activated");
    let store = fixture.open().await;
    let grader = ctx(Role::Evaluator, GRADER);
    let provider = only(&store, PROVIDER_SCHEMA).await;
    let mut session = store.session().await.unwrap();
    let authority: Value = session
        .need(
            &grader,
            "artifact",
            &format!("formal-authority-{}", saved("ticket_id")),
        )
        .await
        .unwrap();
    let ticket: Value = session
        .need(&grader, "artifact", &ticket_record_id())
        .await
        .unwrap();
    // A node only the issued closure pins: no ticket or candidate binding
    // names it, so no other stored digest covers its edges.
    let bound: Vec<&Value> = ticket["payload"]["candidate_dependency_binding"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .collect();
    let node = authority["closure"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|node| {
            node["schema_version"] == "rsia.independent_grade_capture.v1"
                && !bound.iter().any(|other| other["id"] == node["id"])
        })
        .unwrap()
        .clone();
    session
        .put_edge(
            &grader,
            "artifact",
            node["id"].as_str().unwrap(),
            "artifact",
            provider["id"].as_str().unwrap(),
        )
        .await
        .unwrap();
    session.commit().await.unwrap();
    let delivered = prepare(&store).await;
    let frozen = frozen_run(&store).await;
    println!(
        "prepare={delivered:?} frozen={:?}",
        frozen.as_ref().map(|_| ())
    );
    assert!(
        !matches!(delivered, Ok(count) if count > 0),
        "{delivered:?}"
    );
    assert!(frozen.is_err());
    store.close().await;
}

async fn witness(session: &mut Session, role: Role, actor: &str, id: &str, body: &Value) {
    let prefix = match role {
        Role::Admin => "formal.admin.content.v1",
        _ => "formal.evaluator.content.v1",
    };
    let operation = format!("{prefix}.{}", fingerprint(&(NS, "artifact", id)).unwrap());
    let entity = fingerprint(&(NS, "artifact", id, content_digest(body).unwrap())).unwrap();
    session
        .audit(&ctx(role, actor), &operation, &entity)
        .await
        .unwrap();
}

/// Rewrite the stored provider into another self-consistent registration,
/// repairing progressively more of what vouches for it.
async fn rewrite_provider(level: u8) -> (Result<Value>, Result<usize>) {
    let fixture = Fixture::copy("activated");
    let store = fixture.open().await;
    let mut provider = other_build_provider(&store).await;
    let id = provider["id"].as_str().unwrap().to_owned();
    let digest = hash(b"a rewritten source");
    provider["endpoint"] = json!("https://rewritten.fixture.invalid/v1/chat/completions");
    provider["model_identity_material"]["endpoint"] = provider["endpoint"].clone();
    provider["transport_code_digest"] = json!(digest);
    provider["model_identity_material"]["transport_code_digest"] = json!(digest);
    provider["model_digest"] =
        json!(evo_core::canonical_fingerprint(&provider["model_identity_material"]).unwrap());
    let typed: RegisteredExternalProviderV3 = serde_json::from_value(provider.clone()).unwrap();
    let admin = ctx(Role::Admin, ADMIN);
    let mut session = store.session().await.unwrap();
    session
        .put(&admin, "artifact", &id, ADMIN, &typed)
        .await
        .unwrap();
    if level >= 2 {
        witness(&mut session, Role::Admin, ADMIN, &id, &provider).await;
    }
    if level >= 3 {
        let action_id = format!(
            "principal-action-{}",
            fingerprint(&("artifact", id.as_str(), Role::Admin)).unwrap()
        );
        let grader = ctx(Role::Evaluator, GRADER);
        let mut action: Value = session.need(&grader, "artifact", &action_id).await.unwrap();
        action["subject_content_digest"] = json!(content_digest(&typed).unwrap());
        action["authenticated_request_digest"] = json!(
            fingerprint(&FormalOperatorCommand::RegisterProviderSource {
                provider: Box::new(typed.clone()),
            })
            .unwrap()
        );
        session
            .put(&grader, "artifact", &action_id, GRADER, &action)
            .await
            .unwrap();
        witness(&mut session, Role::Evaluator, GRADER, &action_id, &action).await;
    }
    session.commit().await.unwrap();
    let frozen = frozen_run(&store).await;
    let delivered = prepare(&store).await;
    store.close().await;
    (frozen, delivered)
}

#[tokio::test]
async fn a_consistently_rewritten_provider_is_refused_at_every_level_of_repair() {
    for (level, refusal) in [
        (1, "missing authenticated content authorization; quarantine"),
        (
            2,
            "actual proposer/approver credential binding is missing or stale",
        ),
        (3, "formal_candidate_dependency_binding_changed"),
    ] {
        let (frozen, delivered) = rewrite_provider(level).await;
        println!("level {level}: frozen={frozen:?} prepare={delivered:?}");
        assert!(
            matches!(&frozen, Err(Error::Conflict(message)) if message == refusal),
            "level {level}: {:?}",
            frozen.map(|_| ())
        );
    }
}
