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
use evo_core::contract::{CapabilityLevel, HostCapabilities, SystemSnapshotV3};
use evo_core::{Context, Error, Result, Role, fingerprint, hash};
use evo_engine::formal_authority::{
    FormalOperatorCommand, RegisteredExternalProviderV3, RegisteredExternalTransport,
    content_digest, prepare_formal_task, read_typed_closure,
};
use evo_engine::service::{CompleteHostPrepareConfig, HostService};
use evo_engine::streaming_evaluator::{
    BrokerTaskView, ExecutionSide, IndependentEvaluationControl, IssueTicketRequest,
};
use evo_storage::{Session, Store};
use serde_json::{Value, json};
use std::path::PathBuf;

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
    hash(include_bytes!("../src/formal_authority.rs"))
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
    let mut session = store.session().await.unwrap();
    let envelope: Value = session
        .need(
            &ctx(Role::Evaluator, GRADER),
            "artifact",
            &ticket_record_id(),
        )
        .await
        .unwrap();
    drop(session);
    let ticket = &envelope["payload"];
    store.close().await;
    let before = fixture.rows();

    let store = fixture.open().await;
    let host = ctx(Role::Host, "host");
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
    let task: BrokerTaskView = serde_json::from_value(json!({
        "ticket_id": ticket["id"],
        "target_id": target["target_id"],
        "input_artifact_id": target["input_artifact_id"],
        "input_digest": target["input_digest"],
        "side": side,
        "bundle_digest": ticket["candidate_bundle_digest"],
        "environment_digest": ticket["environment_digest"],
        "request_digest": request_digest,
    }))
    .unwrap();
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
