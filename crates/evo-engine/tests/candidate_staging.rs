//! End-to-end tests for deterministic candidate IDs, bundle credential IDs,
//! atomic `TerminalCandidate` staging + live `view_candidate_index` projection,
//! non-improving / unequal-ledger withholding, and `StageCurrent` step-shaped
//! candidate ID enforcement (plan2:D-122, plan2:H2-11, plan2:RV-32).

#[path = "support/routed_world.rs"]
mod routed_world;
#[path = "support/trusted_compiler_inputs.rs"]
mod trusted_compiler_inputs;

use evo_core::contract::{ImproverPatch, PatchOp, SkillPatch};
use evo_core::evidence::{ExecutionAttestation, Purpose, SourceSelection, TaskOrigin};
use evo_core::optimization::{OptimizationTrace, TraceOutcome};
use evo_core::routing::{RoutingPolicy, ServicePrice, price_set_version};
use evo_core::{Context, Error, Role, fingerprint, hash};
use evo_engine::candidate_id::{
    bundle_credential_id, candidate_credential_suffix, candidate_id_preimage_jcs,
    derive_candidate_id, is_step_candidate_id_shape, validate_bundle_credential_id,
};
use evo_engine::compiler::compile_current_in_session;
use evo_engine::dispatch::{
    ManagementDispatcher, ManagementFeeKnowledge, ManagementJobState, ManagementJobV2,
    ManagementOutcome,
};
use evo_engine::evidence::{
    StoredRunRecord, StoredTraceAuthority, store_source_selection, store_trace_authority,
};
use evo_engine::optimization::{
    ManagementOptimizationRuntime, RoutedOptimizationSettings, StageFact, StageFactKind,
    StepErrorKind, StepTerminalClass,
};
use evo_engine::release_store::{
    CurrentReleaseCandidateRecord, CurrentStageBundleRequest, ReleaseStore, TypedSourceRef,
};
use evo_engine::service_registration::{
    ServiceRegisterRequest, parse_service_register_request, registration_record,
    transport_code_digest,
};
use evo_engine::stage_router::{StageBrokerAccount, StageBrokerRouter};
use evo_engine::step_control::{
    ControlReadMode, DevelopmentStepControlV1, StepControlOwner, StepOwnerKind,
    resolve_development_control_in_session, step_control_id,
};
use evo_storage::Store;
use evo_storage::budget::{BudgetCallReservation, BudgetStage};
use evo_storage::projection::projections_complete;
use routed_world::{ROUTED_CAP, ROUTED_SLOTS, RoutingTable, paid_runner, paid_world};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

fn norm_x6_candidate_id_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/phase2/norms/n2-resolved-bundle/vectors/x6-candidate-id.json")
}

async fn wait_terminal(
    dispatcher: &ManagementDispatcher,
    ctx: &Context,
    job_id: &str,
) -> ManagementJobV2 {
    for _ in 0..400 {
        let status = dispatcher.status(ctx, job_id).await.unwrap();
        if matches!(
            status.identity().state,
            ManagementJobState::Succeeded
                | ManagementJobState::Failed
                | ManagementJobState::Cancelled
                | ManagementJobState::Blocked
        ) {
            return match status {
                evo_engine::dispatch::VersionedManagementJob::V2(job) => job,
                _ => panic!("expected V2 management job"),
            };
        }
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    }
    panic!("management job {job_id} did not reach terminal state");
}

type SnapshotCandidateRow = (
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    String,
    String,
    String,
);

type CandidateIndexTuple = (
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    String,
    String,
    String,
);

async fn full_db_snapshot(path: &Path) -> Value {
    let pool = evo_storage::sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    let objects: Vec<(String, String, String, String, String)> = evo_storage::sqlx::query_as(
        "SELECT namespace, kind, id, owner, body FROM objects ORDER BY namespace, kind, id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let deps: Vec<(String, String, String, String, String)> = evo_storage::sqlx::query_as(
        "SELECT namespace, src_kind, src_id, dst_kind, dst_id
         FROM dependencies ORDER BY namespace, src_kind, src_id, dst_kind, dst_id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let candidates: Vec<SnapshotCandidateRow> = evo_storage::sqlx::query_as(
        "SELECT namespace, candidate_id, parent_digest, bundle_digest, edit_manifest_digest,
                report_id, report_digest, profile_id, proposer_actor, state
         FROM view_candidate_index ORDER BY namespace, candidate_id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let audit: Vec<(i64, String)> =
        evo_storage::sqlx::query_as("SELECT seq, payload FROM audit ORDER BY seq")
            .fetch_all(&pool)
            .await
            .unwrap();
    let idempotency: Vec<(String, String, String, String)> = evo_storage::sqlx::query_as(
        "SELECT namespace, operation, request_key, subject_id
         FROM idempotency ORDER BY namespace, operation, request_key",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    pool.close().await;
    json!({
        "objects": objects,
        "dependencies": deps,
        "view_candidate_index": candidates,
        "audit": audit,
        "idempotency": idempotency,
    })
}

#[derive(Debug)]
struct CandidateIndexRow {
    candidate_id: String,
    parent_digest: String,
    bundle_digest: String,
    edit_manifest_digest: String,
    report_id: Option<String>,
    report_digest: Option<String>,
    profile_id: String,
    proposer_actor: String,
    state: String,
}

async fn query_candidate_index(path: &Path, namespace: &str) -> Vec<CandidateIndexRow> {
    let pool = evo_storage::sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    let rows: Vec<CandidateIndexTuple> = evo_storage::sqlx::query_as(
        "SELECT candidate_id, parent_digest, bundle_digest, edit_manifest_digest,
                report_id, report_digest, profile_id, proposer_actor, state
         FROM view_candidate_index WHERE namespace=? ORDER BY seq",
    )
    .bind(namespace)
    .fetch_all(&pool)
    .await
    .unwrap();
    pool.close().await;
    rows.into_iter()
        .map(
            |(
                candidate_id,
                parent_digest,
                bundle_digest,
                edit_manifest_digest,
                report_id,
                report_digest,
                profile_id,
                proposer_actor,
                state,
            )| CandidateIndexRow {
                candidate_id,
                parent_digest,
                bundle_digest,
                edit_manifest_digest,
                report_id,
                report_digest,
                profile_id,
                proposer_actor,
                state,
            },
        )
        .collect()
}

async fn count_release_stage_audits(path: &Path) -> i64 {
    let pool = evo_storage::sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    let count: i64 = evo_storage::sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit WHERE json_extract(payload, '$.operation') = 'release.candidate.stage'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    pool.close().await;
    count
}

async fn store_extra_trusted_run(store: &Store, host: &Context, id: &str, outcome: TraceOutcome) {
    let trace = OptimizationTrace {
        run_id: id.into(),
        parent_family: "family-extra".into(),
        source_digest: hash(id.as_bytes()),
        purpose: Purpose::Development,
        outcome,
        diagnosis: None,
        excerpt: id.into(),
        seed: 1,
    };
    store_trace_authority(
        store,
        host,
        &StoredTraceAuthority {
            schema_version: "rsia.optimization.source.v1".into(),
            record: StoredRunRecord {
                id: id.into(),
                body: id.as_bytes().to_vec(),
                parent_family: "family-extra".into(),
                task_origin: TaskOrigin::TrustedRun,
                execution_attestation: ExecutionAttestation::TrustedHost,
                purpose: Purpose::Development,
            },
            trace,
            excerpt_start: 0,
            excerpt_end: id.len(),
        },
    )
    .await
    .unwrap();
}

fn management_job_id_formula(
    namespace: &str,
    actor: &str,
    operation: &str,
    request_key: &str,
) -> String {
    let mut preimage = Vec::new();
    for (index, part) in [namespace, actor, operation, request_key]
        .iter()
        .enumerate()
    {
        if index > 0 {
            preimage.push(0);
        }
        preimage.extend_from_slice(part.as_bytes());
    }
    format!("management-job-{}", &hash(&preimage)[..24])
}

fn management_episode_id_formula(namespace: &str, actor: &str, job_id: &str) -> String {
    let identity = fingerprint(&(namespace, actor, job_id)).unwrap();
    format!("management-episode-{identity}")
}

/// A loopback OpenAI-compatible chat server that runs an optional hook on the
/// first request before replying with an improving edit for config_precedence.v1.
struct HookedScoringServer {
    endpoint: String,
    model: String,
    _handle: std::thread::JoinHandle<()>,
}

impl HookedScoringServer {
    fn new(
        model: &str,
        trigger_on_request: usize,
        on_trigger: Arc<dyn Fn() + Send + Sync + 'static>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!(
            "http://{}/v1/chat/completions",
            listener.local_addr().unwrap()
        );
        let model_name = model.to_owned();
        let seen = Arc::new(Mutex::new(0usize));
        let handle = std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut content_len = 0usize;
                let mut header_end = None;
                while let Ok(n) = stream.read(&mut tmp) {
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let headers = String::from_utf8_lossy(&buf[..pos]);
                        for line in headers.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(end) = header_end
                        && buf.len() >= end + content_len
                    {
                        break;
                    }
                }
                let Some(end) = header_end else { continue };
                let body: Value =
                    serde_json::from_slice(&buf[end..end + content_len]).unwrap_or(Value::Null);
                {
                    let mut count = seen.lock().unwrap();
                    *count += 1;
                    if *count == trigger_on_request {
                        on_trigger();
                    }
                }
                let batch: Value =
                    serde_json::from_str(body["messages"][1]["content"].as_str().unwrap()).unwrap();
                let source = batch["source_closure"][0].clone();
                let (id, field, counterexamples, text) = match batch["id"].as_str().unwrap() {
                    "reflection-failure" => (
                        "fix-rule",
                        "content",
                        json!([]),
                        "config_precedence.v1: highest_layer_first",
                    ),
                    "reflection-success" => (
                        "preserve-rule",
                        "applicability",
                        json!([source]),
                        " [fixture]",
                    ),
                    other => panic!("unexpected batch {other}"),
                };
                let content_json = json!([{
                    "id": id,
                    "hypothesis": "bounded fixture hypothesis",
                    "batch_ids": [batch["id"]],
                    "support": [source],
                    "counterexamples": counterexamples,
                    "dependencies": [source],
                    "edit": {
                        "field": field,
                        "operation": {
                            "op": "insert",
                            "at": "end",
                            "text": text
                        }
                    }
                }])
                .to_string();
                let resp_body = serde_json::to_vec(&json!({
                    "id": format!("hooked-resp-{}", hash(content_json.as_bytes())),
                    "model": model_name,
                    "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": content_json}}],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 50}
                }))
                .unwrap();
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_body.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(&resp_body);
                let _ = stream.flush();
            }
        });
        Self {
            endpoint,
            model: model.to_owned(),
            _handle: handle,
        }
    }
}

async fn install_registrations(
    store: &Store,
    admin: &Context,
    registrations: &BTreeMap<String, evo_storage::routing::ServiceRegistration>,
) {
    let mut s = store.session().await.unwrap();
    for (id, registration) in registrations {
        s.insert_service_registration(
            admin,
            id,
            &registration.registration_json,
            &registration.registration_digest,
            id,
            &hash(id.as_bytes()),
            1,
        )
        .await
        .unwrap();
    }
    s.commit().await.unwrap();
}

async fn build_hooked_routing(
    store: &Store,
    admin: &Context,
    namespace: &str,
    prefix: &str,
    server: &HookedScoringServer,
) -> (String, Arc<StageBrokerRouter>) {
    let mut prices = BTreeMap::new();
    let mut registrations = BTreeMap::new();
    for slot in ROUTED_SLOTS {
        let id = format!("{prefix}-{}", slot.replace('_', "-"));
        let ServiceRegisterRequest::Register(description) =
            parse_service_register_request(&json!({
                "request_key": format!("register-{id}"),
                "service_id": id,
                "protocol": "chat_completions_nonstream_v1",
                "endpoint": server.endpoint,
                "model": server.model,
                "credential_kind": "local_loopback",
                "credential_environment_key": null,
                "credential_principal": "fixture-account",
                "max_output_tokens": 64,
                "timeout_ms": 5_000,
                "price": {
                    "currency": "USD",
                    "input_micros_per_mtok": 1_000_000,
                    "output_micros_per_mtok": 2_000_000
                },
                "sampling_support": ["temperature_zero_v1"],
                "declared_default_effort": null,
            }))
            .unwrap()
        else {
            panic!("expected register request");
        };
        let record =
            registration_record(namespace, &description, &transport_code_digest()).unwrap();
        registrations.insert(
            id.clone(),
            evo_storage::routing::ServiceRegistration {
                registration_json: record.registration_json,
                registration_digest: record.registration_digest,
                model_digest: record.model_digest,
                retired: false,
            },
        );
        prices.insert(
            id,
            ServicePrice {
                input_micros_per_mtok: 1_000_000,
                output_micros_per_mtok: 2_000_000,
            },
        );
    }
    let stages: BTreeMap<&str, Value> = [
        "history_collection",
        "reflection",
        "merge",
        "ranking",
        "development_execution",
        "development_scoring",
        "practice",
        "consolidation",
        "guidance",
        "curriculum",
        "candidate_generation",
    ]
    .into_iter()
    .map(|stage| {
        let route = if ROUTED_SLOTS.contains(&stage) {
            json!({"mode": "service", "service_id": format!("{prefix}-{}", stage.replace('_', "-"))})
        } else {
            json!({"mode": "none"})
        };
        (stage, route)
    })
    .collect();
    let policy = RoutingPolicy::parse(
        &json!({
            "schema": "rsia.model_routing_policy.v1",
            "namespace": namespace,
            "sampling_profile": "temperature_zero_v1",
            "stages": stages,
        }),
        namespace,
    )
    .unwrap();
    let pricing_version = price_set_version(&policy, &prices).unwrap();
    install_registrations(store, admin, &registrations).await;
    let router = Arc::new(
        StageBrokerRouter::new(
            store.clone(),
            namespace,
            &policy,
            &registrations,
            StageBrokerAccount {
                billing_scope: "management-scope".into(),
                actor: "optimizer".into(),
                lease_seconds: 180,
            },
        )
        .unwrap(),
    );
    (pricing_version, router)
}

#[test]
fn x6_candidate_id_golden_vectors_and_credential_id_cases() {
    let raw = std::fs::read_to_string(norm_x6_candidate_id_path())
        .expect("frozen x6-candidate-id.json vector file must exist");
    let doc: Value = serde_json::from_str(&raw).unwrap();

    let cases = doc["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 6);
    for case in cases {
        let input = &case["input"];
        let expect = &case["expect"];
        let ns = input["namespace"].as_str().unwrap();
        let step = input["step"].as_u64().unwrap();
        let bundle_digest = input["bundle_digest"].as_str().unwrap();
        let op = input["operation"].as_str().unwrap();

        let episode_id = if op == "optimization.step" {
            let actor = input["actor"].as_str().unwrap();
            let request_key = input["request_key"].as_str().unwrap();
            let job_id = management_job_id_formula(ns, actor, op, request_key);
            assert_eq!(job_id, expect["job_id"].as_str().unwrap());
            let ep = management_episode_id_formula(ns, actor, &job_id);
            assert_eq!(ep, expect["episode_id"].as_str().unwrap());
            ep
        } else {
            assert_eq!(op, "exploration.step");
            let ep = input["world_id"].as_str().unwrap().to_owned();
            assert_eq!(ep, expect["episode_id"].as_str().unwrap());
            ep
        };

        let preimage = candidate_id_preimage_jcs(ns, &episode_id, step, bundle_digest).unwrap();
        assert_eq!(preimage, expect["preimage_jcs"].as_str().unwrap());

        let cid = derive_candidate_id(ns, &episode_id, step, bundle_digest).unwrap();
        assert_eq!(cid, expect["candidate_id"].as_str().unwrap());
        assert!(is_step_candidate_id_shape(&cid));

        let suffix = candidate_credential_suffix(&cid).unwrap();
        assert_eq!(suffix, expect["credential_suffix"].as_str().unwrap());

        let cred_id = bundle_credential_id(bundle_digest, Some(&cid)).unwrap();
        assert_eq!(cred_id, expect["credential_id"].as_str().unwrap());
        validate_bundle_credential_id(bundle_digest, Some(&cid), &cred_id).unwrap();
    }

    let cred_cases = doc["credential_id_cases"].as_array().unwrap();
    assert_eq!(cred_cases.len(), 6);
    for case in cred_cases {
        let name = case["case"].as_str().unwrap();
        let bundle_digest = case["bundle_digest"].as_str().unwrap();
        let candidate_id = case["candidate_id"].as_str();
        let actual_id = case["id"].as_str().unwrap();
        let expect = case["expect"].as_str().unwrap();

        let res = validate_bundle_credential_id(bundle_digest, candidate_id, actual_id);
        match expect {
            "accepted" => assert!(res.is_ok(), "case {name} should accept, got {res:?}"),
            "rejected" => {
                let err = res.expect_err(&format!("case {name} should reject"));
                assert!(
                    matches!(&err, Error::Conflict(msg) if !msg.contains("source_revoked")),
                    "case {name} must return Error::Conflict (not source_revoked), got {err:?}"
                );
            }
            other => panic!("unexpected expect value {other}"),
        }
    }
}

#[tokio::test]
async fn h2_11_4_improving_step_stages_candidate_binding_job_edge_sources_and_pending_view() {
    let _turn = routed_world::WorkspaceTurn::take();
    let table = RoutingTable::named("n", "score", "scoring", &ROUTED_SLOTS, 200, 1_000_000);
    let mut world = paid_world(
        &table.price_version(),
        ROUTED_CAP,
        &["run-failure", "run-success"],
    )
    .await;
    let host = Context::new("n", "host", Role::Host).unwrap();
    // Add an excluded trace (Incomplete) to source_selection to verify candidate.sources
    // carries ALL run_ids from source_selection, including excluded traces (plan2:D-123).
    store_extra_trusted_run(
        &world.store,
        &host,
        "run-excluded",
        TraceOutcome::Incomplete,
    )
    .await;
    let selection = SourceSelection {
        roots: vec![],
        run_ids: vec![
            "run-excluded".into(),
            "run-failure".into(),
            "run-success".into(),
        ],
        purpose: Purpose::Development,
        allow_model_excerpts: true,
    };
    store_source_selection(&world.store, &host, &selection)
        .await
        .unwrap();
    let selection_ref = format!("optgrant-{}", fingerprint(&selection).unwrap());
    world.request["source_selection_ref"] = json!(selection_ref);
    install_registrations(&world.store, &world.admin, &table.registrations).await;

    let runtime = ManagementOptimizationRuntime::routed(
        table.router(&world.store),
        paid_runner(&world.store),
        world.journal.clone(),
        RoutedOptimizationSettings {
            max_suggestions: 8,
            protected_ranges: vec![],
            allow_rank_call: true,
        },
    )
    .unwrap();
    let dispatcher = ManagementDispatcher::with_optimization_runtime(
        world.store.clone(),
        vec![world.admin.clone()],
        Some(runtime),
    )
    .unwrap();

    assert!(query_candidate_index(&world.path, "n").await.is_empty());

    let ManagementOutcome::Job(view) = dispatcher
        .execute(&world.admin, "optimization.step", world.request.clone())
        .await
        .unwrap()
    else {
        panic!("expected Job outcome");
    };
    let done = wait_terminal(&dispatcher, &world.admin, &view.id).await;
    assert_eq!(done.state, ManagementJobState::Succeeded, "{done:?}");
    assert!(table.services["reflection"].count() >= 1);
    assert!(
        !table.services["reflection"]
            .bodies
            .lock()
            .unwrap()
            .is_empty()
    );

    // Locate the TerminalCandidate stage fact and derive the expected candidate_id.
    let episode_id = management_episode_id_formula("n", world.admin.actor(), &done.id);
    let mut s = world.store.session().await.unwrap();
    let artifacts: Vec<Value> = s.list(&world.admin, "artifact").await.unwrap();
    let terminal_fact = artifacts
        .iter()
        .filter_map(|v| serde_json::from_value::<StageFact>(v.clone()).ok())
        .find(|f| f.kind == StageFactKind::TerminalCandidate && f.episode_id == episode_id)
        .expect("TerminalCandidate StageFact must be stored");
    let bundle_digest = terminal_fact.payload["bundle"]["digest"]
        .as_str()
        .unwrap()
        .to_owned();
    let expected_candidate_id = derive_candidate_id("n", &episode_id, 0, &bundle_digest).unwrap();
    assert!(is_step_candidate_id_shape(&expected_candidate_id));

    // Verify CurrentReleaseCandidateRecord persisted under exact derived candidate_id.
    let staged: CurrentReleaseCandidateRecord = s
        .need(&world.admin, "artifact", &expected_candidate_id)
        .await
        .unwrap();
    assert_eq!(staged.id, expected_candidate_id);
    assert_eq!(staged.bundle_digest, bundle_digest);
    assert_eq!(staged.parent_digest, world.compiler.profile.parent_digest);
    assert_eq!(staged.profile_id, world.compiler.profile.id);
    assert_eq!(staged.proposer_actor, world.journal.actor());
    assert_eq!(staged.environment_digest, world.compiler.environment_digest);
    assert_eq!(staged.revoke_watermark, world.compiler.revoke_watermark);
    let source_ids: Vec<&str> = staged.sources.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(
        source_ids,
        vec!["run-excluded", "run-failure", "run-success"]
    );

    // Verify compiler binding + bundle credential + job -> candidate edge.
    let binding_id = format!(
        "compiler-binding-{}",
        fingerprint(&(&expected_candidate_id, &bundle_digest)).unwrap()
    );
    assert!(
        s.get::<Value>(&world.admin, "artifact", &binding_id)
            .await
            .unwrap()
            .is_some(),
        "CurrentPersistedCompilerBinding must exist"
    );
    assert!(
        s.get::<Value>(
            &world.admin,
            "artifact",
            &format!("formal-bundle-{bundle_digest}")
        )
        .await
        .unwrap()
        .is_some(),
        "authenticated bundle credential must exist"
    );
    let dependents = s
        .dependents(&world.admin, "artifact", &expected_candidate_id)
        .await
        .unwrap();
    assert!(
        dependents.contains(&("job".into(), done.id.clone())),
        "job -> candidate dependency edge must exist, got {dependents:?}"
    );
    // Formal principal action must NOT be bound during step terminal staging (plan2:RV-32).
    let principal_id = format!(
        "principal-action-{}",
        fingerprint(&("artifact", &expected_candidate_id, "worker")).unwrap()
    );
    assert!(
        s.get::<Value>(&world.admin, "artifact", &principal_id)
            .await
            .unwrap()
            .is_none(),
        "step terminal staging must skip formal principal binding"
    );
    s.commit().await.unwrap();

    // Verify view_candidate_index row: state='pending', report_id=NULL, report_digest=NULL.
    let rows = query_candidate_index(&world.path, "n").await;
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.candidate_id, expected_candidate_id);
    assert_eq!(row.state, "pending");
    assert_eq!(row.report_id, None);
    assert_eq!(row.report_digest, None);
    assert_eq!(row.parent_digest, staged.parent_digest);
    assert_eq!(row.bundle_digest, staged.bundle_digest);
    assert_eq!(row.profile_id, staged.profile_id);
    assert_eq!(row.proposer_actor, staged.proposer_actor);
    let expected_manifest = evo_storage::projection::candidate_edit_manifest_digest(
        &staged.bundle.schema_version,
        &staged.bundle.parent_digest,
        &staged.bundle.origins,
        &staged.bundle.skill,
        &staged.bundle.improver,
        None,
    )
    .unwrap();
    assert_eq!(row.edit_manifest_digest, expected_manifest);
    assert!(
        projections_complete(&world.store).await.unwrap(),
        "live projection must keep projections_complete true without backfill"
    );
    assert_eq!(count_release_stage_audits(&world.path).await, 1);

    world.store.close().await;
}

#[tokio::test]
async fn h2_11_5_non_improving_step_keeps_incumbent_and_adds_zero_candidates_or_projection_rows() {
    let _turn = routed_world::WorkspaceTurn::take();
    // "flat" model produces `lowest_layer_first` which scores 0 (same as zero-skill parent).
    let table = RoutingTable::named("n", "flat", "flat", &ROUTED_SLOTS, 200, 1_000_000);
    let world = paid_world(
        &table.price_version(),
        ROUTED_CAP,
        &["run-failure", "run-success"],
    )
    .await;
    install_registrations(&world.store, &world.admin, &table.registrations).await;
    let runtime = ManagementOptimizationRuntime::routed(
        table.router(&world.store),
        paid_runner(&world.store),
        world.journal.clone(),
        RoutedOptimizationSettings {
            max_suggestions: 8,
            protected_ranges: vec![],
            allow_rank_call: true,
        },
    )
    .unwrap();
    let dispatcher = ManagementDispatcher::with_optimization_runtime(
        world.store.clone(),
        vec![world.admin.clone()],
        Some(runtime),
    )
    .unwrap();

    let ManagementOutcome::Job(view) = dispatcher
        .execute(&world.admin, "optimization.step", world.request.clone())
        .await
        .unwrap()
    else {
        panic!("expected Job outcome");
    };
    let done = wait_terminal(&dispatcher, &world.admin, &view.id).await;
    assert_eq!(done.state, ManagementJobState::Blocked, "{done:?}");
    assert_eq!(
        done.error_code.as_deref(),
        Some("keep_incumbent_not_improved")
    );

    assert!(
        query_candidate_index(&world.path, "n").await.is_empty(),
        "keep_incumbent_not_improved must add 0 view_candidate_index rows"
    );
    assert_eq!(count_release_stage_audits(&world.path).await, 0);
    let mut s = world.store.session().await.unwrap();
    let artifacts: Vec<Value> = s.list(&world.admin, "artifact").await.unwrap();
    assert!(
        !artifacts.iter().any(|v| {
            v.get("id")
                .and_then(|id| id.as_str())
                .is_some_and(is_step_candidate_id_shape)
        }),
        "non-improving step must persist 0 candidate records"
    );
    s.commit().await.unwrap();
    world.store.close().await;
}

#[tokio::test]
async fn h2_11_10_foreign_and_missing_ledger_calls_before_terminal_withhold_staging() {
    let _turn = routed_world::WorkspaceTurn::take();

    // Case A: foreign_ledger_call injected into the job's dispatch group before TerminalCandidate.
    {
        let pre_table = RoutingTable::named("n", "fgn", "scoring", &ROUTED_SLOTS, 200, 1_000_000);
        let world = paid_world(
            &pre_table.price_version(),
            ROUTED_CAP,
            &["run-failure", "run-success"],
        )
        .await;
        let job_id = management_job_id_formula(
            "n",
            world.admin.actor(),
            "optimization.step",
            world.request["request_key"].as_str().unwrap(),
        );
        let episode_id = management_episode_id_formula("n", world.admin.actor(), &job_id);
        let store_for_hook = world.store.clone();
        let ep_for_hook = episode_id.clone();
        let server = HookedScoringServer::new(
            "scoring-hooked-foreign",
            1,
            Arc::new(move || {
                let store = store_for_hook.clone();
                let ep = ep_for_hook.clone();
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(async move {
                    let worker = Context::new("n", "foreign-worker", Role::Worker).unwrap();
                    store
                        .reserve_budget_call(
                            &worker,
                            &BudgetCallReservation {
                                billing_scope: "management-scope".into(),
                                call_id: "foreign-call-before-terminal".into(),
                                dispatch_group_id: ep,
                                stage: BudgetStage::Reflection,
                                actual_input_digest: hash(b"foreign-input"),
                                request_artifact: None,
                                max_cost_micros: 1,
                                lease_token: "foreign-lease".into(),
                                lease_until: 101,
                                now: 100,
                            },
                        )
                        .await
                        .unwrap();
                });
            }),
        );
        let (_pv, router) =
            build_hooked_routing(&world.store, &world.admin, "n", "fgn", &server).await;
        let runtime = ManagementOptimizationRuntime::routed(
            router,
            paid_runner(&world.store),
            world.journal.clone(),
            RoutedOptimizationSettings {
                max_suggestions: 8,
                protected_ranges: vec![],
                allow_rank_call: true,
            },
        )
        .unwrap();
        let dispatcher = ManagementDispatcher::with_optimization_runtime(
            world.store.clone(),
            vec![world.admin.clone()],
            Some(runtime),
        )
        .unwrap();

        let ManagementOutcome::Job(view) = dispatcher
            .execute(&world.admin, "optimization.step", world.request.clone())
            .await
            .unwrap()
        else {
            panic!("expected Job");
        };
        assert_eq!(view.id, job_id);
        let done = wait_terminal(&dispatcher, &world.admin, &view.id).await;
        assert_eq!(done.state, ManagementJobState::Blocked, "{done:?}");
        assert_eq!(done.error_code.as_deref(), Some("foreign_ledger_call"));
        assert!(
            query_candidate_index(&world.path, "n").await.is_empty(),
            "foreign_ledger_call before TerminalCandidate must add 0 view_candidate_index rows"
        );
        assert_eq!(count_release_stage_audits(&world.path).await, 0);
        let pool =
            evo_storage::sqlx::SqlitePool::connect(&format!("sqlite://{}", world.path.display()))
                .await
                .unwrap();
        let unequal_audits: i64 = evo_storage::sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit WHERE json_extract(payload, '$.operation') = 'management.optimization.candidate_ledger_unequal'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(unequal_audits, 1);
        pool.close().await;
        // Confirm TerminalCandidate actually ran before withholding staging.
        let mut s = world.store.session().await.unwrap();
        let artifacts: Vec<Value> = s.list(&world.admin, "artifact").await.unwrap();
        assert!(
            artifacts
                .iter()
                .filter_map(|v| serde_json::from_value::<StageFact>(v.clone()).ok())
                .any(|f| f.kind == StageFactKind::TerminalCandidate),
            "Case A must reach TerminalCandidate before withholding staging"
        );
        s.commit().await.unwrap();
        world.store.close().await;
    }

    // Case B: ledger_call_missing (registered reflection row digest tampered before TerminalCandidate).
    {
        let pre_table = RoutingTable::named("n", "mis", "scoring", &ROUTED_SLOTS, 200, 1_000_000);
        let world = paid_world(
            &pre_table.price_version(),
            ROUTED_CAP,
            &["run-failure", "run-success"],
        )
        .await;
        let path_for_hook = world.path.clone();
        let server = HookedScoringServer::new(
            "scoring-hooked-missing",
            2,
            Arc::new(move || {
                let path = path_for_hook.clone();
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(async move {
                    let pool = evo_storage::sqlx::SqlitePool::connect(&format!(
                        "sqlite://{}",
                        path.display()
                    ))
                    .await
                    .unwrap();
                    // Alter the already-finalized first reflection call's actual_input_digest
                    // before TerminalCandidate so ledger check sees a mismatch -> ledger_call_missing.
                    let updated = evo_storage::sqlx::query(
                        "UPDATE root_budget_calls SET actual_input_digest = ?
                         WHERE stage = 'reflection' AND state = 'finalized'",
                    )
                    .bind(hash(b"tampered-reflection-digest"))
                    .execute(&pool)
                    .await
                    .unwrap()
                    .rows_affected();
                    assert!(updated >= 1, "expected finalized reflection budget row");
                    pool.close().await;
                });
            }),
        );
        let (_pv, router) =
            build_hooked_routing(&world.store, &world.admin, "n", "mis", &server).await;
        let runtime = ManagementOptimizationRuntime::routed(
            router,
            paid_runner(&world.store),
            world.journal.clone(),
            RoutedOptimizationSettings {
                max_suggestions: 8,
                protected_ranges: vec![],
                allow_rank_call: true,
            },
        )
        .unwrap();
        let dispatcher = ManagementDispatcher::with_optimization_runtime(
            world.store.clone(),
            vec![world.admin.clone()],
            Some(runtime),
        )
        .unwrap();

        let ManagementOutcome::Job(view) = dispatcher
            .execute(&world.admin, "optimization.step", world.request.clone())
            .await
            .unwrap()
        else {
            panic!("expected Job");
        };
        let done = wait_terminal(&dispatcher, &world.admin, &view.id).await;
        assert_eq!(done.state, ManagementJobState::Blocked, "{done:?}");
        assert_eq!(done.error_code.as_deref(), Some("ledger_call_missing"));
        assert!(
            query_candidate_index(&world.path, "n").await.is_empty(),
            "ledger_call_missing before TerminalCandidate must add 0 view_candidate_index rows"
        );
        assert_eq!(count_release_stage_audits(&world.path).await, 0);
        let pool =
            evo_storage::sqlx::SqlitePool::connect(&format!("sqlite://{}", world.path.display()))
                .await
                .unwrap();
        let unequal_audits: i64 = evo_storage::sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit WHERE json_extract(payload, '$.operation') = 'management.optimization.candidate_ledger_unequal'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(unequal_audits, 1);
        pool.close().await;
        let mut s = world.store.session().await.unwrap();
        let artifacts: Vec<Value> = s.list(&world.admin, "artifact").await.unwrap();
        assert!(
            artifacts
                .iter()
                .filter_map(|v| serde_json::from_value::<StageFact>(v.clone()).ok())
                .any(|f| f.kind == StageFactKind::TerminalCandidate),
            "Case B must reach TerminalCandidate before withholding staging"
        );
        s.commit().await.unwrap();
        world.store.close().await;
    }
}

#[tokio::test]
async fn h2_11_16_stage_current_enforces_step_candidate_id_rules_with_zero_writes() {
    let _turn = routed_world::WorkspaceTurn::take();
    let doc: Value =
        serde_json::from_str(&std::fs::read_to_string(norm_x6_candidate_id_path()).unwrap())
            .unwrap();
    let stage_cases = doc["stage_current_cases"].as_array().unwrap();
    assert_eq!(stage_cases.len(), 4);

    // Produce a genuine step-written candidate via improving optimization.step.
    let table = RoutingTable::named("n", "stg", "scoring", &ROUTED_SLOTS, 200, 1_000_000);
    let world = paid_world(
        &table.price_version(),
        ROUTED_CAP,
        &["run-failure", "run-success"],
    )
    .await;
    install_registrations(&world.store, &world.admin, &table.registrations).await;
    let runtime = ManagementOptimizationRuntime::routed(
        table.router(&world.store),
        paid_runner(&world.store),
        world.journal.clone(),
        RoutedOptimizationSettings {
            max_suggestions: 8,
            protected_ranges: vec![],
            allow_rank_call: true,
        },
    )
    .unwrap();
    let dispatcher = ManagementDispatcher::with_optimization_runtime(
        world.store.clone(),
        vec![world.admin.clone()],
        Some(runtime),
    )
    .unwrap();

    let ManagementOutcome::Job(view) = dispatcher
        .execute(&world.admin, "optimization.step", world.request.clone())
        .await
        .unwrap()
    else {
        panic!("expected Job");
    };
    let done = wait_terminal(&dispatcher, &world.admin, &view.id).await;
    assert_eq!(done.state, ManagementJobState::Succeeded, "{done:?}");
    assert!(table.services["reflection"].count() >= 1);
    assert!(
        !table.services["reflection"]
            .bodies
            .lock()
            .unwrap()
            .is_empty()
    );

    let rows = query_candidate_index(&world.path, "n").await;
    assert_eq!(rows.len(), 1);
    let step_cand_id = rows[0].candidate_id.clone();
    assert!(is_step_candidate_id_shape(&step_cand_id));

    let mut s = world.store.session().await.unwrap();
    let step_cand: CurrentReleaseCandidateRecord = s
        .need(&world.admin, "artifact", &step_cand_id)
        .await
        .unwrap();
    // Also compile an altered bundle for Case 3 (different content under same step_cand_id).
    let altered_bundle = compile_current_in_session(
        &mut s,
        &world.admin,
        &world.compiler,
        &SkillPatch {
            content: PatchOp::Set {
                value: "altered-skill-content".into(),
            },
            applicability: PatchOp::Set {
                value: "altered-applicability".into(),
            },
            counterexample: PatchOp::Set {
                value: "altered-counterexample".into(),
            },
            required_capabilities: PatchOp::Inherit,
            dependencies: PatchOp::Set {
                value: vec!["run-success".into()],
            },
        },
        &ImproverPatch::default(),
    )
    .await
    .unwrap();
    s.commit().await.unwrap();
    assert_ne!(altered_bundle.digest, step_cand.bundle_digest);

    // Case 1 (shaped-id-not-written-by-step): forged cand_<32hex> -> Conflict, 0 writes.
    let forged_id = stage_cases[0]["candidate_id"].as_str().unwrap();
    assert!(is_step_candidate_id_shape(forged_id));
    assert_ne!(forged_id, step_cand_id);
    let before_forged = full_db_snapshot(&world.path).await;
    let err = ReleaseStore::stage_current_bundle(
        &world.journal,
        &world.store,
        CurrentStageBundleRequest {
            candidate_id: forged_id.into(),
            bundle: step_cand.bundle.clone(),
            environment_digest: step_cand.environment_digest.clone(),
            proposer_actor: world.journal.actor().into(),
            sources: step_cand.sources.clone(),
            revoke_watermark: step_cand.revoke_watermark,
        },
    )
    .await
    .expect_err("forged step-shaped candidate id must be refused");
    assert!(matches!(err, Error::Conflict(_)), "got {err:?}");
    assert_eq!(full_db_snapshot(&world.path).await, before_forged);

    // Case 1b (adversarial): step-shaped record seeded directly in objects WITHOUT a step job edge
    // (and with a non-step job edge) must STILL be refused with 0 writes.
    let unlinked_id = "cand_11111111111111111111111111111111";
    let mut fake_record = step_cand.clone();
    fake_record.id = unlinked_id.into();
    {
        let mut s = world.store.session().await.unwrap();
        s.put(
            &world.admin,
            "artifact",
            unlinked_id,
            world.journal.actor(),
            &fake_record,
        )
        .await
        .unwrap();
        // Also link a valid non-step ManagementJobV2 (`development.control.register`)
        // to prove `candidate_written_by_step_in_session` enforces the operation check.
        let mut fake_job = done.clone();
        fake_job.id = "management-job-not-a-step".into();
        fake_job.operation = "development.control.register".into();
        fake_job.request_key = "fake-not-step".into();
        fake_job.optimization = None;
        let fake_job_json = serde_json::to_string(&fake_job).unwrap();
        assert!(
            evo_storage::decode_management_job(&fake_job_json).is_ok(),
            "non-step fixture job must decode cleanly as ManagementJobV2"
        );
        s.put(
            &world.admin,
            "job",
            "management-job-not-a-step",
            "admin",
            &fake_job,
        )
        .await
        .unwrap();
        s.put_edge(
            &world.admin,
            "job",
            "management-job-not-a-step",
            "artifact",
            unlinked_id,
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
    }
    let before_unlinked = full_db_snapshot(&world.path).await;
    let err = ReleaseStore::stage_current_bundle(
        &world.journal,
        &world.store,
        CurrentStageBundleRequest {
            candidate_id: unlinked_id.into(),
            bundle: step_cand.bundle.clone(),
            environment_digest: step_cand.environment_digest.clone(),
            proposer_actor: world.journal.actor().into(),
            sources: step_cand.sources.clone(),
            revoke_watermark: step_cand.revoke_watermark,
        },
    )
    .await
    .expect_err("step-shaped candidate linked only to non-step job must be refused");
    assert!(matches!(err, Error::Conflict(_)), "got {err:?}");
    assert_eq!(full_db_snapshot(&world.path).await, before_unlinked);

    // Case 2 (step-id-same-content): exact step-written candidate -> accepted.
    let re_staged = ReleaseStore::stage_current_bundle(
        &world.journal,
        &world.store,
        CurrentStageBundleRequest {
            candidate_id: step_cand_id.clone(),
            bundle: step_cand.bundle.clone(),
            environment_digest: step_cand.environment_digest.clone(),
            proposer_actor: world.journal.actor().into(),
            sources: step_cand.sources.clone(),
            revoke_watermark: step_cand.revoke_watermark,
        },
    )
    .await
    .expect("step-written candidate with identical content must be accepted");
    assert_eq!(re_staged.id, step_cand_id);
    assert_eq!(re_staged.bundle_digest, step_cand.bundle_digest);

    // Case 3 (step-id-different-content): altered bundle OR altered sources -> Conflict, 0 writes.
    let before_altered = full_db_snapshot(&world.path).await;
    let err_bundle = ReleaseStore::stage_current_bundle(
        &world.journal,
        &world.store,
        CurrentStageBundleRequest {
            candidate_id: step_cand_id.clone(),
            bundle: altered_bundle.clone(),
            environment_digest: step_cand.environment_digest.clone(),
            proposer_actor: world.journal.actor().into(),
            sources: step_cand.sources.clone(),
            revoke_watermark: step_cand.revoke_watermark,
        },
    )
    .await
    .expect_err("step-written candidate with altered bundle must be refused");
    assert!(
        matches!(err_bundle, Error::Conflict(_)),
        "got {err_bundle:?}"
    );
    assert_eq!(full_db_snapshot(&world.path).await, before_altered);

    let err_sources = ReleaseStore::stage_current_bundle(
        &world.journal,
        &world.store,
        CurrentStageBundleRequest {
            candidate_id: step_cand_id.clone(),
            bundle: step_cand.bundle.clone(),
            environment_digest: step_cand.environment_digest.clone(),
            proposer_actor: world.journal.actor().into(),
            sources: vec![step_cand.sources[0].clone()],
            revoke_watermark: step_cand.revoke_watermark,
        },
    )
    .await
    .expect_err("step-written candidate with altered sources must be refused");
    assert!(
        matches!(err_sources, Error::Conflict(_)),
        "got {err_sources:?}"
    );
    assert_eq!(full_db_snapshot(&world.path).await, before_altered);

    // Case 4 (operator-id-other-shape): "cand-operator-1" -> accepted and projected.
    let op_id = stage_cases[3]["candidate_id"].as_str().unwrap();
    assert!(!is_step_candidate_id_shape(op_id));
    let op_staged = ReleaseStore::stage_current_bundle(
        &world.journal,
        &world.store,
        CurrentStageBundleRequest {
            candidate_id: op_id.into(),
            bundle: altered_bundle,
            environment_digest: step_cand.environment_digest.clone(),
            proposer_actor: world.journal.actor().into(),
            sources: vec![TypedSourceRef {
                kind: "run".into(),
                id: "run-success".into(),
                content_digest: hash(b"run-success"),
            }],
            revoke_watermark: step_cand.revoke_watermark,
        },
    )
    .await
    .expect("non-step-shaped operator candidate id must be accepted");
    assert_eq!(op_staged.id, op_id);
    let rows_after = query_candidate_index(&world.path, "n").await;
    assert_eq!(rows_after.len(), 2);
    assert_eq!(rows_after[1].candidate_id, op_id);
    assert_eq!(rows_after[1].state, "pending");
    assert_eq!(rows_after[1].report_id, None);
    assert_eq!(rows_after[1].report_digest, None);

    world.store.close().await;
}

#[tokio::test]
async fn step_terminal_staging_unions_source_selection_and_step_control_in_use_sources() {
    let _turn = routed_world::WorkspaceTurn::take();
    let table = RoutingTable::named("n", "inu", "scoring", &ROUTED_SLOTS, 200, 1_000_000);
    let world = paid_world(
        &table.price_version(),
        ROUTED_CAP,
        &["run-failure", "run-success"],
    )
    .await;
    let host = Context::new("n", "host", Role::Host).unwrap();
    store_extra_trusted_run(&world.store, &host, "run-in-use", TraceOutcome::Success).await;
    store_extra_trusted_run(
        &world.store,
        &host,
        "run-unrelated-edge",
        TraceOutcome::Success,
    )
    .await;

    // Submit the v2 job without claiming it yet, then populate `in_use_source_ids`
    // on its persisted DevelopmentStepControlV1 (matching what admission writes when
    // in-use content sources are present) AND add a post-admission edge to
    // `run-unrelated-edge` to confirm terminal staging uses ONLY the frozen
    // `source_selection.run_ids ∪ step_control.in_use_source_ids` without edge traversal.
    let job_id = tokio::task::spawn_blocking({
        let store = world.store.clone();
        let admin = world.admin.clone();
        let req = world.request.clone();
        move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let job = rt.block_on(async {
                ManagementDispatcher::new(store, vec![admin.clone()])
                    .unwrap()
                    .submit(&admin, "optimization.step", req)
                    .await
                    .unwrap()
            });
            drop(rt);
            job.identity().id.to_owned()
        }
    })
    .await
    .unwrap();

    let sc_id = step_control_id(
        "n",
        "management-development",
        &StepControlOwner {
            kind: StepOwnerKind::Job,
            id: job_id.clone(),
        },
    )
    .unwrap();
    {
        let mut s = world.store.session().await.unwrap();
        let resolved = resolve_development_control_in_session(
            &mut s,
            &world.admin,
            &sc_id,
            ControlReadMode::AccountingReadOnly,
        )
        .await
        .unwrap();
        let mut step_ctrl: DevelopmentStepControlV1 = resolved.step_control.unwrap();
        step_ctrl.in_use_source_ids = vec!["run-in-use".into()];
        step_ctrl.source_ids = vec![
            "run-failure".into(),
            "run-in-use".into(),
            "run-success".into(),
        ];
        step_ctrl.validate().unwrap();
        let storage_key =
            evo_engine::development::storage_id(evo_engine::development::CONTROL_KIND, &sc_id)
                .unwrap();
        let mut envelope: Value = s
            .need(&world.admin, "artifact", &storage_key)
            .await
            .unwrap();
        envelope["payload"] = serde_json::to_value(&step_ctrl).unwrap();
        s.put(
            &world.admin,
            "artifact",
            &storage_key,
            world.admin.actor(),
            &envelope,
        )
        .await
        .unwrap();
        s.put_edge(&world.admin, "artifact", &storage_key, "run", "run-in-use")
            .await
            .unwrap();
        // Add an unrelated outgoing edge from run-success -> run-unrelated-edge;
        // terminal staging MUST NOT recompute edges and must exclude run-unrelated-edge.
        s.put_edge(
            &world.admin,
            "run",
            "run-success",
            "run",
            "run-unrelated-edge",
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
    }

    install_registrations(&world.store, &world.admin, &table.registrations).await;
    let runtime = ManagementOptimizationRuntime::routed(
        table.router(&world.store),
        paid_runner(&world.store),
        world.journal.clone(),
        RoutedOptimizationSettings {
            max_suggestions: 8,
            protected_ranges: vec![],
            allow_rank_call: true,
        },
    )
    .unwrap();
    let dispatcher = ManagementDispatcher::with_optimization_runtime(
        world.store.clone(),
        vec![world.admin.clone()],
        Some(runtime),
    )
    .unwrap();
    dispatcher.recover_pending().await.unwrap();
    let done = wait_terminal(&dispatcher, &world.admin, &job_id).await;
    assert_eq!(done.state, ManagementJobState::Succeeded, "{done:?}");

    let rows = query_candidate_index(&world.path, "n").await;
    assert_eq!(rows.len(), 1);
    let mut s = world.store.session().await.unwrap();
    let staged: CurrentReleaseCandidateRecord = s
        .need(&world.admin, "artifact", &rows[0].candidate_id)
        .await
        .unwrap();
    s.commit().await.unwrap();
    let source_ids: Vec<&str> = staged.sources.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(
        source_ids,
        vec!["run-failure", "run-in-use", "run-success"],
        "candidate.sources must equal exact union(source_selection.run_ids, step_control.in_use_source_ids) without terminal edge traversal"
    );
    world.store.close().await;
}

async fn fill_skill_capacity(store: &Store, admin: &Context, count: u64) {
    let mut s = store.session().await.unwrap();
    for i in 0..count {
        s.put(
            admin,
            "candidate",
            &format!("fill-skill-slot-{i}"),
            admin.actor(),
            &json!({ "proposal": { "kind": "skill" } }),
        )
        .await
        .unwrap();
    }
    s.commit().await.unwrap();
}

async fn budget_call_counts_and_charges(path: &Path) -> (i64, i64, Vec<(String, Option<i64>)>) {
    let pool = evo_storage::sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    let rows: Vec<(String, Option<i64>)> = evo_storage::sqlx::query_as(
        "SELECT state, actual_cost_micros FROM root_budget_calls ORDER BY billing_scope, call_id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    pool.close().await;
    let count = rows.len() as i64;
    let total_charged: i64 = rows.iter().filter_map(|(_, cost)| *cost).sum();
    (count, total_charged, rows)
}

async fn stage_facts_in_db(path: &Path) -> Vec<StageFact> {
    let pool = evo_storage::sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    let bodies: Vec<String> = evo_storage::sqlx::query_scalar(
        "SELECT body FROM objects \
         WHERE kind = 'artifact' \
           AND json_extract(body, '$.schema_version') = 'rsia.optimization.stage_fact.v1' \
         ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    pool.close().await;
    bodies
        .into_iter()
        .map(|body| serde_json::from_str::<StageFact>(&body).unwrap())
        .collect()
}

fn total_table_requests(table: &RoutingTable) -> usize {
    table.services.values().map(|svc| svc.count()).sum()
}

#[tokio::test]
async fn pre_reservation_skill_capacity_probe_blocks_with_zero_reservations_and_zero_requests() {
    let _turn = routed_world::WorkspaceTurn::take();
    let limit = evo_core::capacity::CapacityItem::Skill.limit();

    // Case 1: 1000/1000 skill slots occupied before job execution -> pre-first-reservation
    // read-only probe blocks with step_error_conflict, 0 reservations, 0 HTTP requests,
    // 0 stage facts, 0 candidate index rows, and KnownNone fee knowledge.
    let table_full = RoutingTable::named("n", "capfull", "scoring", &ROUTED_SLOTS, 200, 1_000_000);
    let world_full = paid_world(
        &table_full.price_version(),
        ROUTED_CAP,
        &["run-failure", "run-success"],
    )
    .await;
    fill_skill_capacity(&world_full.store, &world_full.admin, limit).await;
    install_registrations(
        &world_full.store,
        &world_full.admin,
        &table_full.registrations,
    )
    .await;
    let runtime_full = ManagementOptimizationRuntime::routed(
        table_full.router(&world_full.store),
        paid_runner(&world_full.store),
        world_full.journal.clone(),
        RoutedOptimizationSettings {
            max_suggestions: 8,
            protected_ranges: vec![],
            allow_rank_call: true,
        },
    )
    .unwrap();
    let dispatcher_full = ManagementDispatcher::with_optimization_runtime(
        world_full.store.clone(),
        vec![world_full.admin.clone()],
        Some(runtime_full),
    )
    .unwrap();
    let submitted = dispatcher_full
        .submit(
            &world_full.admin,
            "optimization.step",
            world_full.request.clone(),
        )
        .await
        .unwrap();
    let job_id = submitted.identity().id.to_owned();
    let done = wait_terminal(&dispatcher_full, &world_full.admin, &job_id).await;
    assert_eq!(done.state, ManagementJobState::Blocked, "{done:?}");
    assert_eq!(done.step, "step_error_conflict", "{done:?}");
    assert_eq!(
        done.error_code.as_deref(),
        Some("step_error_conflict"),
        "{done:?}"
    );
    assert!(done.result.is_none(), "{done:?}");
    assert!(done.optimization.is_none(), "{done:?}");

    let (call_count, total_charged, _) = budget_call_counts_and_charges(&world_full.path).await;
    assert_eq!(
        call_count, 0,
        "pre-reservation skill block must make 0 reservations"
    );
    assert_eq!(total_charged, 0);
    assert_eq!(
        total_table_requests(&table_full),
        0,
        "pre-reservation skill block must send 0 model HTTP requests"
    );
    assert!(
        stage_facts_in_db(&world_full.path).await.is_empty(),
        "pre-reservation skill block must commit 0 stage facts"
    );
    assert!(
        query_candidate_index(&world_full.path, "n")
            .await
            .is_empty(),
        "pre-reservation skill block must stage 0 candidates"
    );
    let view = dispatcher_full
        .status_view(&world_full.admin, &job_id)
        .await
        .unwrap();
    assert!(
        matches!(view.fee_knowledge, ManagementFeeKnowledge::KnownNone),
        "expected KnownNone fee_knowledge, got {:?}",
        view.fee_knowledge
    );
    world_full.store.close().await;

    // Case 2 (boundary): 999/1000 skill slots occupied -> probe admits and the step
    // runs cleanly to Succeeded, staging the 1000th skill candidate.
    let table_edge = RoutingTable::named("n", "capedge", "scoring", &ROUTED_SLOTS, 200, 1_000_000);
    let world_edge = paid_world(
        &table_edge.price_version(),
        ROUTED_CAP,
        &["run-failure", "run-success"],
    )
    .await;
    fill_skill_capacity(&world_edge.store, &world_edge.admin, limit - 1).await;
    install_registrations(
        &world_edge.store,
        &world_edge.admin,
        &table_edge.registrations,
    )
    .await;
    let runtime_edge = ManagementOptimizationRuntime::routed(
        table_edge.router(&world_edge.store),
        paid_runner(&world_edge.store),
        world_edge.journal.clone(),
        RoutedOptimizationSettings {
            max_suggestions: 8,
            protected_ranges: vec![],
            allow_rank_call: true,
        },
    )
    .unwrap();
    let dispatcher_edge = ManagementDispatcher::with_optimization_runtime(
        world_edge.store.clone(),
        vec![world_edge.admin.clone()],
        Some(runtime_edge),
    )
    .unwrap();
    let submitted = dispatcher_edge
        .submit(
            &world_edge.admin,
            "optimization.step",
            world_edge.request.clone(),
        )
        .await
        .unwrap();
    let done = wait_terminal(&dispatcher_edge, &world_edge.admin, submitted.identity().id).await;
    assert_eq!(done.state, ManagementJobState::Succeeded, "{done:?}");
    let rows = query_candidate_index(&world_edge.path, "n").await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].state, "pending");
    world_edge.store.close().await;
}

#[tokio::test]
async fn terminal_staging_failure_after_paid_calls_uses_distinct_error_code_and_replay_semantics() {
    let _turn = routed_world::WorkspaceTurn::take();
    let limit = evo_core::capacity::CapacityItem::Skill.limit();
    let table = RoutingTable::named("n", "capmid", "scoring", &ROUTED_SLOTS, 200, 1_000_000);
    let world = paid_world(
        &table.price_version(),
        ROUTED_CAP,
        &["run-failure", "run-success"],
    )
    .await;
    fill_skill_capacity(&world.store, &world.admin, limit - 1).await;
    install_registrations(&world.store, &world.admin, &table.registrations).await;
    let runtime = ManagementOptimizationRuntime::routed(
        table.router(&world.store),
        paid_runner(&world.store),
        world.journal.clone(),
        RoutedOptimizationSettings {
            max_suggestions: 8,
            protected_ranges: vec![],
            allow_rank_call: true,
        },
    )
    .unwrap();
    let dispatcher = ManagementDispatcher::with_optimization_runtime(
        world.store.clone(),
        vec![world.admin.clone()],
        Some(runtime),
    )
    .unwrap();

    // Hold the first reflection call: once it arrives, prepare_optimization has already
    // passed at 999/1000 and budget has been reserved; fill the 1000th skill slot mid-step.
    let (arrived, release) = table.services["reflection"].hold_next();
    let submitted = dispatcher
        .submit(&world.admin, "optimization.step", world.request.clone())
        .await
        .unwrap();
    let job_id = submitted.identity().id.to_owned();
    tokio::task::spawn_blocking(move || arrived.recv().unwrap())
        .await
        .unwrap();
    {
        let mut s = world.store.session().await.unwrap();
        s.put(
            &world.admin,
            "candidate",
            "fill-skill-slot-last",
            world.admin.actor(),
            &json!({ "proposal": { "kind": "skill" } }),
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
    }
    release.send(()).unwrap();

    let done = wait_terminal(&dispatcher, &world.admin, &job_id).await;
    assert_eq!(done.state, ManagementJobState::Blocked, "{done:?}");
    assert_eq!(done.step, "optimization_partial_commit", "{done:?}");
    assert_eq!(
        done.error_code.as_deref(),
        Some("blocked_partial_commit"),
        "post-spend terminal staging failure must report blocked_partial_commit, got {done:?}"
    );
    assert_ne!(done.error_code.as_deref(), Some("step_error_conflict"));
    assert_ne!(done.error_code.as_deref(), Some("conflict"));
    assert_ne!(done.error_code.as_deref(), Some("source_revoked"));
    assert!(done.result.is_none(), "{done:?}");

    // TerminalCandidate must have rolled back with zero staged candidates; StepCompleted
    // records the underlying step_error_conflict class while budget calls stayed finalized.
    assert!(
        query_candidate_index(&world.path, "n").await.is_empty(),
        "failed terminal staging must leave 0 view_candidate_index rows"
    );
    let facts = stage_facts_in_db(&world.path).await;
    assert!(
        !facts
            .iter()
            .any(|fact| fact.kind == StageFactKind::TerminalCandidate),
        "failed terminal staging must not persist TerminalCandidate"
    );
    let completed = facts
        .iter()
        .find(|fact| fact.kind == StageFactKind::StepCompleted)
        .expect("StepCompleted fact must be persisted");
    assert_eq!(completed.payload["status"], "rejected");
    let completed_class: StepTerminalClass =
        serde_json::from_value(completed.payload["class"].clone()).unwrap();
    assert_eq!(
        completed_class,
        StepTerminalClass::StepError {
            error: StepErrorKind::Conflict,
        }
    );
    assert_eq!(completed_class.code(), "step_error_conflict");

    let (calls_after_fail, charged_after_fail, rows_after_fail) =
        budget_call_counts_and_charges(&world.path).await;
    assert!(
        calls_after_fail > 0,
        "step must have reserved and settled calls"
    );
    assert!(charged_after_fail > 0, "step must have finalized spend > 0");
    assert!(
        rows_after_fail
            .iter()
            .all(|(state, cost)| state == "finalized" && cost.is_some()),
        "all step calls must be finalized: {rows_after_fail:?}"
    );
    let requests_after_fail = total_table_requests(&table);
    assert!(
        requests_after_fail > 0,
        "step must have dispatched model requests"
    );
    assert!(calls_after_fail >= requests_after_fail as i64);

    let view = dispatcher.status_view(&world.admin, &job_id).await.unwrap();
    match &view.fee_knowledge {
        ManagementFeeKnowledge::TrustedCalls(calls) => {
            let finalized_sum: i64 = calls.iter().filter_map(|c| c.actual_cost_micros).sum();
            assert_eq!(calls.len() as i64, calls_after_fail);
            assert_eq!(finalized_sum, charged_after_fail);
        }
        other => {
            panic!("expected TrustedCalls fee_knowledge after paid staging failure, got {other:?}")
        }
    }

    // Same request_key replay returns the exact recorded terminal job with 0 extra spend.
    let replayed = dispatcher
        .submit(&world.admin, "optimization.step", world.request.clone())
        .await
        .unwrap();
    assert_eq!(replayed.identity().id, job_id);
    assert_eq!(replayed.identity().state, ManagementJobState::Blocked);
    let replayed_v2 = match replayed {
        evo_engine::dispatch::VersionedManagementJob::V2(job) => job,
        _ => panic!("expected V2 management job"),
    };
    assert_eq!(
        replayed_v2.error_code.as_deref(),
        Some("blocked_partial_commit")
    );
    let (calls_after_replay, charged_after_replay, _) =
        budget_call_counts_and_charges(&world.path).await;
    assert_eq!(calls_after_replay, calls_after_fail);
    assert_eq!(charged_after_replay, charged_after_fail);
    assert_eq!(total_table_requests(&table), requests_after_fail);

    // New request_key while still 1000/1000 is blocked pre-reservation with 0 extra spend.
    let mut still_full_req = world.request.clone();
    still_full_req["request_key"] = json!("rk-retry-still-full");
    let still_full = dispatcher
        .submit(&world.admin, "optimization.step", still_full_req)
        .await
        .unwrap();
    let still_full_done = wait_terminal(&dispatcher, &world.admin, still_full.identity().id).await;
    assert_eq!(still_full_done.state, ManagementJobState::Blocked);
    assert_eq!(
        still_full_done.error_code.as_deref(),
        Some("step_error_conflict")
    );
    let (calls_after_full_retry, charged_after_full_retry, _) =
        budget_call_counts_and_charges(&world.path).await;
    assert_eq!(calls_after_full_retry, calls_after_fail);
    assert_eq!(charged_after_full_retry, charged_after_fail);
    assert_eq!(total_table_requests(&table), requests_after_fail);

    // Free 1 skill slot back to 999/1000, then retry with a new request_key: the fresh
    // job executes and pays for the entire step again and succeeds.
    {
        let pool =
            evo_storage::sqlx::SqlitePool::connect(&format!("sqlite://{}", world.path.display()))
                .await
                .unwrap();
        evo_storage::sqlx::query(
            "DELETE FROM objects WHERE namespace = 'n' AND kind = 'candidate' AND id = 'fill-skill-slot-last'",
        )
        .execute(&pool)
        .await
        .unwrap();
        pool.close().await;
    }
    let mut freed_req = world.request.clone();
    freed_req["request_key"] = json!("rk-retry-freed");
    let retried = dispatcher
        .submit(&world.admin, "optimization.step", freed_req)
        .await
        .unwrap();
    let retried_done = wait_terminal(&dispatcher, &world.admin, retried.identity().id).await;
    assert_eq!(
        retried_done.state,
        ManagementJobState::Succeeded,
        "{retried_done:?}"
    );
    let (calls_after_freed_retry, charged_after_freed_retry, _) =
        budget_call_counts_and_charges(&world.path).await;
    assert_eq!(
        calls_after_freed_retry,
        calls_after_fail * 2,
        "retrying with a new request_key must execute and reserve the entire step again"
    );
    assert_eq!(
        charged_after_freed_retry,
        charged_after_fail * 2,
        "retrying with a new request_key must pay for the entire step again"
    );
    assert_eq!(total_table_requests(&table), requests_after_fail * 2);
    assert_eq!(query_candidate_index(&world.path, "n").await.len(), 1);

    world.store.close().await;
}

#[tokio::test]
async fn restart_recovery_after_paid_compile_when_skill_capacity_fills_preserves_blocked_partial_commit()
 {
    let _turn = routed_world::WorkspaceTurn::take();
    let limit = evo_core::capacity::CapacityItem::Skill.limit();
    let table = RoutingTable::named("n", "caprec", "scoring", &ROUTED_SLOTS, 200, 1_000_000);
    let world = paid_world(
        &table.price_version(),
        ROUTED_CAP,
        &["run-failure", "run-success"],
    )
    .await;
    fill_skill_capacity(&world.store, &world.admin, limit - 1).await;
    install_registrations(&world.store, &world.admin, &table.registrations).await;
    let runtime = ManagementOptimizationRuntime::routed(
        table.router(&world.store),
        paid_runner(&world.store),
        world.journal.clone(),
        RoutedOptimizationSettings {
            max_suggestions: 8,
            protected_ranges: vec![],
            allow_rank_call: true,
        },
    )
    .unwrap();
    let dispatcher = ManagementDispatcher::with_optimization_runtime(
        world.store.clone(),
        vec![world.admin.clone()],
        Some(runtime),
    )
    .unwrap();

    // Run until Reflection settles and EditCompiled is committed, while filling the
    // 1000th skill slot mid-step so TerminalCandidate does not stage.
    let (arrived, release) = table.services["reflection"].hold_next();
    let submitted = dispatcher
        .submit(&world.admin, "optimization.step", world.request.clone())
        .await
        .unwrap();
    let job_id = submitted.identity().id.to_owned();
    tokio::task::spawn_blocking(move || arrived.recv().unwrap())
        .await
        .unwrap();
    {
        let mut s = world.store.session().await.unwrap();
        s.put(
            &world.admin,
            "candidate",
            "fill-skill-slot-last",
            world.admin.actor(),
            &json!({ "proposal": { "kind": "skill" } }),
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
    }
    release.send(()).unwrap();
    let initial = wait_terminal(&dispatcher, &world.admin, &job_id).await;
    assert_eq!(initial.state, ManagementJobState::Blocked, "{initial:?}");
    assert_eq!(
        initial.error_code.as_deref(),
        Some("blocked_partial_commit")
    );
    let requests_before_restart = total_table_requests(&table);
    let (calls_before_restart, charged_before_restart, _) =
        budget_call_counts_and_charges(&world.path).await;

    // Simulate a crash right after EditCompiled + finalized Reflection calls and before
    // StepCompleted or the terminal job transition persisted.
    let mut crashed_job = initial.clone();
    crashed_job.state = ManagementJobState::Running;
    crashed_job.step = "claimed".into();
    crashed_job.result = None;
    crashed_job.error_code = None;
    crashed_job.pending_terminal_state = None;
    crashed_job.finished_at = None;
    if let Some(opt) = crashed_job.optimization.as_mut() {
        opt.stages.retain(|stage| stage.kind != "step_completed");
    }
    {
        let mut s = world.store.session().await.unwrap();
        s.put(
            &world.admin,
            "job",
            &crashed_job.id,
            world.admin.actor(),
            &crashed_job,
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
    }

    // Restart with a fresh dispatcher while skill capacity is still 1000/1000: recovery
    // must preserve blocked_partial_commit + TrustedCalls with zero new requests/spend.
    let restart_runtime = ManagementOptimizationRuntime::routed(
        table.router(&world.store),
        paid_runner(&world.store),
        world.journal.clone(),
        RoutedOptimizationSettings {
            max_suggestions: 8,
            protected_ranges: vec![],
            allow_rank_call: true,
        },
    )
    .unwrap();
    let restarted = ManagementDispatcher::with_optimization_runtime(
        world.store.clone(),
        vec![world.admin.clone()],
        Some(restart_runtime),
    )
    .unwrap();
    assert_eq!(restarted.recover_pending().await.unwrap(), 1);
    let recovered = wait_terminal(&restarted, &world.admin, &job_id).await;
    assert_eq!(
        recovered.state,
        ManagementJobState::Blocked,
        "{recovered:?}"
    );
    assert_eq!(recovered.step, "optimization_partial_commit");
    assert_eq!(
        recovered.error_code.as_deref(),
        Some("blocked_partial_commit")
    );
    assert_eq!(total_table_requests(&table), requests_before_restart);
    let (calls_after_restart, charged_after_restart, _) =
        budget_call_counts_and_charges(&world.path).await;
    assert_eq!(calls_after_restart, calls_before_restart);
    assert_eq!(charged_after_restart, charged_before_restart);
    let view = restarted.status_view(&world.admin, &job_id).await.unwrap();
    assert!(
        matches!(view.fee_knowledge, ManagementFeeKnowledge::TrustedCalls(ref calls) if !calls.is_empty()),
        "recovered post-compile job must retain TrustedCalls fee_knowledge, got {:?}",
        view.fee_knowledge
    );

    world.store.close().await;
}
