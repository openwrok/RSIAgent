//! `optimization.step` over routed reflection and ranking services, each behind
//! its own loopback fixture (plan2:H2-05, plan2:D-120). No external provider or
//! payment.
// The suites that share it use more of it than this one does.
#[allow(dead_code)]
#[path = "support/routed_world.rs"]
mod routed_world;
#[path = "support/trusted_compiler_inputs.rs"]
mod trusted_compiler_inputs;

use evo_core::{Context, Role, hash};
use evo_engine::dispatch::{ManagementDispatcher, ManagementJobState, VersionedManagementJob};
use evo_engine::optimization::{
    ManagementOptimizationRuntime, RANKING_CONTRACT_V1, RoutedOptimizationSettings,
};
use evo_engine::service_registration::{
    ServiceRegisterRequest, parse_service_register_request, registration_record,
    transport_code_digest,
};
use evo_storage::Store;
use evo_storage::budget::parse_root_budget_amend;
use evo_storage::sqlx::{self, Connection};
use routed_world::{PaidWorld, ROUTED_CAP, ROUTED_SLOTS, RoutingTable, paid_runner, paid_world};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// A loopback endpoint that answers as `model` with what `answer` says and
/// records every request body.
fn serve(
    model: &'static str,
    answer: impl Fn(&Value) -> String + Send + 'static,
) -> (String, Arc<Mutex<Vec<Value>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!(
        "http://{}/v1/chat/completions",
        listener.local_addr().unwrap()
    );
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let seen = bodies.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut bytes = Vec::new();
            let mut buffer = [0; 4096];
            let request: Value = loop {
                let n = stream.read(&mut buffer).unwrap_or(0);
                bytes.extend_from_slice(&buffer[..n]);
                let text = String::from_utf8_lossy(&bytes);
                let body = text.split_once("\r\n\r\n").and_then(|(head, body)| {
                    let length = head
                        .lines()
                        .filter_map(|line| line.split_once(':'))
                        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                        .and_then(|(_, value)| value.trim().parse::<usize>().ok())?;
                    (body.len() >= length).then(|| serde_json::from_str(body).unwrap())
                });
                if let Some(body) = body {
                    break body;
                }
                assert!(n > 0, "request ended early");
            };
            let count = {
                let mut seen = seen.lock().unwrap();
                seen.push(request.clone());
                seen.len()
            };
            let body = json!({
                "id": format!("chatcmpl-{model}-{count}"),
                "model": model,
                "choices": [{"message": {"content": answer(&request)},
                             "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 3, "completion_tokens": 5},
            })
            .to_string();
            let _ = write!(
                stream,
                "HTTP/1.1 200 X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (endpoint, bodies)
}

/// Three suggestions for each batch, so that the two batches leave six.
fn three_suggestions(request: &Value) -> String {
    let batch: Value =
        serde_json::from_str(request["messages"][1]["content"].as_str().unwrap()).unwrap();
    let source = batch["source_closure"][0].clone();
    let (field, counterexamples) = match batch["id"].as_str().unwrap() {
        "reflection-failure" => ("content", json!([])),
        "reflection-success" => ("applicability", json!([source])),
        other => panic!("unexpected batch {other}"),
    };
    let items: Vec<Value> = (0..3)
        .map(|index| {
            json!({
                "id": format!("edit-{index}"),
                "hypothesis": "bounded fixture hypothesis",
                "batch_ids": [batch["id"]],
                "support": [source],
                "counterexamples": counterexamples,
                "dependencies": [source],
                "edit": {"field": field,
                         "operation": {"op": "insert", "at": "end",
                                       // A body the config evaluator can run, and that
                                       // does not score.
                                       "text": if field == "content" {
                                           format!("\nconfig_precedence.v1: lowest_layer_first\n[{index}]")
                                       } else {
                                           format!(" [{index}]")
                                       }}},
            })
        })
        .collect();
    Value::Array(items).to_string()
}

fn one_of_each_batch(_: &Value) -> String {
    json!(["reflection-failure:edit-0", "reflection-success:edit-1"]).to_string()
}

/// Puts the service of `slot` behind an endpoint of this file.
fn reroute(table: &mut RoutingTable, slot: &str, endpoint: &str) {
    let id = format!("ranked-{slot}");
    let stored: Value = serde_json::from_str(&table.registrations[&id].registration_json).unwrap();
    let mut request = stored.as_object().unwrap().clone();
    for key in [
        "schema",
        "model_digest",
        "pricing_version",
        "transport_code_digest",
    ] {
        request.remove(key);
    }
    request.insert("request_key".into(), json!(format!("register-{id}")));
    request.insert("endpoint".into(), json!(endpoint));
    let ServiceRegisterRequest::Register(description) =
        parse_service_register_request(&Value::Object(request)).unwrap()
    else {
        panic!("registration expected")
    };
    let record = registration_record("n", &description, &transport_code_digest()).unwrap();
    let registration = table.registrations.get_mut(&id).unwrap();
    registration.registration_json = record.registration_json;
    registration.registration_digest = record.registration_digest;
    registration.model_digest = record.model_digest;
}

/// A step ready to be submitted to routed services, and what its reflection and
/// ranking fixtures have received.
struct Routed {
    world: PaidWorld,
    dispatcher: ManagementDispatcher,
    reflected: Arc<Mutex<Vec<Value>>>,
    ranked: Arc<Mutex<Vec<Value>>>,
}

async fn routed(cap: i64, reflect: impl Fn(&Value) -> String + Send + 'static) -> Routed {
    let mut table = RoutingTable::named("n", "ranked", "ranked", &ROUTED_SLOTS, 200, 1_500_000);
    let (reflection, reflected) = serve("ranked-reflection", reflect);
    let (ranking, ranked) = serve("ranked-ranking", one_of_each_batch);
    reroute(&mut table, "reflection", &reflection);
    reroute(&mut table, "ranking", &ranking);
    let mut world = paid_world(&table.price_version(), cap, &["run-failure", "run-success"]).await;
    world._dir.take_turn();
    let mut session = world.store.session().await.unwrap();
    for (id, registration) in &table.registrations {
        session
            .insert_service_registration(
                &world.admin,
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
    session.commit().await.unwrap();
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
    Routed {
        world,
        dispatcher,
        reflected,
        ranked,
    }
}

async fn ended(
    dispatcher: &ManagementDispatcher,
    admin: &Context,
    id: &str,
) -> evo_storage::ManagementJobV2 {
    let start = Instant::now();
    loop {
        let VersionedManagementJob::V2(job) = dispatcher.status(admin, id).await.unwrap() else {
            panic!("expected a current job")
        };
        if !matches!(
            job.state,
            ManagementJobState::Queued | ManagementJobState::Running | ManagementJobState::Draining
        ) {
            break job;
        }
        assert!(start.elapsed() < Duration::from_secs(60), "{job:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Runs one step with `reflect` behind the reflection service, lets `during`
/// act while it runs, and checks that it ran to its end with one ranking call.
async fn ranked_step<F: std::future::Future<Output = ()>>(
    reflect: impl Fn(&Value) -> String + Send + 'static,
    during: impl FnOnce(Store) -> F,
) -> PaidWorld {
    let Routed {
        world,
        dispatcher,
        reflected,
        ranked,
    } = routed(ROUTED_CAP, reflect).await;
    let submitted = dispatcher
        .submit(&world.admin, "optimization.step", world.request.clone())
        .await
        .unwrap();
    let id = submitted.identity().id.to_owned();
    during(world.store.clone()).await;
    let job = ended(&dispatcher, &world.admin, &id).await;
    // The step ran to its end: the fixture's candidate does not beat the incumbent.
    assert_eq!(
        (job.state, job.step.as_str(), job.error_code.as_deref()),
        (
            ManagementJobState::Blocked,
            "optimization_completed",
            Some("keep_incumbent_not_improved")
        )
    );
    assert_eq!(reflected.lock().unwrap().len(), 2);
    let ranked = ranked.lock().unwrap().clone();
    assert_eq!(ranked.len(), 1);
    let last = ranked[0]["messages"].as_array().unwrap().last().unwrap();
    assert_eq!(
        (last["role"].as_str(), last["content"].as_str()),
        (Some("system"), Some(RANKING_CONTRACT_V1))
    );
    world
}

#[tokio::test]
async fn a_routed_step_ranks_a_pool_over_four_once_and_runs_to_its_end() {
    ranked_step(three_suggestions, |_| async {}).await;
}

/// The cap shrinks while a reflection is in flight: what is already held stays,
/// and the ranking call reserves at the new cap.
#[tokio::test]
async fn a_cap_tightened_during_reflection_bounds_the_ranking_reservation() {
    let tightened = ROUTED_CAP / 2;
    let (arrived, in_flight) = channel::<()>();
    let (release, released) = channel::<()>();
    let count = AtomicUsize::new(0);
    let reflect = move |request: &Value| {
        if count.fetch_add(1, Ordering::SeqCst) == 1 {
            arrived.send(()).unwrap();
            released.recv().unwrap();
        }
        three_suggestions(request)
    };
    let world = ranked_step(reflect, |store| async move {
        tokio::task::spawn_blocking(move || in_flight.recv().unwrap())
            .await
            .unwrap();
        let request = parse_root_budget_amend(&json!({
            "request_key": "tighten",
            "billing_scope": "management-scope",
            "reason": "shrink",
            "new_per_call_cap_micros": tightened,
        }))
        .unwrap();
        let admin = Context::new("n", "admin", Role::Admin).unwrap();
        let mut session = store.session().await.unwrap();
        session
            .amend_root_budget(&admin, &request, 10)
            .await
            .unwrap();
        session.commit().await.unwrap();
        release.send(()).unwrap();
    })
    .await;
    let mut sql = sqlx::SqliteConnection::connect_with(
        &sqlx::sqlite::SqliteConnectOptions::new().filename(&world.path),
    )
    .await
    .unwrap();
    let held: Vec<(String, i64)> = sqlx::query_as(
        "SELECT stage, reserved_micros FROM root_budget_calls
         WHERE stage IN ('reflection','ranking') ORDER BY stage, reserved_micros",
    )
    .fetch_all(&mut sql)
    .await
    .unwrap();
    assert_eq!(
        held,
        [
            ("ranking".to_string(), tightened),
            ("reflection".to_string(), ROUTED_CAP),
            ("reflection".to_string(), ROUTED_CAP),
        ]
    );
}

/// A cap that does not cover the worst case of the first reflection ends the job
/// there, with nothing reserved or sent.
#[tokio::test]
async fn a_cap_under_the_worst_case_blocks_the_job_before_any_request() {
    let Routed {
        world,
        dispatcher,
        reflected,
        ranked,
    } = routed(1, three_suggestions).await;
    let submitted = dispatcher
        .submit(&world.admin, "optimization.step", world.request.clone())
        .await
        .unwrap();
    let job = ended(&dispatcher, &world.admin, submitted.identity().id).await;
    assert_eq!(
        (job.state, job.step.as_str(), job.error_code.as_deref()),
        (
            ManagementJobState::Blocked,
            "optimization_completed",
            Some("model_rejected_unauthorized")
        )
    );
    assert!(reflected.lock().unwrap().is_empty());
    assert!(ranked.lock().unwrap().is_empty());
    let mut sql = sqlx::SqliteConnection::connect_with(
        &sqlx::sqlite::SqliteConnectOptions::new().filename(&world.path),
    )
    .await
    .unwrap();
    let rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM root_budget_calls WHERE stage IN ('reflection','ranking')",
    )
    .fetch_one(&mut sql)
    .await
    .unwrap();
    assert_eq!(rows, 0);
}
