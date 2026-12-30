//! `optimization.step` over routed reflection and ranking services, each behind
//! its own loopback fixture (plan2:H2-05, plan2:D-120). No external provider or
//! payment.
// The suites that share it use more of it than this one does.
#[allow(dead_code)]
#[path = "support/routed_world.rs"]
mod routed_world;
#[path = "support/trusted_compiler_inputs.rs"]
mod trusted_compiler_inputs;

use evo_core::hash;
use evo_engine::dispatch::{ManagementDispatcher, ManagementJobState, VersionedManagementJob};
use evo_engine::optimization::{
    ManagementOptimizationRuntime, RANKING_CONTRACT_V1, RoutedOptimizationSettings,
};
use evo_engine::service_registration::{
    ServiceRegisterRequest, parse_service_register_request, registration_record,
    transport_code_digest,
};
use routed_world::{ROUTED_CAP, ROUTED_SLOTS, RoutingTable, paid_runner, paid_world};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

type Answer = fn(&Value) -> String;

/// A loopback endpoint that answers as `model` with what `answer` says and
/// records every request body.
fn serve(model: &'static str, answer: Answer) -> (String, Arc<Mutex<Vec<Value>>>) {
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
                                       "text": format!(" [{index}]")}},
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

#[tokio::test]
async fn a_routed_step_ranks_a_pool_over_four_once_and_runs_to_its_end() {
    let mut table = RoutingTable::named("n", "ranked", "ranked", &ROUTED_SLOTS, 200, 1_500_000);
    let (reflection, reflected) = serve("ranked-reflection", three_suggestions);
    let (ranking, ranked) = serve("ranked-ranking", one_of_each_batch);
    reroute(&mut table, "reflection", &reflection);
    reroute(&mut table, "ranking", &ranking);
    let world = paid_world(
        &table.price_version(),
        ROUTED_CAP,
        &["run-failure", "run-success"],
    )
    .await;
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
    let submitted = dispatcher
        .submit(&world.admin, "optimization.step", world.request.clone())
        .await
        .unwrap();
    let id = submitted.identity().id.to_owned();
    let start = Instant::now();
    let job = loop {
        let VersionedManagementJob::V2(job) = dispatcher.status(&world.admin, &id).await.unwrap()
        else {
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
    };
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
    let ranked = ranked.lock().unwrap();
    assert_eq!(ranked.len(), 1);
    let last = ranked[0]["messages"].as_array().unwrap().last().unwrap();
    assert_eq!(
        (last["role"].as_str(), last["content"].as_str()),
        (Some("system"), Some(RANKING_CONTRACT_V1))
    );
}
