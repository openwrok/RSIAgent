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
use evo_engine::dispatch::{
    ManagementDispatcher, ManagementJobState, ManagementPendingTerminalState,
    VersionedManagementJob,
};
use evo_engine::optimization::{
    ManagementOptimizationRuntime, OPTIMIZATION_STAGE_FACT_SCHEMA,
    OPTIMIZATION_STAGE_FACT_SCHEMA_V2, OptimizationJournalStage, RANKING_CONTRACT_V1,
    RoutedOptimizationSettings, StageFact, StageFactKind,
};
use evo_engine::service_registration::{
    ServiceRegisterRequest, parse_service_register_request, registration_record,
    transport_code_digest,
};
use evo_storage::Store;
use evo_storage::budget::parse_root_budget_amend;
use evo_storage::sqlx::{self, Connection, Row};
use routed_world::{PaidWorld, ROUTED_CAP, ROUTED_SLOTS, RoutingTable, paid_runner, paid_world};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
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

/// A loopback endpoint that reads each request body and either writes `bytes`
/// or drops the socket without writing a response (`None`).
fn serve_raw(
    respond: impl Fn(&Value) -> Option<String> + Send + 'static,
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
            seen.lock().unwrap().push(request.clone());
            if let Some(raw) = respond(&request) {
                let _ = stream.write_all(raw.as_bytes());
            }
        }
    });
    (endpoint, bodies)
}

async fn load_stage_facts(store: &Store) -> Vec<StageFact> {
    let worker = Context::new("n", "optimizer", Role::Worker).unwrap();
    let mut session = store.session().await.unwrap();
    let values = session.list::<Value>(&worker, "artifact").await.unwrap();
    session.commit().await.unwrap();
    values
        .into_iter()
        .filter(|value| {
            matches!(
                value.get("schema_version").and_then(Value::as_str),
                Some(OPTIMIZATION_STAGE_FACT_SCHEMA | OPTIMIZATION_STAGE_FACT_SCHEMA_V2)
            )
        })
        .map(|value| serde_json::from_value::<StageFact>(value).unwrap())
        .collect()
}

async fn assert_no_table_or_file_contains(path: &Path, needle: &str) {
    let mut sql = sqlx::SqliteConnection::connect_with(
        &sqlx::sqlite::SqliteConnectOptions::new().filename(path),
    )
    .await
    .unwrap();
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )
    .fetch_all(&mut sql)
    .await
    .unwrap();
    for table in tables {
        let cols: Vec<String> = sqlx::query("SELECT name FROM pragma_table_info(?)")
            .bind(&table)
            .fetch_all(&mut sql)
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.get::<String, _>(0))
            .collect();
        for col in cols {
            let query = format!("SELECT CAST(\"{col}\" AS BLOB) FROM \"{table}\"");
            let values: Vec<Option<Vec<u8>>> = sqlx::query_scalar(sqlx::AssertSqlSafe(query))
                .fetch_all(&mut sql)
                .await
                .unwrap();
            for value in values.into_iter().flatten() {
                assert!(
                    !value.windows(needle.len()).any(|w| w == needle.as_bytes()),
                    "table {table}.{col} leaked provider text {needle:?}"
                );
            }
        }
    }
    for suffix in ["", "-wal", "-shm"] {
        let file = Path::new(&format!("{}{suffix}", path.display())).to_path_buf();
        if let Ok(bytes) = std::fs::read(&file) {
            assert!(
                !bytes.windows(needle.len()).any(|w| w == needle.as_bytes()),
                "database file {} leaked provider text {needle:?}",
                file.display()
            );
        }
    }
}

async fn setup_routed_with(
    reflect: impl Fn(&Value) -> Option<String> + Send + 'static,
    rank: impl Fn(&Value) -> Option<String> + Send + 'static,
) -> (
    PaidWorld,
    ManagementDispatcher,
    Arc<Mutex<Vec<Value>>>,
    Arc<Mutex<Vec<Value>>>,
) {
    let mut table = RoutingTable::named("n", "ranked", "ranked", &ROUTED_SLOTS, 200, 1_500_000);
    let (reflection, reflected) = serve_raw(reflect);
    let (ranking, ranked) = serve_raw(rank);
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
    (world, dispatcher, reflected, ranked)
}

async fn wait_job(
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

async fn wait_job_step_done(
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
        ) || (job.state == ManagementJobState::Draining && job.step == "optimization_completed")
        {
            break job;
        }
        assert!(start.elapsed() < Duration::from_secs(60), "{job:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn ok_reflection_http(request: &Value, count: usize) -> String {
    let body = json!({
        "id": format!("chatcmpl-ranked-reflection-{count}"),
        "model": "ranked-reflection",
        "choices": [{"message": {"content": three_suggestions(request)},
                     "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 3, "completion_tokens": 5},
    })
    .to_string();
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

#[tokio::test]
async fn routed_ranking_provider_faults_record_uncertain_facts_and_leak_no_provider_words() {
    let cases: [(&str, Option<String>, &str); 6] = [
        (
            "http-429",
            Some(
                "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 42\r\nConnection: close\r\n\r\n{\"error\":\"PROVIDER-CANARY-429-RATE-LIMIT\"}"
                    .into(),
            ),
            "PROVIDER-CANARY-429-RATE-LIMIT",
        ),
        (
            "http-503",
            Some(
                "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 41\r\nConnection: close\r\n\r\n{\"error\":\"PROVIDER-CANARY-503-BACK-OFF!\"}"
                    .into(),
            ),
            "PROVIDER-CANARY-503-BACK-OFF!",
        ),
        (
            "http-529",
            Some(
                "HTTP/1.1 529 Overloaded\r\nContent-Length: 41\r\nConnection: close\r\n\r\n{\"error\":\"PROVIDER-CANARY-529-OVERLOAD!\"}"
                    .into(),
            ),
            "PROVIDER-CANARY-529-OVERLOAD!",
        ),
        (
            "content-filter",
            {
                let body = json!({
                    "id": "chatcmpl-ranked-ranking-cf",
                    "model": "ranked-ranking",
                    "choices": [{"message": {"content": "PROVIDER-CANARY-CONTENT-FILTER"},
                                 "finish_reason": "content_filter"}],
                    "usage": {"prompt_tokens": 3, "completion_tokens": 5},
                })
                .to_string();
                Some(format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                ))
            },
            "PROVIDER-CANARY-CONTENT-FILTER",
        ),
        (
            "model-mismatch",
            {
                let body = json!({
                    "id": "chatcmpl-ranked-ranking-mm",
                    "model": "wrong-model-PROVIDER-CANARY-MODEL-MISMATCH",
                    "choices": [{"message": {"content": "PROVIDER-CANARY-MODEL-MISMATCH"},
                                 "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 3, "completion_tokens": 5},
                })
                .to_string();
                Some(format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                ))
            },
            "PROVIDER-CANARY-MODEL-MISMATCH",
        ),
        ("disconnect", None, "PROVIDER-CANARY-DISCONNECT"),
    ];

    for (label, raw_response, canary) in cases {
        let reflect_count = AtomicUsize::new(0);
        let response_clone = raw_response.clone();
        let (world, dispatcher, reflected, ranked) = setup_routed_with(
            move |req| {
                Some(ok_reflection_http(
                    req,
                    reflect_count.fetch_add(1, Ordering::SeqCst) + 1,
                ))
            },
            move |_| response_clone.clone(),
        )
        .await;
        let submitted = dispatcher
            .submit(&world.admin, "optimization.step", world.request.clone())
            .await
            .unwrap();
        let job = wait_job_step_done(&dispatcher, &world.admin, submitted.identity().id).await;
        assert_eq!(
            (
                job.state,
                job.pending_terminal_state,
                job.step.as_str(),
                job.error_code.as_deref()
            ),
            (
                ManagementJobState::Draining,
                Some(ManagementPendingTerminalState::Blocked),
                "optimization_completed",
                Some("model_usage_unknown"),
            ),
            "{label}: {job:?}"
        );
        assert_eq!(reflected.lock().unwrap().len(), 2, "{label}");
        assert_eq!(ranked.lock().unwrap().len(), 1, "{label}");

        let mut sql = sqlx::SqliteConnection::connect_with(
            &sqlx::sqlite::SqliteConnectOptions::new().filename(&world.path),
        )
        .await
        .unwrap();
        let reflection_rows: Vec<(String, Option<i64>)> = sqlx::query_as(
            "SELECT state, actual_cost_micros FROM root_budget_calls WHERE stage='reflection'",
        )
        .fetch_all(&mut sql)
        .await
        .unwrap();
        assert_eq!(reflection_rows.len(), 2, "{label}");
        assert!(
            reflection_rows
                .iter()
                .all(|(state, cost)| state == "finalized" && cost.is_some_and(|c| c > 0)),
            "{label}: {reflection_rows:?}"
        );

        let ranking_rows: Vec<(String, i64, Option<String>)> = sqlx::query_as(
            "SELECT state, execution_closed, dispatch_id FROM root_budget_calls WHERE stage='ranking'",
        )
        .fetch_all(&mut sql)
        .await
        .unwrap();
        assert_eq!(ranking_rows.len(), 1, "{label}");
        assert_eq!(ranking_rows[0].0, "uncertain", "{label}");
        assert_eq!(ranking_rows[0].1, 1, "{label}");
        let rank_dispatch_id = ranking_rows[0].2.clone().expect("ranking dispatch_id");

        let facts = load_stage_facts(&world.store).await;
        let rank_observed: Vec<&StageFact> = facts
            .iter()
            .filter(|f| {
                f.stage == OptimizationJournalStage::Rank
                    && f.kind == StageFactKind::ResponseObserved
            })
            .collect();
        assert_eq!(rank_observed.len(), 1, "{label}");
        let mut observed_receipts: Vec<&str> = rank_observed[0]
            .dependencies
            .iter()
            .filter(|d| d.kind == "model_receipt")
            .map(|d| d.id.as_str())
            .collect();
        observed_receipts.sort_unstable();
        let mut expected_receipts = vec![rank_dispatch_id.as_str(), "management-root"];
        expected_receipts.sort_unstable();
        assert_eq!(observed_receipts, expected_receipts, "{label}");

        let terminal_uncertain: Vec<&StageFact> = facts
            .iter()
            .filter(|f| f.kind == StageFactKind::TerminalUncertain)
            .collect();
        let terminal_rejected: Vec<&StageFact> = facts
            .iter()
            .filter(|f| f.kind == StageFactKind::TerminalRejected)
            .collect();
        assert_eq!(terminal_uncertain.len(), 1, "{label}");
        assert!(terminal_rejected.is_empty(), "{label}");
        assert_eq!(
            terminal_uncertain[0].payload,
            json!({
                "reason": "model_usage_unknown",
                "class": {"class": "model_usage_unknown"},
            }),
            "{label}"
        );
        for dep_id in &expected_receipts {
            assert!(
                terminal_uncertain[0]
                    .dependencies
                    .iter()
                    .any(|d| d.kind == "artifact" && d.id == *dep_id),
                "{label}: missing terminal dependency {dep_id} in {:?}",
                terminal_uncertain[0].dependencies
            );
        }

        assert_no_table_or_file_contains(&world.path, canary).await;
    }
}

#[tokio::test]
async fn routed_ranking_service_retired_records_response_observed_and_terminal_rejected() {
    let (arrived, in_flight) = channel::<()>();
    let (release, released) = channel::<()>();
    let reflect_count = AtomicUsize::new(0);
    let (world, dispatcher, reflected, ranked) = setup_routed_with(
        move |req| {
            let n = reflect_count.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 2 {
                arrived.send(()).unwrap();
                released.recv().unwrap();
            }
            Some(ok_reflection_http(req, n))
        },
        |_| panic!("retired ranking service must not receive a request"),
    )
    .await;
    let submitted = dispatcher
        .submit(&world.admin, "optimization.step", world.request.clone())
        .await
        .unwrap();
    tokio::task::spawn_blocking(move || in_flight.recv().unwrap())
        .await
        .unwrap();
    let mut session = world.store.session().await.unwrap();
    session
        .retire_service_registration(
            &world.admin,
            "ranked-ranking",
            "retire-ranking",
            &hash(b"retire-ranking"),
            10,
        )
        .await
        .unwrap();
    session.commit().await.unwrap();
    release.send(()).unwrap();

    let job = wait_job(&dispatcher, &world.admin, submitted.identity().id).await;
    assert_eq!(
        (job.state, job.error_code.as_deref()),
        (ManagementJobState::Failed, Some("routing_service_retired"))
    );
    assert_eq!(reflected.lock().unwrap().len(), 2);
    assert!(ranked.lock().unwrap().is_empty());

    let mut sql = sqlx::SqliteConnection::connect_with(
        &sqlx::sqlite::SqliteConnectOptions::new().filename(&world.path),
    )
    .await
    .unwrap();
    let ranking_rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM root_budget_calls WHERE stage='ranking'")
            .fetch_one(&mut sql)
            .await
            .unwrap();
    assert_eq!(ranking_rows, 0);

    let facts = load_stage_facts(&world.store).await;
    let rank_observed: Vec<&StageFact> = facts
        .iter()
        .filter(|f| {
            f.stage == OptimizationJournalStage::Rank && f.kind == StageFactKind::ResponseObserved
        })
        .collect();
    assert_eq!(rank_observed.len(), 1);
    let terminal_rejected: Vec<&StageFact> = facts
        .iter()
        .filter(|f| f.kind == StageFactKind::TerminalRejected)
        .collect();
    assert_eq!(terminal_rejected.len(), 1);
    assert!(
        facts
            .iter()
            .all(|f| f.kind != StageFactKind::TerminalUncertain)
    );
    assert_eq!(
        terminal_rejected[0].payload,
        json!({
            "reason": "routing_service_retired",
            "class": {"class": "routing_service_retired"},
        })
    );
}

#[tokio::test]
async fn routed_ranking_budget_exhausted_records_rejected_facts() {
    let reflect_count = AtomicUsize::new(0);
    let (world, dispatcher, reflected, ranked) = setup_routed_with(
        move |req| {
            let n = reflect_count.fetch_add(1, Ordering::SeqCst) + 1;
            Some(ok_reflection_http(req, n))
        },
        |_| panic!("budget-exhausted ranking must not receive a request"),
    )
    .await;
    // Each reflection settles at 15 micros (ceil((3*1_500_000 + 5*2_000_000)/1e6)).
    // Tightening the root total to ROUTED_CAP + 15 lets both reflections reserve
    // and finalize (remaining = ROUTED_CAP - 15), then refuses ranking before dispatch.
    let amend = evo_storage::budget::parse_root_budget_amend(&json!({
        "request_key": "tighten-for-ranking-refusal",
        "billing_scope": "management-scope",
        "reason": "fit two reflections only",
        "new_total_limit_micros": ROUTED_CAP + 15,
    }))
    .unwrap();
    let mut session = world.store.session().await.unwrap();
    session
        .amend_root_budget(&world.admin, &amend, 10)
        .await
        .unwrap();
    session.commit().await.unwrap();

    let submitted = dispatcher
        .submit(&world.admin, "optimization.step", world.request.clone())
        .await
        .unwrap();
    let job = wait_job(&dispatcher, &world.admin, submitted.identity().id).await;
    assert_eq!(
        (job.state, job.error_code.as_deref()),
        (
            ManagementJobState::Blocked,
            Some("model_rejected_budget_unavailable")
        )
    );
    assert_eq!(reflected.lock().unwrap().len(), 2);
    assert!(ranked.lock().unwrap().is_empty());

    let mut sql = sqlx::SqliteConnection::connect_with(
        &sqlx::sqlite::SqliteConnectOptions::new().filename(&world.path),
    )
    .await
    .unwrap();
    let ranking_rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM root_budget_calls WHERE stage='ranking'")
            .fetch_one(&mut sql)
            .await
            .unwrap();
    assert_eq!(ranking_rows, 0);

    let facts = load_stage_facts(&world.store).await;
    let rank_observed: Vec<&StageFact> = facts
        .iter()
        .filter(|f| {
            f.stage == OptimizationJournalStage::Rank && f.kind == StageFactKind::ResponseObserved
        })
        .collect();
    assert_eq!(rank_observed.len(), 1);
    let terminal_rejected: Vec<&StageFact> = facts
        .iter()
        .filter(|f| f.kind == StageFactKind::TerminalRejected)
        .collect();
    assert_eq!(terminal_rejected.len(), 1);
    assert!(
        facts
            .iter()
            .all(|f| f.kind != StageFactKind::TerminalUncertain)
    );
    assert_eq!(
        terminal_rejected[0].payload,
        json!({
            "reason": "model_rejected_budget_unavailable",
            "class": {"class": "model_rejected", "kind": "budget_unavailable"},
        })
    );
}
