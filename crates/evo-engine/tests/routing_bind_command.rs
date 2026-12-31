//! `service.routing.bind` through the management dispatcher: the answer, the
//! refusals with their status and code, and idempotent replay (plan2:AM-29;
//! acceptance plan2:H2-02, plan2:H2-04).
use evo_core::routing::RoutingStage;
use evo_core::{Context, Role, canonical_fingerprint, hash};
use evo_engine::dispatch::{ManagementDispatcher, ManagementOutcome, command_refusal};
use evo_engine::service_registration::{
    ServiceRegisterRequest, apply_loopback_request, parse_service_register_request,
    registration_record,
};
use evo_storage::{Store, sqlx};
use serde_json::{Value, json};
use std::path::PathBuf;

const NS: &str = "default";
const OPERATION: &str = "service.routing.bind";

struct World {
    _dir: tempfile::TempDir,
    path: PathBuf,
    store: Store,
    admin: Context,
    dispatcher: ManagementDispatcher,
}

/// A service whose input price is `price` and output price twice that.
fn description(id: &str, price: u64) -> ServiceRegisterRequest {
    parse_service_register_request(&json!({
        "request_key": format!("register-{id}"),
        "service_id": id,
        "protocol": "chat_completions_nonstream_v1",
        "endpoint": "http://127.0.0.1:8080/v1/chat/completions",
        "model": "example-model",
        "credential_kind": "local_loopback",
        "credential_environment_key": null,
        "credential_principal": "example-account",
        "max_output_tokens": 4096,
        "timeout_ms": 60000,
        "price": {"currency": "USD", "input_micros_per_mtok": price,
                  "output_micros_per_mtok": 2 * price},
        "sampling_support": ["vendor_default_v1"],
        "declared_default_effort": null,
    }))
    .unwrap()
}

/// `svc-a` and `svc-b` registered by this build, `svc-old` retired.
async fn world() -> World {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rsia.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let admin = Context::new(NS, "admin", Role::Admin).unwrap();
    let mut session = store.session().await.unwrap();
    for (id, price) in [("svc-a", 3), ("svc-b", 5), ("svc-old", 7)] {
        apply_loopback_request(&mut session, &admin, &description(id, price), 1)
            .await
            .unwrap();
    }
    session
        .retire_service_registration(&admin, "svc-old", "retire", &hash(b"retire"), 2)
        .await
        .unwrap();
    session.commit().await.unwrap();
    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
    World {
        _dir: dir,
        path,
        store,
        admin,
        dispatcher,
    }
}

/// A policy routing the named stages; every other stage routes nowhere.
fn policy(routes: &[(&str, &str)]) -> Value {
    let mut stages = serde_json::Map::new();
    for stage in RoutingStage::ALL {
        stages.insert(stage.as_str().into(), json!({"mode": "none"}));
    }
    for (stage, service) in routes {
        stages.insert(
            (*stage).into(),
            json!({"mode": "service", "service_id": service}),
        );
    }
    json!({
        "schema": "rsia.model_routing_policy.v1",
        "namespace": NS,
        "sampling_profile": "vendor_default_v1",
        "stages": stages,
    })
}

fn good() -> Value {
    policy(&[("reflection", "svc-b"), ("merge", "svc-a")])
}

fn payload(key: &str, expected: i64, policy: &Value) -> Value {
    json!({"request_key": key, "expected_current_binding_seq": expected, "policy": policy})
}

async fn bind(world: &World, payload: Value) -> Result<Value, (u16, &'static str)> {
    match world
        .dispatcher
        .execute(&world.admin, OPERATION, payload)
        .await
    {
        Ok(ManagementOutcome::Command(value)) => Ok(value),
        Ok(ManagementOutcome::Job(_)) => panic!("a synchronous command made a job"),
        Err(error) => {
            let refusal = command_refusal(OPERATION, error).unwrap();
            assert_eq!(refusal.details, None);
            Err((refusal.status, refusal.code))
        }
    }
}

/// Bindings, policies and audit entries.
async fn rows(world: &World) -> [i64; 3] {
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(&world.path)
        .read_only(true);
    let mut connection = sqlx::ConnectOptions::connect(&options).await.unwrap();
    let mut counts = [0; 3];
    for (count, table) in
        counts
            .iter_mut()
            .zip(["model_routing_bindings", "model_routing_policies", "audit"])
    {
        *count = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT COUNT(*) FROM {table}")))
            .fetch_one(&mut connection)
            .await
            .unwrap();
    }
    counts
}

async fn current_binding(world: &World) -> Option<(i64, String)> {
    let mut session = world.store.session().await.unwrap();
    let binding = session.current_routing_binding(&world.admin).await.unwrap();
    session.commit().await.unwrap();
    binding.map(|binding| (binding.binding_seq, binding.policy_digest))
}

#[tokio::test]
async fn a_bind_answers_with_the_stored_binding() {
    let world = world().await;
    assert_eq!(current_binding(&world).await, None);
    let [_, _, audit] = rows(&world).await;
    let answer = bind(&world, payload("k1", 0, &good())).await.unwrap();

    let policy_digest = canonical_fingerprint(&good()).unwrap();
    let pricing_version = canonical_fingerprint(&json!({
        "schema": "rsia.routing_price_set.v1",
        "services": [
            {"service_id": "svc-a", "input_micros_per_mtok": 3, "output_micros_per_mtok": 6},
            {"service_id": "svc-b", "input_micros_per_mtok": 5, "output_micros_per_mtok": 10},
        ],
    }))
    .unwrap();
    assert_eq!(
        answer,
        json!({"binding_seq": 1, "policy_digest": policy_digest,
               "pricing_version": pricing_version, "replayed": false})
    );
    assert_eq!(current_binding(&world).await, Some((1, policy_digest)));
    assert_eq!(rows(&world).await, [1, 1, audit + 1]);
}

#[tokio::test]
async fn a_refused_policy_answers_its_code_and_writes_nothing() {
    let world = world().await;
    let before = rows(&world).await;
    let changed = |edit: &dyn Fn(&mut Value)| {
        let mut policy = good();
        edit(&mut policy);
        policy
    };
    let mut cases = vec![
        (
            changed(&|p| {
                p["stages"].as_object_mut().unwrap().remove("merge");
            }),
            "routing_stage_missing",
        ),
        (
            changed(&|p| p["stages"]["formal_evaluation"] = json!({"mode": "none"})),
            "stage_not_routable",
        ),
        (
            changed(&|p| p["fallbacks"] = json!([])),
            "invalid_routing_policy",
        ),
        (
            changed(&|p| p["stages"]["merge"]["fallback_on"] = json!([])),
            "invalid_routing_policy",
        ),
        (
            changed(&|p| p["namespace"] = json!("elsewhere")),
            "invalid_routing_policy",
        ),
        (
            changed(&|p| p["sampling_profile"] = json!("temperature_one_v1")),
            "invalid_routing_policy",
        ),
        (
            policy(&[("reflection", &"a".repeat(16 * 1024))]),
            "invalid_routing_policy",
        ),
        (
            policy(&[("reflection", "svc-none")]),
            "routing_service_invalid",
        ),
        (
            policy(&[("reflection", "svc-old")]),
            "routing_service_invalid",
        ),
        (
            changed(&|p| p["sampling_profile"] = json!("temperature_zero_v1")),
            "sampling_profile_unsupported",
        ),
    ];
    for stage in [
        "history_collection",
        "development_scoring",
        "practice",
        "guidance",
        "curriculum",
        "candidate_generation",
    ] {
        cases.push((policy(&[(stage, "svc-a")]), "routing_stage_unimplemented"));
    }
    for (n, (policy, code)) in cases.iter().enumerate() {
        let refused = bind(&world, payload(&format!("k{n}"), 0, policy)).await;
        assert_eq!(refused, Err((400, *code)), "case {n}");
        assert_eq!(rows(&world).await, before, "case {n}");
    }
}

#[tokio::test]
async fn a_payload_of_another_shape_is_invalid_input() {
    let world = world().await;
    let before = rows(&world).await;
    let good = payload("k", 0, &good());
    let with = |key: &str, value: Value| {
        let mut body = good.clone();
        body[key] = value;
        body
    };
    let mut renamed = good.clone();
    let key = renamed.as_object_mut().unwrap().remove("request_key");
    renamed["key"] = key.unwrap();
    for body in [
        Value::Null,
        renamed,
        with("extra", json!(1)),
        with("request_key", Value::Null),
        with("expected_current_binding_seq", Value::Null),
        with("policy", Value::Null),
    ] {
        let refused = bind(&world, body.clone()).await;
        assert_eq!(refused, Err((400, "invalid_input")), "{body}");
    }
    assert_eq!(rows(&world).await, before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_of_two_binds_on_the_same_sequence_wins() {
    let world = std::sync::Arc::new(world().await);
    let [_, _, audit] = rows(&world).await;
    let tasks = ["k1", "k2"].map(|key| {
        let world = world.clone();
        tokio::spawn(async move { bind(&world, payload(key, 0, &good())).await })
    });
    let mut admitted = 0;
    for task in tasks {
        match task.await.unwrap() {
            Ok(answer) => {
                assert_eq!(answer["binding_seq"], 1);
                admitted += 1;
            }
            refused => assert_eq!(refused, Err((409, "routing_binding_conflict"))),
        }
    }
    assert_eq!(admitted, 1);
    assert_eq!(rows(&world).await, [1, 1, audit + 1]);
}

#[tokio::test]
async fn a_repeated_request_key_returns_the_first_result() {
    let world = world().await;
    let first = bind(&world, payload("k1", 0, &good())).await.unwrap();
    let after = rows(&world).await;

    let mut replayed = first.clone();
    replayed["replayed"] = json!(true);
    assert_eq!(bind(&world, payload("k1", 0, &good())).await, Ok(replayed));
    for other in [
        payload("k1", 1, &good()),
        payload("k1", 0, &policy(&[("reflection", "svc-a")])),
    ] {
        assert_eq!(
            bind(&world, other).await,
            Err((409, "request_key_payload_mismatch"))
        );
    }
    assert_eq!(rows(&world).await, after);
}

/// The build digest is judged for a new binding, never for a replay.
#[tokio::test]
async fn a_replay_outlives_the_build_that_registered_its_service() {
    let world = world().await;
    let build = hash(b"another build");
    let ServiceRegisterRequest::Register(other) = description("svc-other", 9) else {
        panic!("registration expected")
    };
    let record = registration_record(NS, &other, &build).unwrap();
    let body = payload("k1", 0, &policy(&[("reflection", "svc-other")]));
    let mut session = world.store.session().await.unwrap();
    session
        .insert_service_registration(
            &world.admin,
            "svc-other",
            &record.registration_json,
            &record.registration_digest,
            "register-svc-other",
            &hash(b"register-svc-other"),
            1,
        )
        .await
        .unwrap();
    // Bound as the other build itself would have bound it.
    let request = evo_storage::routing::parse_routing_bind_request(&body).unwrap();
    let first = session
        .bind_routing_policy(&world.admin, &request, &build, 1)
        .await
        .unwrap();
    session.commit().await.unwrap();
    let after = rows(&world).await;

    let replay = bind(&world, body.clone()).await.unwrap();
    assert_eq!(
        replay,
        json!({"binding_seq": 1, "policy_digest": first.policy_digest,
               "pricing_version": first.pricing_version, "replayed": true})
    );
    let mut new = body;
    new["request_key"] = json!("k2");
    new["expected_current_binding_seq"] = json!(1);
    assert_eq!(
        bind(&world, new).await,
        Err((409, "routing_service_code_changed"))
    );
    assert_eq!(rows(&world).await, after);
}

#[tokio::test]
async fn a_bind_persists_created_at_ms_and_bound_at_ms_from_the_store_clock() {
    let world = world().await;
    let before_ms = world.store.now_millis().unwrap();
    let answer = bind(&world, payload("k-clock-1", 0, &good()))
        .await
        .unwrap();
    let after_ms = world.store.now_millis().unwrap();
    assert!(before_ms > 1_000_000_000_000, "store clock must be in ms");
    assert!(after_ms >= before_ms);

    let policy_digest = answer["policy_digest"].as_str().unwrap();
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(&world.path)
        .read_only(true);
    let mut conn = sqlx::ConnectOptions::connect(&options).await.unwrap();
    let policy_created_at_ms: i64 = sqlx::query_scalar(
        "SELECT created_at_ms FROM model_routing_policies WHERE namespace = ? AND policy_digest = ?",
    )
    .bind(NS)
    .bind(policy_digest)
    .fetch_one(&mut conn)
    .await
    .unwrap();
    let binding_bound_at_ms: i64 = sqlx::query_scalar(
        "SELECT bound_at_ms FROM model_routing_bindings WHERE namespace = ? AND binding_seq = 1",
    )
    .bind(NS)
    .fetch_one(&mut conn)
    .await
    .unwrap();
    sqlx::Connection::close(conn).await.unwrap();

    let mut session = world.store.session().await.unwrap();
    let current = session
        .current_routing_binding(&world.admin)
        .await
        .unwrap()
        .unwrap();
    session.commit().await.unwrap();

    assert!(
        (before_ms..=after_ms).contains(&policy_created_at_ms),
        "policy created_at_ms {policy_created_at_ms} outside [{before_ms}, {after_ms}]"
    );
    assert_eq!(binding_bound_at_ms, policy_created_at_ms);
    assert_eq!(current.bound_at_ms, policy_created_at_ms);
}
