//! Storage of routing policy bindings and model service registrations: the
//! order of the bind checks, idempotent replay, the per-namespace capacity
//! limits and the append-only registrations (plan2:AM-38, plan2:D-70,
//! plan2:RV-134, plan2:RV-139; acceptance plan2:H2-01, plan2:H2-04).
use evo_core::routing::RoutingStage;
use evo_core::{Context, Error, Result, Role, canonical_fingerprint, hash};
use evo_storage::Store;
use evo_storage::routing::{RoutingBindResponse, ServiceState, parse_routing_bind_request};
use serde_json::{Value, json};
use sqlx::{Connection, SqliteConnection};
use std::path::PathBuf;

const BUILD: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const OTHER_BUILD: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const NS: &str = "default";
const NOW: i64 = 1_000;

struct Fixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    store: Store,
}

async fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rsia.sqlite3");
    let store = Store::open(&path).await.unwrap();
    Fixture {
        _dir: dir,
        path,
        store,
    }
}

fn ctx(namespace: &str, actor: &str, role: Role) -> Context {
    Context::new(namespace, actor, role).unwrap()
}

fn admin() -> Context {
    ctx(NS, "admin-1", Role::Admin)
}

/// A stored registration (plan2:RV-134) for a service priced at `price`.
fn registration(namespace: &str, id: &str, price: u64, sampling: &[&str]) -> (String, String) {
    let price = json!({
        "currency": "USD",
        "input_micros_per_mtok": price,
        "output_micros_per_mtok": price,
    });
    let endpoint = "https://api.example.com/v1/chat/completions";
    let protocol = "chat_completions_nonstream_v1";
    let model_digest = canonical_fingerprint(&json!({
        "schema": "rsia.routed_model_identity.v1",
        "namespace": namespace,
        "endpoint": endpoint,
        "model": "example-model",
        "protocol": protocol,
        "max_output_tokens": 4096,
        "timeout_ms": 60000,
        "price": price,
        "transport_code_digest": BUILD,
    }))
    .unwrap();
    let body = serde_json::to_string(&json!({
        "schema": "rsia.model_service_registration.v1",
        "service_id": id,
        "protocol": protocol,
        "endpoint": endpoint,
        "model": "example-model",
        "credential_kind": "console_api_key",
        "credential_environment_key": "EXAMPLE_API_KEY",
        "credential_principal": "example-account",
        "max_output_tokens": 4096,
        "timeout_ms": 60000,
        "price": price,
        "sampling_support": sampling,
        "declared_default_effort": null,
        "model_digest": model_digest,
        "pricing_version": hash(id.as_bytes()),
        "transport_code_digest": BUILD,
    }))
    .unwrap();
    let digest = hash(body.as_bytes());
    (body, digest)
}

async fn insert(
    store: &Store,
    ctx: &Context,
    id: &str,
    key: &str,
    body: &str,
    digest: &str,
) -> Result<()> {
    let mut session = store.session().await?;
    session
        .insert_service_registration(ctx, id, body, digest, key, &hash(key.as_bytes()), NOW)
        .await?;
    session.commit().await
}

async fn register(store: &Store, ctx: &Context, id: &str, price: u64) -> Result<()> {
    let (body, digest) = registration(ctx.namespace(), id, price, &["vendor_default_v1"]);
    insert(store, ctx, id, &format!("register-{id}"), &body, &digest).await
}

async fn retire(store: &Store, ctx: &Context, id: &str) -> Result<()> {
    let key = format!("retire-{id}");
    let mut session = store.session().await?;
    session
        .retire_service_registration(ctx, id, &key, &hash(key.as_bytes()), NOW)
        .await?;
    session.commit().await
}

/// A policy routing `reflection` to `service`.
fn policy(namespace: &str, service: &str) -> Value {
    let mut stages = serde_json::Map::new();
    for stage in RoutingStage::ALL {
        stages.insert(stage.as_str().into(), json!({"mode": "none"}));
    }
    stages.insert(
        "reflection".into(),
        json!({"mode": "service", "service_id": service}),
    );
    json!({
        "schema": "rsia.model_routing_policy.v1",
        "namespace": namespace,
        "sampling_profile": "vendor_default_v1",
        "stages": stages,
    })
}

fn payload(key: &str, expected: i64, policy: &Value) -> Value {
    json!({"request_key": key, "expected_current_binding_seq": expected, "policy": policy})
}

async fn bind_as(
    store: &Store,
    ctx: &Context,
    body: &Value,
    build: &str,
) -> Result<RoutingBindResponse> {
    let request = parse_routing_bind_request(body)?;
    let mut session = store.session().await?;
    let response = session
        .bind_routing_policy(ctx, &request, build, NOW)
        .await?;
    session.commit().await?;
    Ok(response)
}

async fn bind(
    store: &Store,
    key: &str,
    expected: i64,
    policy: &Value,
) -> Result<RoutingBindResponse> {
    bind_as(store, &admin(), &payload(key, expected, policy), BUILD).await
}

fn conflict<T: std::fmt::Debug>(result: Result<T>, code: &str) {
    match result {
        Err(Error::Conflict(found)) => assert_eq!(found, code),
        other => panic!("expected conflict {code}, got {other:?}"),
    }
}

fn invalid<T: std::fmt::Debug>(result: Result<T>, code: &str) {
    match result {
        Err(Error::Invalid(found)) => assert_eq!(found, code),
        other => panic!("expected invalid {code}, got {other:?}"),
    }
}

async fn raw(fixture: &Fixture) -> SqliteConnection {
    SqliteConnection::connect(&format!("sqlite://{}", fixture.path.display()))
        .await
        .unwrap()
}

/// Row counts of everything a routing write may touch.
async fn rows(fixture: &Fixture) -> [i64; 4] {
    let mut connection = raw(fixture).await;
    let mut counts = [0; 4];
    for (count, table) in counts.iter_mut().zip([
        "model_routing_policies",
        "model_routing_bindings",
        "model_service_registrations",
        "audit",
    ]) {
        *count = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT COUNT(*) FROM {table}")))
            .fetch_one(&mut connection)
            .await
            .unwrap();
    }
    connection.close().await.unwrap();
    counts
}

/// One row written past the storage checks; the tables only forbid changes.
async fn forge_service(fixture: &Fixture, id: &str, revision: i64, body: &str, digest: &str) {
    let state = if revision == 1 { "active" } else { "retired" };
    let mut connection = raw(fixture).await;
    sqlx::query(
        "INSERT INTO model_service_registrations
         VALUES(?,?,?,?,?,?,'forger',0,?,?)",
    )
    .bind(NS)
    .bind(id)
    .bind(revision)
    .bind(state)
    .bind(body)
    .bind(digest)
    .bind(format!("forge-{id}-{revision}"))
    .bind(hash(id.as_bytes()))
    .execute(&mut connection)
    .await
    .unwrap();
    connection.close().await.unwrap();
}

/// A policy row under `digest`, whatever the policy's own digest is.
async fn forge_policy(fixture: &Fixture, digest: &str, policy: &Value) {
    let mut connection = raw(fixture).await;
    sqlx::query("INSERT INTO model_routing_policies VALUES(?,?,?,'forger',0)")
        .bind(NS)
        .bind(digest)
        .bind(serde_json::to_string(policy).unwrap())
        .execute(&mut connection)
        .await
        .unwrap();
    connection.close().await.unwrap();
}

async fn current_is_internal(store: &Store) {
    let mut session = store.session().await.unwrap();
    let found = session.current_routing_binding(&admin()).await;
    assert!(matches!(found, Err(Error::Internal)), "{found:?}");
}

/// Valid registrations written in one transaction, retired ones with both rows.
async fn seed_services(fixture: &Fixture, prefix: &str, count: usize, retired: bool) {
    let mut connection = raw(fixture).await;
    let mut tx = connection.begin().await.unwrap();
    for n in 0..count {
        let id = format!("{prefix}-{n}");
        let (body, digest) = registration(NS, &id, 1, &["vendor_default_v1"]);
        for (revision, state) in [(1, "active"), (2, "retired")] {
            if revision == 2 && !retired {
                break;
            }
            sqlx::query(
                "INSERT INTO model_service_registrations
                 VALUES(?,?,?,?,?,?,'seed',0,?,?)",
            )
            .bind(NS)
            .bind(&id)
            .bind(revision)
            .bind(state)
            .bind(&body)
            .bind(&digest)
            .bind(format!("{id}-{revision}"))
            .bind(hash(id.as_bytes()))
            .execute(&mut *tx)
            .await
            .unwrap();
        }
    }
    tx.commit().await.unwrap();
    connection.close().await.unwrap();
}

#[tokio::test]
async fn binds_replays_and_rebinds() {
    let fixture = fixture().await;
    let store = &fixture.store;
    register(store, &admin(), "svc-a", 3).await.unwrap();
    register(store, &admin(), "svc-b", 5).await.unwrap();
    let mut session = store.session().await.unwrap();
    assert!(
        session
            .current_routing_binding(&admin())
            .await
            .unwrap()
            .is_none()
    );
    drop(session);

    let a = policy(NS, "svc-a");
    conflict(bind(store, "k1", 1, &a).await, "routing_binding_conflict");
    let first = bind(store, "k1", 0, &a).await.unwrap();
    let digest = canonical_fingerprint(&a).unwrap();
    let pricing = canonical_fingerprint(&json!({
        "schema": "rsia.routing_price_set.v1",
        "services": [{"service_id": "svc-a", "input_micros_per_mtok": 3, "output_micros_per_mtok": 3}],
    }))
    .unwrap();
    assert_eq!(
        serde_json::to_value(&first).unwrap(),
        json!({"binding_seq": 1, "policy_digest": digest, "pricing_version": pricing, "replayed": false})
    );
    assert_eq!(rows(&fixture).await, [1, 1, 2, 3]);

    let replay = bind(store, "k1", 0, &a).await.unwrap();
    assert!(replay.replayed);
    assert_eq!(
        (
            replay.binding_seq,
            &replay.policy_digest,
            &replay.pricing_version
        ),
        (1, &first.policy_digest, &first.pricing_version)
    );
    conflict(
        bind(store, "k1", 1, &a).await,
        "request_key_payload_mismatch",
    );
    conflict(
        bind(store, "k1", 0, &policy(NS, "svc-b")).await,
        "request_key_payload_mismatch",
    );
    assert_eq!(rows(&fixture).await, [1, 1, 2, 3]);

    let b = policy(NS, "svc-b");
    assert_eq!(bind(store, "k2", 1, &b).await.unwrap().binding_seq, 2);
    assert_eq!(bind(store, "k3", 2, &a).await.unwrap().binding_seq, 3);
    assert_eq!(rows(&fixture).await, [2, 3, 2, 5]);

    let mut session = store.session().await.unwrap();
    let current = session
        .current_routing_binding(&admin())
        .await
        .unwrap()
        .unwrap();
    assert_eq!((current.binding_seq, &current.policy_digest), (3, &digest));
    assert_eq!(
        (current.bound_by.as_str(), current.bound_at_ms),
        ("admin-1", NOW)
    );
    assert_eq!(current.policy.digest().unwrap(), digest);
    assert_eq!(current.services.len(), 1);
    let service = &current.services["svc-a"];
    let (body, registration_digest) = registration(NS, "svc-a", 3, &["vendor_default_v1"]);
    let stored: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(service.registration_json, body);
    assert_eq!(service.registration_digest, registration_digest);
    assert_eq!(service.model_digest, stored["model_digest"]);
    assert!(!service.retired);
    let older = session
        .routing_policy(&admin(), &first.policy_digest)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(older.digest().unwrap(), first.policy_digest);
    assert!(
        session
            .routing_policy(&admin(), &hash(b"unknown"))
            .await
            .unwrap()
            .is_none()
    );
    drop(session);

    // Replay precedes every check of current state.
    retire(store, &admin(), "svc-a").await.unwrap();
    let replay = bind_as(store, &admin(), &payload("k1", 0, &a), OTHER_BUILD)
        .await
        .unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.pricing_version, first.pricing_version);
    let mut session = store.session().await.unwrap();
    let current = session
        .current_routing_binding(&admin())
        .await
        .unwrap()
        .unwrap();
    assert!(current.services["svc-a"].retired);
}

#[tokio::test]
async fn refused_binds_write_nothing_and_follow_the_order() {
    let fixture = fixture().await;
    let store = &fixture.store;
    register(store, &admin(), "svc-a", 3).await.unwrap();
    register(store, &admin(), "svc-old", 3).await.unwrap();
    retire(store, &admin(), "svc-old").await.unwrap();
    let before = rows(&fixture).await;
    let good = policy(NS, "svc-a");

    let changed = |edit: &dyn Fn(&mut Value)| {
        let mut policy = good.clone();
        edit(&mut policy);
        policy
    };
    let cases = [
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
        (policy("elsewhere", "svc-a"), "invalid_routing_policy"),
        (
            changed(&|p| {
                p["stages"]["guidance"] = json!({"mode": "service", "service_id": "svc-a"});
            }),
            "routing_stage_unimplemented",
        ),
        (policy(NS, "svc-none"), "routing_service_invalid"),
        (policy(NS, "svc-old"), "routing_service_invalid"),
        (
            changed(&|p| p["sampling_profile"] = json!("temperature_zero_v1")),
            "sampling_profile_unsupported",
        ),
    ];
    for (n, (policy, code)) in cases.iter().enumerate() {
        // A stale sequence and another build do not hide the policy refusal.
        let body = payload(&format!("k{n}"), 7, policy);
        invalid(bind_as(store, &admin(), &body, OTHER_BUILD).await, code);
    }
    conflict(
        bind_as(store, &admin(), &payload("k", 7, &good), OTHER_BUILD).await,
        "routing_service_code_changed",
    );
    conflict(bind(store, "k", 7, &good).await, "routing_binding_conflict");
    for role in [Role::Agent, Role::Host, Role::Evaluator, Role::Worker] {
        let other = ctx(NS, "admin-1", role);
        let body = payload("k", 0, &good);
        assert!(matches!(
            bind_as(store, &other, &body, BUILD).await,
            Err(Error::Forbidden)
        ));
        assert!(matches!(
            register(store, &other, "svc-b", 1).await,
            Err(Error::Forbidden)
        ));
        assert!(matches!(
            retire(store, &other, "svc-a").await,
            Err(Error::Forbidden)
        ));
    }
    assert_eq!(rows(&fixture).await, before);
}

#[tokio::test]
async fn namespaces_do_not_see_each_other() {
    let fixture = fixture().await;
    let store = &fixture.store;
    let other = ctx("other", "admin-1", Role::Admin);
    register(store, &admin(), "svc-a", 3).await.unwrap();
    let body = payload("k1", 0, &policy("other", "svc-a"));
    invalid(
        bind_as(store, &other, &body, BUILD).await,
        "routing_service_invalid",
    );
    assert!(matches!(
        retire(store, &other, "svc-a").await,
        Err(Error::NotFound)
    ));
    let first = bind(store, "k1", 0, &policy(NS, "svc-a")).await.unwrap();

    let mut session = store.session().await.unwrap();
    assert!(
        session
            .current_routing_binding(&other)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        session
            .routing_policy(&other, &first.policy_digest)
            .await
            .unwrap()
            .is_none()
    );
    drop(session);

    // The same id, request key and sequence are free in the other namespace.
    register(store, &other, "svc-a", 3).await.unwrap();
    let second = bind_as(store, &other, &body, BUILD).await.unwrap();
    assert_eq!((second.binding_seq, second.replayed), (1, false));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_concurrent_binds_on_one_sequence_admit_one() {
    let fixture = fixture().await;
    register(&fixture.store, &admin(), "svc-a", 3)
        .await
        .unwrap();
    let tasks = ["k1", "k2"].map(|key| {
        let store = fixture.store.clone();
        tokio::spawn(async move { bind(&store, key, 0, &policy(NS, "svc-a")).await })
    });
    let mut admitted = 0;
    for task in tasks {
        match task.await.unwrap() {
            Ok(response) => {
                assert_eq!(response.binding_seq, 1);
                admitted += 1;
            }
            refused => conflict(refused, "routing_binding_conflict"),
        }
    }
    assert_eq!(admitted, 1);
    assert_eq!(rows(&fixture).await, [1, 1, 1, 2]);
}

#[test]
fn the_bind_request_is_closed() {
    let good = payload("k", 0, &json!({"any": "value"}));
    let request = parse_routing_bind_request(&good).unwrap();
    assert_eq!(
        request.request_sha256(),
        canonical_fingerprint(&good).unwrap()
    );
    for key in ["a".repeat(128), "é".repeat(128)] {
        parse_routing_bind_request(&payload(&key, i64::MAX, &json!({}))).unwrap();
    }
    let with = |key: &str, value: Value| {
        let mut body = good.clone();
        body[key] = value;
        body
    };
    let without = |key: &str| {
        let mut body = good.clone();
        body.as_object_mut().unwrap().remove(key);
        body
    };
    for body in [
        json!([]),
        with("extra", json!(1)),
        without("request_key"),
        without("expected_current_binding_seq"),
        without("policy"),
        with("request_key", Value::Null),
        with("request_key", json!(1)),
        with("request_key", json!("")),
        with("request_key", json!("a".repeat(129))),
        with("request_key", json!("a\0b")),
        with("expected_current_binding_seq", Value::Null),
        with("expected_current_binding_seq", json!(-1)),
        with("expected_current_binding_seq", json!(0.5)),
        with("expected_current_binding_seq", json!("0")),
        with("expected_current_binding_seq", json!(u64::MAX)),
        with("policy", Value::Null),
    ] {
        invalid(parse_routing_bind_request(&body), "invalid_input");
    }
}

#[tokio::test]
async fn registrations_are_written_once_and_retired_once() {
    let fixture = fixture().await;
    let store = &fixture.store;
    register(store, &admin(), "svc-a", 3).await.unwrap();
    let (body, digest) = registration(NS, "svc-b", 3, &["vendor_default_v1"]);
    invalid(
        insert(store, &admin(), "svc-b", "k", &body, &hash(b"other")).await,
        "invalid_input",
    );
    invalid(
        insert(store, &admin(), "svc-c", "k", &body, &digest).await,
        "invalid_input",
    );
    let forged = body.replace("\"timeout_ms\":60000", "\"timeout_ms\":60001");
    invalid(
        insert(
            store,
            &admin(),
            "svc-b",
            "k",
            &forged,
            &hash(forged.as_bytes()),
        )
        .await,
        "invalid_input",
    );
    conflict(
        register(store, &admin(), "svc-a", 3).await,
        "service_already_registered",
    );
    conflict(
        insert(store, &admin(), "svc-b", "register-svc-a", &body, &digest).await,
        "request_key_payload_mismatch",
    );
    assert!(matches!(
        retire(store, &admin(), "svc-b").await,
        Err(Error::NotFound)
    ));
    assert_eq!(rows(&fixture).await, [0, 0, 1, 1]);

    retire(store, &admin(), "svc-a").await.unwrap();
    conflict(
        retire(store, &admin(), "svc-a").await,
        "service_already_retired",
    );
    conflict(
        register(store, &admin(), "svc-a", 3).await,
        "service_already_registered",
    );
    assert_eq!(rows(&fixture).await, [0, 0, 2, 2]);
    let copied: i64 = sqlx::query_scalar(
        "SELECT COUNT(DISTINCT registration_json || registration_digest)
         FROM model_service_registrations",
    )
    .fetch_one(&mut raw(&fixture).await)
    .await
    .unwrap();
    assert_eq!(copied, 1);
}

/// The stored digests are those of the derivation vectors (plan2:RV-134).
#[tokio::test]
async fn a_registration_built_from_the_vectors_is_accepted() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../docs/phase2/norms/n6-control-plane/vectors/service-registration.json"
    ))
    .unwrap();
    let case = &vectors["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["id"] == "model_digest")
        .unwrap()["cases"][0];
    let mut stored = case["input"]["request"].clone();
    let object = stored.as_object_mut().unwrap();
    object.remove("request_key");
    object.remove("parent_billing_scope");
    stored["schema"] = json!("rsia.model_service_registration.v1");
    stored["model_digest"] = case["sha256"].clone();
    stored["pricing_version"] = json!(hash(b"price"));
    stored["transport_code_digest"] = case["input"]["transport_code_digest"].clone();
    let body = serde_json::to_string(&stored).unwrap();
    let fixture = fixture().await;
    let id = stored["service_id"].as_str().unwrap();
    insert(
        &fixture.store,
        &admin(),
        id,
        "k",
        &body,
        &hash(body.as_bytes()),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn policy_and_binding_limits_are_per_namespace() {
    let fixture = fixture().await;
    let store = &fixture.store;
    register(store, &admin(), "svc-a", 3).await.unwrap();
    register(store, &admin(), "svc-b", 3).await.unwrap();
    let a = policy(NS, "svc-a");
    bind(store, "k1", 0, &a).await.unwrap();

    let mut connection = raw(&fixture).await;
    let mut tx = connection.begin().await.unwrap();
    for n in 0..998 {
        let body = serde_json::to_string(&policy(NS, &format!("seed-{n}"))).unwrap();
        sqlx::query("INSERT INTO model_routing_policies VALUES(?,?,?,'seed',0)")
            .bind(NS)
            .bind(hash(body.as_bytes()))
            .bind(&body)
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    // The thousandth policy is admitted, the next new one is not.
    let b = policy(NS, "svc-b");
    bind(store, "k2", 1, &b).await.unwrap();
    register(store, &admin(), "svc-c", 3).await.unwrap();
    let c = policy(NS, "svc-c");
    let before = rows(&fixture).await;
    assert_eq!(before[0], 1_000);
    conflict(bind(store, "k3", 2, &c).await, "routing_capacity_exceeded");
    conflict(bind(store, "k3", 9, &c).await, "routing_binding_conflict");
    assert_eq!(rows(&fixture).await, before);

    sqlx::query(
        "WITH RECURSIVE n(i) AS (SELECT 3 UNION ALL SELECT i+1 FROM n WHERE i<9999)
         INSERT INTO model_routing_bindings
         SELECT ?,i,?,'seed',0,'seed-'||i,? FROM n",
    )
    .bind(NS)
    .bind(canonical_fingerprint(&a).unwrap())
    .bind(hash(b"seed"))
    .execute(&mut connection)
    .await
    .unwrap();
    // A stored policy still binds at the policy limit, up to the binding limit.
    assert_eq!(
        bind(store, "k4", 9_999, &b).await.unwrap().binding_seq,
        10_000
    );
    let before = rows(&fixture).await;
    assert_eq!(before[1], 10_000);
    conflict(
        bind(store, "k5", 10_000, &a).await,
        "routing_capacity_exceeded",
    );
    assert!(bind(store, "k4", 9_999, &b).await.unwrap().replayed);
    assert_eq!(rows(&fixture).await, before);

    let other = ctx("other", "admin-1", Role::Admin);
    register(store, &other, "svc-a", 3).await.unwrap();
    let body = payload("k1", 0, &policy("other", "svc-a"));
    bind_as(store, &other, &body, BUILD).await.unwrap();
}

#[tokio::test]
async fn retiring_is_never_blocked_by_the_active_limit() {
    let fixture = fixture().await;
    let store = &fixture.store;
    seed_services(&fixture, "gone", 500, true).await;
    seed_services(&fixture, "live", 999, false).await;
    register(store, &admin(), "last", 1).await.unwrap();
    let before = rows(&fixture).await;
    assert_eq!(before[2], 2_000);
    conflict(
        register(store, &admin(), "over", 1).await,
        "routing_capacity_exceeded",
    );
    // A taken id is reported before the limit.
    conflict(
        register(store, &admin(), "gone-0", 1).await,
        "service_already_registered",
    );
    assert_eq!(rows(&fixture).await, before);
    register(store, &ctx("other", "admin-1", Role::Admin), "over", 1)
        .await
        .unwrap();

    for id in ["live-0", "live-998", "last"] {
        retire(store, &admin(), id).await.unwrap();
    }
    register(store, &admin(), "over", 1).await.unwrap();
}

#[tokio::test]
async fn another_actor_reusing_a_request_key_makes_a_new_request() {
    let fixture = fixture().await;
    let store = &fixture.store;
    register(store, &admin(), "svc-a", 3).await.unwrap();
    let a = policy(NS, "svc-a");
    bind(store, "k1", 0, &a).await.unwrap();
    let second = ctx(NS, "admin-2", Role::Admin);
    conflict(
        bind_as(store, &second, &payload("k1", 0, &a), BUILD).await,
        "routing_binding_conflict",
    );
    let response = bind_as(store, &second, &payload("k1", 1, &a), BUILD)
        .await
        .unwrap();
    assert_eq!((response.binding_seq, response.replayed), (2, false));
}

#[tokio::test]
async fn a_policy_row_under_another_digest_is_not_read() {
    let fixture = fixture().await;
    let digest = hash(b"not the policy");
    forge_policy(&fixture, &digest, &policy(NS, "svc-a")).await;
    let mut session = fixture.store.session().await.unwrap();
    let found = session.routing_policy(&admin(), &digest).await;
    assert!(matches!(found, Err(Error::Internal)), "{found:?}");
}

#[tokio::test]
async fn a_row_filed_under_another_service_id_is_not_used() {
    let fixture = fixture().await;
    let (body, digest) = registration(NS, "svc-body", 3, &["vendor_default_v1"]);
    forge_service(&fixture, "svc-column", 1, &body, &digest).await;
    let bound = bind(&fixture.store, "k", 0, &policy(NS, "svc-column")).await;
    assert!(matches!(bound, Err(Error::Internal)), "{bound:?}");
}

#[tokio::test]
async fn a_current_binding_without_its_registration_is_not_read() {
    let fixture = fixture().await;
    let policy = policy(NS, "svc-none");
    let digest = canonical_fingerprint(&policy).unwrap();
    forge_policy(&fixture, &digest, &policy).await;
    let mut connection = raw(&fixture).await;
    sqlx::query("INSERT INTO model_routing_bindings VALUES(?,1,?,'forger',0,'k',?)")
        .bind(NS)
        .bind(&digest)
        .bind(hash(b"request"))
        .execute(&mut connection)
        .await
        .unwrap();
    connection.close().await.unwrap();
    current_is_internal(&fixture.store).await;
}

/// Binds to a forged registration whose digests follow from its bytes, so only
/// the edited price is wrong.
async fn forged_price(edit: fn(&mut Value)) {
    let fixture = fixture().await;
    let (body, _) = registration(NS, "svc-a", 3, &["vendor_default_v1"]);
    let mut stored: Value = serde_json::from_str(&body).unwrap();
    edit(&mut stored["price"]);
    stored["model_digest"] =
        json!(evo_storage::routing::model_identity_digest(NS, &stored).unwrap());
    let body = serde_json::to_string(&stored).unwrap();
    forge_service(&fixture, "svc-a", 1, &body, &hash(body.as_bytes())).await;
    let bound = bind(&fixture.store, "k", 0, &policy(NS, "svc-a")).await;
    assert!(matches!(bound, Err(Error::Internal)), "{bound:?}");
}

#[tokio::test]
async fn a_stored_price_with_an_extra_key_is_not_used() {
    forged_price(|price| price["cache_micros_per_mtok"] = json!(1)).await;
}

#[tokio::test]
async fn a_stored_price_in_another_currency_is_not_used() {
    forged_price(|price| price["currency"] = json!("EUR")).await;
}

/// Binds `svc-a`, then forges its retirement row from the stored columns.
async fn forged_retirement(edit: fn(String, String) -> (String, String)) {
    let fixture = fixture().await;
    let store = &fixture.store;
    register(store, &admin(), "svc-a", 3).await.unwrap();
    let a = policy(NS, "svc-a");
    bind(store, "k1", 0, &a).await.unwrap();
    let (body, digest) = registration(NS, "svc-a", 3, &["vendor_default_v1"]);
    let (body, digest) = edit(body, digest);
    forge_service(&fixture, "svc-a", 2, &body, &digest).await;
    current_is_internal(store).await;
    let before = rows(&fixture).await;
    let bound = bind(store, "k2", 1, &a).await;
    assert!(matches!(bound, Err(Error::Internal)), "{bound:?}");
    assert_eq!(rows(&fixture).await, before);
}

#[tokio::test]
async fn a_retirement_row_with_another_body_is_not_used() {
    forged_retirement(|_, digest| ("{}".into(), digest)).await;
}

#[tokio::test]
async fn a_retirement_row_with_another_digest_is_not_used() {
    forged_retirement(|body, _| (body, hash(b"{}"))).await;
}

#[tokio::test]
async fn a_used_request_key_does_not_register_again() {
    let fixture = fixture().await;
    let store = &fixture.store;
    register(store, &admin(), "svc-a", 3).await.unwrap();
    let before = rows(&fixture).await;
    let (body, digest) = registration(NS, "svc-b", 3, &["vendor_default_v1"]);
    conflict(
        insert(store, &admin(), "svc-b", "register-svc-a", &body, &digest).await,
        "request_key_payload_mismatch",
    );
    assert_eq!(rows(&fixture).await, before);
}

#[tokio::test]
async fn a_used_request_key_does_not_retire() {
    let fixture = fixture().await;
    let store = &fixture.store;
    register(store, &admin(), "svc-a", 3).await.unwrap();
    let before = rows(&fixture).await;
    let mut session = store.session().await.unwrap();
    conflict(
        session
            .retire_service_registration(&admin(), "svc-a", "register-svc-a", &hash(b"retire"), NOW)
            .await,
        "request_key_payload_mismatch",
    );
    session.commit().await.unwrap();
    assert_eq!(rows(&fixture).await, before);
}

async fn state_of(store: &Store, ctx: &Context, id: &str) -> ServiceState {
    let mut session = store.session().await.unwrap();
    let state = session.service_state(ctx, id).await.unwrap();
    session.commit().await.unwrap();
    state
}

#[tokio::test]
async fn the_state_of_a_service_is_read_per_namespace() {
    let fixture = fixture().await;
    let store = &fixture.store;
    let other = ctx("other", "admin-1", Role::Admin);
    assert_eq!(
        state_of(store, &admin(), "svc-a").await,
        ServiceState::Unregistered
    );
    register(store, &admin(), "svc-a", 1).await.unwrap();
    assert_eq!(
        state_of(store, &admin(), "svc-a").await,
        ServiceState::Active
    );
    assert_eq!(
        state_of(store, &other, "svc-a").await,
        ServiceState::Unregistered
    );
    retire(store, &admin(), "svc-a").await.unwrap();
    assert_eq!(
        state_of(store, &admin(), "svc-a").await,
        ServiceState::Retired
    );
    assert_eq!(
        state_of(store, &other, "svc-a").await,
        ServiceState::Unregistered
    );
    // The broker reads as the Host.
    let host = ctx(NS, "trusted-broker", Role::Host);
    assert_eq!(state_of(store, &host, "svc-a").await, ServiceState::Retired);
}

// A reservation is made by a Session that has read the state first. A retirement
// committed in between, by another process, must not leave that reservation.
#[tokio::test]
async fn a_write_after_a_read_that_a_retirement_overtook_fails() {
    let fixture = fixture().await;
    register(&fixture.store, &admin(), "svc-a", 1)
        .await
        .unwrap();
    register(&fixture.store, &admin(), "svc-b", 1)
        .await
        .unwrap();
    let mut session = fixture.store.session().await.unwrap();
    assert_eq!(
        session.service_state(&admin(), "svc-a").await.unwrap(),
        ServiceState::Active
    );
    let other = Store::open(&fixture.path).await.unwrap();
    retire(&other, &admin(), "svc-a").await.unwrap();
    let written = session
        .retire_service_registration(&admin(), "svc-b", "late-write", &hash(b"late-write"), NOW)
        .await;
    assert!(written.is_err(), "{written:?}");
    drop(session);
    assert_eq!(
        state_of(&fixture.store, &admin(), "svc-b").await,
        ServiceState::Active
    );
}

/// [`policy`] with `merge` routed to `merge` as well.
fn policy_with_merge(service: &str, merge: &str) -> Value {
    let mut policy = policy(NS, service);
    policy["stages"]["merge"] = json!({"mode": "service", "service_id": merge});
    policy
}

#[tokio::test]
async fn a_policy_is_read_by_digest_with_all_its_services() {
    let fixture = fixture().await;
    let store = &fixture.store;
    register(store, &admin(), "svc-b", 3).await.unwrap();
    register(store, &admin(), "svc-a", 2).await.unwrap();
    let first = bind(store, "k1", 0, &policy_with_merge("svc-b", "svc-a"))
        .await
        .unwrap();
    bind(store, "k2", 1, &policy(NS, "svc-a")).await.unwrap();
    retire(store, &admin(), "svc-a").await.unwrap();

    let mut session = store.session().await.unwrap();
    let read = session
        .routing_policy_with_services(&admin(), &first.policy_digest)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.policy.digest().unwrap(), first.policy_digest);
    assert_eq!(read.services.keys().collect::<Vec<_>>(), ["svc-a", "svc-b"]);
    assert!(read.services["svc-a"].retired);
    assert!(!read.services["svc-b"].retired);

    // The environment component covers every referenced service.
    let digests = read
        .services
        .iter()
        .map(|(id, service)| (id.clone(), service.registration_digest.clone()))
        .collect();
    let expected = canonical_fingerprint(&json!({
        "policy_digest": first.policy_digest,
        "services": [
            {"service_id": "svc-a",
             "registration_digest": read.services["svc-a"].registration_digest},
            {"service_id": "svc-b",
             "registration_digest": read.services["svc-b"].registration_digest},
        ],
    }))
    .unwrap();
    assert_eq!(
        evo_core::routing::component_sha256(&read.policy, &digests).unwrap(),
        expected
    );

    for (ctx, digest) in [
        (admin(), hash(b"unknown")),
        (ctx("other", "admin-1", Role::Admin), first.policy_digest),
    ] {
        assert!(
            session
                .routing_policy_with_services(&ctx, &digest)
                .await
                .unwrap()
                .is_none()
        );
    }
}

#[tokio::test]
async fn a_policy_without_one_of_its_registrations_is_not_read() {
    let fixture = fixture().await;
    register(&fixture.store, &admin(), "svc-a", 2)
        .await
        .unwrap();
    let policy = policy_with_merge("svc-a", "svc-none");
    let digest = canonical_fingerprint(&policy).unwrap();
    forge_policy(&fixture, &digest, &policy).await;
    let mut session = fixture.store.session().await.unwrap();
    let read = session
        .routing_policy_with_services(&admin(), &digest)
        .await;
    assert!(matches!(read, Err(Error::Internal)), "{read:?}");
}

#[tokio::test]
async fn the_price_version_follows_the_service_set_not_the_route() {
    let fixture = fixture().await;
    let store = &fixture.store;
    for id in ["svc-a", "svc-b", "svc-c"] {
        register(store, &admin(), id, 2).await.unwrap();
    }
    let first = bind(store, "k1", 0, &policy_with_merge("svc-a", "svc-b"))
        .await
        .unwrap();
    let rerouted = bind(store, "k2", 1, &policy_with_merge("svc-b", "svc-a"))
        .await
        .unwrap();
    assert_ne!(rerouted.policy_digest, first.policy_digest);
    assert_eq!(rerouted.pricing_version, first.pricing_version);
    let swapped = bind(store, "k3", 2, &policy_with_merge("svc-a", "svc-c"))
        .await
        .unwrap();
    assert_ne!(swapped.pricing_version, first.pricing_version);
}
