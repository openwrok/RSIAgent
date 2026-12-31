//! Write-side and audit-walk validation tests for multi-identity
//! `HostAttribution` audit rows (plan2:AM-42, plan2:MT-14).

use evo_core::{Context, Error, HostAttribution, Role, ServiceRunIngress, hash};
use evo_storage::Store;
use serde_json::json;
use sqlx::{Connection, Row, SqliteConnection};

const NS: &str = "ns-attr-audit";

fn ctx(actor: &str, role: Role) -> Context {
    Context::new(NS, actor, role).unwrap()
}

async fn count_audit_rows(path: &std::path::Path) -> i64 {
    let mut conn = SqliteConnection::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    let row = sqlx::query("SELECT COUNT(*) AS cnt FROM audit WHERE namespace = ?")
        .bind(NS)
        .fetch_one(&mut conn)
        .await
        .unwrap();
    let cnt = row.get::<i64, _>("cnt");
    conn.close().await.unwrap();
    cnt
}

async fn insert_chained_audit_row(path: &std::path::Path, payload_json: &str) {
    let mut conn = SqliteConnection::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    let prev: Option<String> = sqlx::query_scalar(
        "SELECT digest FROM audit WHERE namespace = ? ORDER BY seq DESC LIMIT 1",
    )
    .bind(NS)
    .fetch_optional(&mut conn)
    .await
    .unwrap();
    let prev = prev.unwrap_or_default();
    let digest = hash(format!("{prev}\n{payload_json}").as_bytes());
    sqlx::query("INSERT INTO audit(namespace, payload, previous_hash, digest) VALUES(?, ?, ?, ?)")
        .bind(NS)
        .bind(payload_json)
        .bind(prev)
        .bind(digest)
        .execute(&mut conn)
        .await
        .unwrap();
    conn.close().await.unwrap();
}

#[tokio::test]
async fn write_rejects_non_host_context_with_attribution_and_writes_zero_rows() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rsia.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let agent = ctx("agent-a", Role::Agent);
    let attr = HostAttribution {
        actor_host: "host-a".into(),
        actor_host_class: "hc-a".into(),
        source_ingress: Some(ServiceRunIngress::Http),
    };

    let mut session = store.session().await.unwrap();
    let err = session
        .audit_with_host_attribution(&agent, "optimization.source.host", "ent-1", Some(&attr))
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Forbidden),
        "expected Forbidden for non-Host attribution write, got: {err:?}"
    );
    drop(session);
    store.close().await;
    assert_eq!(count_audit_rows(&path).await, 0);
}

#[tokio::test]
async fn write_rejects_invalid_actor_host_class_and_writes_zero_rows() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rsia.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let host = ctx("host-a", Role::Host);
    let bad_attr = HostAttribution {
        actor_host: "host-a".into(),
        actor_host_class: "Bad Class!".into(),
        source_ingress: Some(ServiceRunIngress::Http),
    };

    let mut session = store.session().await.unwrap();
    let err = session
        .audit_with_host_attribution(&host, "optimization.source.host", "ent-2", Some(&bad_attr))
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Invalid(_)),
        "expected Invalid for malformed actor_host_class write, got: {err:?}"
    );
    drop(session);
    store.close().await;
    assert_eq!(count_audit_rows(&path).await, 0);
}

#[tokio::test]
async fn walk_audit_rejects_actor_host_without_actor_host_class() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rsia.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let admin = ctx("admin", Role::Admin);
    let reader = ctx("worker", Role::Worker);

    let payload = json!({
        "actor": "host-gateway",
        "role": "host",
        "operation": "optimization.source.host",
        "entity": "ent-missing-class",
        "timestamp": 1_700_000_001i64,
        "actor_host": "host-a"
    })
    .to_string();
    insert_chained_audit_row(&path, &payload).await;
    assert_eq!(store.verify_audit(&admin).await.unwrap(), 1);

    let d_val = hash(b"val");
    let mut session = store.session().await.unwrap();
    let err = session
        .has_role_audit_witness(&reader, Role::Admin, "witness.op", &d_val)
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Conflict(_)),
        "expected Conflict when actor_host is present without actor_host_class, got: {err:?}"
    );
    drop(session);
    store.close().await;
}

#[tokio::test]
async fn walk_audit_rejects_attribution_on_non_host_role() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rsia.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let admin = ctx("admin", Role::Admin);
    let reader = ctx("worker", Role::Worker);

    let payload = json!({
        "actor": "agent-a",
        "role": "agent",
        "operation": "service.prepare",
        "entity": "ent-wrong-role",
        "timestamp": 1_700_000_002i64,
        "actor_host": "host-a",
        "actor_host_class": "hc-a",
        "source_ingress": "http"
    })
    .to_string();
    insert_chained_audit_row(&path, &payload).await;
    assert_eq!(store.verify_audit(&admin).await.unwrap(), 1);

    let d_val = hash(b"val");
    let mut session = store.session().await.unwrap();
    let err = session
        .has_role_audit_witness(&reader, Role::Admin, "witness.op", &d_val)
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Conflict(_)),
        "expected Conflict when host attribution appears on non-host role, got: {err:?}"
    );
    drop(session);
    store.close().await;
}

#[tokio::test]
async fn walk_audit_rejects_invalid_actor_host_class_format() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rsia.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let admin = ctx("admin", Role::Admin);
    let reader = ctx("worker", Role::Worker);

    let payload = json!({
        "actor": "host-gateway",
        "role": "host",
        "operation": "optimization.source.host",
        "entity": "ent-bad-class",
        "timestamp": 1_700_000_003i64,
        "actor_host": "host-a",
        "actor_host_class": "Bad Class!",
        "source_ingress": "http"
    })
    .to_string();
    insert_chained_audit_row(&path, &payload).await;
    assert_eq!(store.verify_audit(&admin).await.unwrap(), 1);

    let d_val = hash(b"val");
    let mut session = store.session().await.unwrap();
    let err = session
        .has_role_audit_witness(&reader, Role::Admin, "witness.op", &d_val)
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Conflict(_)),
        "expected Conflict when actor_host_class format is invalid, got: {err:?}"
    );
    drop(session);
    store.close().await;
}

#[tokio::test]
async fn walk_audit_rejects_source_ingress_without_host_attribution() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rsia.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let admin = ctx("admin", Role::Admin);
    let reader = ctx("worker", Role::Worker);

    let payload = json!({
        "actor": "host-gateway",
        "role": "host",
        "operation": "optimization.source.host",
        "entity": "ent-orphan-ingress",
        "timestamp": 1_700_000_004i64,
        "source_ingress": "http"
    })
    .to_string();
    insert_chained_audit_row(&path, &payload).await;
    assert_eq!(store.verify_audit(&admin).await.unwrap(), 1);

    let d_val = hash(b"val");
    let mut session = store.session().await.unwrap();
    let err = session
        .has_role_audit_witness(&reader, Role::Admin, "witness.op", &d_val)
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Conflict(_)),
        "expected Conflict when source_ingress is set without host attribution, got: {err:?}"
    );
    drop(session);
    store.close().await;
}

#[tokio::test]
async fn walk_audit_accepts_interleaved_five_key_and_eight_key_rows() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rsia.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let admin = ctx("admin", Role::Admin);
    let host = ctx("host-gateway", Role::Host);
    let reader = ctx("worker", Role::Worker);
    let attr_http = HostAttribution {
        actor_host: "host-a".into(),
        actor_host_class: "hc-a".into(),
        source_ingress: Some(ServiceRunIngress::Http),
    };
    let attr_none_ingress = HostAttribution {
        actor_host: "host-b".into(),
        actor_host_class: "hc-b".into(),
        source_ingress: None,
    };

    let d_v1 = hash(b"v1");
    let d_v2 = hash(b"v2");
    let mut session = store.session().await.unwrap();
    session.audit(&admin, "witness.op", &d_v1).await.unwrap();
    session
        .audit_with_host_attribution(
            &host,
            "optimization.source.host",
            "trace-1",
            Some(&attr_http),
        )
        .await
        .unwrap();
    session
        .audit_with_host_attribution(
            &host,
            "release.application",
            "app-1",
            Some(&attr_none_ingress),
        )
        .await
        .unwrap();
    session.audit(&admin, "witness.op", &d_v2).await.unwrap();
    session.commit().await.unwrap();

    assert_eq!(store.verify_audit(&admin).await.unwrap(), 4);
    let mut session = store.session().await.unwrap();
    assert!(
        session
            .has_role_audit_witness(&reader, Role::Admin, "witness.op", &d_v2)
            .await
            .unwrap()
    );
    assert!(
        !session
            .has_role_audit_witness(&reader, Role::Admin, "witness.op", &d_v1)
            .await
            .unwrap()
    );
    session.commit().await.unwrap();
    store.close().await;
}
