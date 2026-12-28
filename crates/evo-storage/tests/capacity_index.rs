//! Run, event and skill counts read through partial indexes (plan2:D-104,
//! plan2:D-114, plan2:A1-20).
use evo_core::capacity::CapacityItem as I;
use evo_core::{Context, Role, hash};
use evo_storage::Store;
use evo_storage::lifecycle::{CleanupState, LifecycleStore, TypedObjectRef};
use serde_json::{Value, json};

fn admin() -> Context {
    Context::new("a", "admin", Role::Admin).unwrap()
}

async fn database() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("rsia.sqlite3")).await.unwrap();
    (dir, store)
}

async fn put(store: &Store, kind: &str, id: &str, body: &Value) {
    let ctx = admin();
    let mut session = store.session().await.unwrap();
    session
        .put(&ctx, kind, id, ctx.actor(), body)
        .await
        .unwrap();
    session.commit().await.unwrap();
}

async fn edge(store: &Store, src: &str, dst_kind: &str, dst: &str) {
    let mut session = store.session().await.unwrap();
    session
        .put_edge(&admin(), "artifact", src, dst_kind, dst)
        .await
        .unwrap();
    session.commit().await.unwrap();
}

async fn used(store: &Store, item: I) -> u64 {
    let mut session = store.session().await.unwrap();
    let used = session.capacity_used(item).await.unwrap();
    session.commit().await.unwrap();
    used
}

async fn source_run(store: &Store, id: &str) {
    let body = json!({"schema_version":"rsia.optimization.source.v1",
      "record":{"id":id,"body":id.as_bytes(),"parent_family":format!("family-{id}"),"task_origin":"trusted_run","execution_attestation":"trusted_host","purpose":"development"},
      "trace":{"run_id":id,"parent_family":format!("family-{id}"),"source_digest":hash(id.as_bytes()),"purpose":"development","outcome":"success","diagnosis":null,"excerpt":id,"seed":1},"excerpt_start":0,"excerpt_end":id.len()});
    put(store, "run", id, &body).await;
}

fn service_run(id: &str) -> Value {
    json!({"id":id,"owner":"admin","goal":"goal","snapshot_id":"snapshot","improver_version":"i0",
      "capabilities":[],"status":"prepared","source":"trusted_host_snapshot","created_at":1})
}

async fn revoke(store: &Store, source: &str) {
    let ctx = admin();
    let source = TypedObjectRef {
        kind: "run".into(),
        id: source.into(),
    };
    let mut status = LifecycleStore::begin_revoke(&ctx, store, source, "fixture", 10)
        .await
        .unwrap();
    for now in 11..200 {
        if status.state == CleanupState::Complete {
            return;
        }
        assert_ne!(status.state, CleanupState::Failed, "{status:?}");
        status = LifecycleStore::cleanup_step(&ctx, store, &status.job_id, 32, now)
            .await
            .unwrap();
    }
    panic!("cleanup did not complete: {status:?}");
}

#[tokio::test]
async fn forged_marker_on_a_service_run_keeps_occupying() {
    let (_dir, store) = database().await;
    put(&store, "artifact", "service", &service_run("service")).await;
    assert_eq!(used(&store, I::Run).await, 1);

    let mut tagged = service_run("service");
    tagged["schema_version"] = json!("rsia.redacted.v1");
    put(&store, "artifact", "service", &tagged).await;
    assert_eq!(used(&store, I::Run).await, 1);

    // The exact shape of a lawful redaction, with no cleanup behind it.
    let forged = json!({"id":"service","schema_version":"rsia.redacted.v1","state":"source_revoked",
      "original_kind":"artifact","original_schema":null,"original_digest":hash(b"x"),"metadata":{"status":"prepared"}});
    put(&store, "artifact", "service", &forged).await;
    assert_eq!(used(&store, I::Run).await, 1);

    // A run object of the same identity is one run, marked or not.
    put(&store, "run", "service", &json!({"id":"service"})).await;
    assert_eq!(used(&store, I::Run).await, 1);
    put(&store, "artifact", "service", &service_run("service")).await;
    assert_eq!(used(&store, I::Run).await, 1);
}

#[tokio::test]
async fn lawful_cleanup_frees_a_service_run_and_an_archive_is_not_a_run() {
    let (_dir, store) = database().await;
    source_run(&store, "source").await;
    put(&store, "artifact", "service", &service_run("service")).await;
    edge(&store, "service", "run", "source").await;
    put(
        &store,
        "artifact",
        "archived",
        &json!({"schema_version":"rsia.service_run_archive.v1","id":"archived","owner":"admin",
          "snapshot_id":"snapshot","created_at":1,"original_sha256":hash(b"x"),"archived_at":2}),
    )
    .await;
    assert_eq!(used(&store, I::Run).await, 2);
    revoke(&store, "source").await;
    assert_eq!(used(&store, I::Run).await, 0);
}

#[tokio::test]
async fn import_results_add_the_events_they_declare() {
    let (_dir, store) = database().await;
    put(&store, "event", "one", &json!({"id":"one"})).await;
    put(
        &store,
        "artifact",
        "import",
        &json!({"id":"import","schema_version":"rsia.e16.import_result.v3","payload":{"aggregate_summary":{"total_events":7}}}),
    )
    .await;
    put(
        &store,
        "artifact",
        "unreadable",
        &json!({"id":"unreadable","schema_version":"rsia.e16.import_result.v1","payload":{}}),
    )
    .await;
    assert_eq!(used(&store, I::Event).await, 9);
    // A marker alone frees neither an event object nor a declared count.
    put(
        &store,
        "event",
        "one",
        &json!({"id":"one","schema_version":"rsia.redacted.v1"}),
    )
    .await;
    put(
        &store,
        "artifact",
        "import",
        &json!({"id":"import","schema_version":"rsia.redacted.v1","original_schema":"rsia.e16.import_result.v3","metadata":{}}),
    )
    .await;
    assert_eq!(used(&store, I::Event).await, 3);
}

#[tokio::test]
async fn a_marked_release_candidate_proves_no_projection() {
    let (_dir, store) = database().await;
    put(
        &store,
        "artifact",
        "candidate",
        &json!({"id":"candidate","schema_version":"rsia.release_candidate.v2"}),
    )
    .await;
    assert_eq!(used(&store, I::Skill).await, 1);
    put(
        &store,
        "artifact",
        "staged",
        &json!({"id":"staged","schema_version":"rsia.e16.staged_asset.v1",
          "payload":{"package_kind":"skill","candidate_ref":"candidate"}}),
    )
    .await;
    assert_eq!(used(&store, I::Skill).await, 2);
    edge(&store, "candidate", "artifact", "staged").await;
    assert_eq!(used(&store, I::Skill).await, 1);
    // A marked candidate is no longer current, so it proves nothing.
    put(
        &store,
        "artifact",
        "candidate",
        &json!({"id":"candidate","schema_version":"rsia.redacted.v1","original_schema":"rsia.release_candidate.v2"}),
    )
    .await;
    assert_eq!(used(&store, I::Skill).await, 2);
}
