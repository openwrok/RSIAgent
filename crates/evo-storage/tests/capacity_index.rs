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

/// Capacity-index forgery tests overwrite live service-run rows in place; assert
/// that `Session::put` enforces current-form immutability before updating SQLite
/// directly to simulate a forged marker row.
async fn put_or_tamper(
    store: &Store,
    path: &std::path::Path,
    ctx: &Context,
    kind: &str,
    id: &str,
    body: &Value,
) {
    use evo_storage::sqlx::Connection as _;
    let mut session = store.session().await.unwrap();
    match session.put(ctx, kind, id, ctx.actor(), body).await {
        Ok(()) => session.commit().await.unwrap(),
        Err(evo_core::Error::Conflict(msg))
            if msg == "service run current form is immutable in place" =>
        {
            drop(session);
            let mut conn = evo_storage::sqlx::SqliteConnection::connect(&format!(
                "sqlite://{}",
                path.display()
            ))
            .await
            .unwrap();
            let changed = evo_storage::sqlx::query(
                "UPDATE objects SET owner=?, body=?, revision=revision+1
                 WHERE namespace=? AND kind=? AND id=?",
            )
            .bind(ctx.actor())
            .bind(body.to_string())
            .bind(ctx.namespace())
            .bind(kind)
            .bind(id)
            .execute(&mut conn)
            .await
            .unwrap();
            assert_eq!(changed.rows_affected(), 1);
            conn.close().await.unwrap();
        }
        Err(other) => panic!("unexpected put failure in capacity_index test: {other:?}"),
    }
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
    let (dir, store) = database().await;
    let path = dir.path().join("rsia.sqlite3");
    let ctx = admin();
    put(&store, "artifact", "service", &service_run("service")).await;
    assert_eq!(used(&store, I::Run).await, 1);

    let mut tagged = service_run("service");
    tagged["schema_version"] = json!("rsia.redacted.v1");
    put_or_tamper(&store, &path, &ctx, "artifact", "service", &tagged).await;
    assert_eq!(used(&store, I::Run).await, 1);

    // The exact shape of a lawful redaction, with no cleanup behind it.
    let forged = json!({"id":"service","schema_version":"rsia.redacted.v1","state":"source_revoked",
      "original_kind":"artifact","original_schema":null,"original_digest":hash(b"x"),"metadata":{"status":"prepared"}});
    put_or_tamper(&store, &path, &ctx, "artifact", "service", &forged).await;
    assert_eq!(used(&store, I::Run).await, 1);

    // A run object of the same identity is one run, marked or not.
    put(&store, "run", "service", &json!({"id":"service"})).await;
    assert_eq!(used(&store, I::Run).await, 1);
    put_or_tamper(
        &store,
        &path,
        &ctx,
        "artifact",
        "service",
        &service_run("service"),
    )
    .await;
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

#[tokio::test]
async fn every_release_candidate_version_takes_a_skill_slot() {
    let (_dir, store) = database().await;
    for (n, version) in ["v1", "v2", "v3"].into_iter().enumerate() {
        let schema = format!("rsia.release_candidate.{version}");
        let current = json!({"id":version,"schema_version":schema});
        put(&store, "artifact", version, &current).await;
        assert_eq!(used(&store, I::Skill).await, n as u64 + 1, "{version}");
        // A marker without a finished cleanup keeps the slot.
        let marked =
            json!({"id":version,"schema_version":"rsia.redacted.v1","original_schema":schema});
        put(&store, "artifact", version, &marked).await;
        assert_eq!(used(&store, I::Skill).await, n as u64 + 1, "{version}");
    }
    let next = json!({"id":"v4","schema_version":"rsia.release_candidate.v4"});
    put(&store, "artifact", "v4", &next).await;
    assert_eq!(used(&store, I::Skill).await, 3);
}

#[tokio::test]
async fn lawful_cleanup_frees_a_v3_candidate() {
    let (_dir, store) = database().await;
    source_run(&store, "source").await;
    let candidate = json!({"id":"candidate","schema_version":"rsia.release_candidate.v3",
        "bundle_digest":hash(b"bundle")});
    put(&store, "artifact", "candidate", &candidate).await;
    edge(&store, "candidate", "run", "source").await;
    // The same identity in another namespace is a second skill, and the cleanup
    // of this namespace leaves it alone.
    let other = Context::new("b", "admin", Role::Admin).unwrap();
    let mut session = store.session().await.unwrap();
    session
        .put(&other, "artifact", "candidate", other.actor(), &candidate)
        .await
        .unwrap();
    session.commit().await.unwrap();
    assert_eq!(used(&store, I::Skill).await, 2);
    revoke(&store, "source").await;
    assert_eq!(used(&store, I::Skill).await, 1);
}

/// Every field of a redaction, naming an `rsia.` schema.
fn redaction(id: &str) -> Value {
    json!({"id":id,"schema_version":"rsia.redacted.v1","state":"source_revoked",
      "original_kind":"artifact","original_schema":"rsia.x","original_digest":hash(b"x"),"metadata":{}})
}

#[tokio::test]
async fn a_marker_short_of_a_redaction_shape_keeps_the_run_slot() {
    let (_dir, store) = database().await;
    let tag = |schema: Value| {
        let mut body = service_run("service");
        body["schema_version"] = json!("rsia.redacted.v1");
        body["original_schema"] = schema;
        body
    };
    let mut purpose = service_run("service");
    purpose["schema_version"] = json!("rsia.redacted.v1");
    purpose["metadata"] = json!({"purpose":"development"});
    let mut forged = vec![tag(json!("x")), tag(json!(5)), purpose];
    for key in [
        "state",
        "original_kind",
        "original_schema",
        "original_digest",
        "metadata",
    ] {
        let mut missing = redaction("service");
        missing.as_object_mut().unwrap().remove(key);
        forged.push(missing);
        let mut null = redaction("service");
        null[key] = Value::Null;
        forged.push(null);
    }
    let mut other = redaction("service");
    other["original_schema"] = json!("other.schema.v1");
    forged.push(other);
    // A row that still says it is a service run, whatever else it says.
    let mut host = redaction("service");
    host["source"] = json!("trusted_host_snapshot");
    forged.push(host);
    for body in forged {
        put(&store, "artifact", "service", &body).await;
        assert_eq!(used(&store, I::Run).await, 1, "{body}");
    }
}

/// Such a row no longer tells whether it was a run.
#[tokio::test]
async fn a_complete_redaction_shape_of_an_rsia_schema_holds_no_run_slot() {
    let (_dir, store) = database().await;
    put(&store, "artifact", "service", &redaction("service")).await;
    assert_eq!(used(&store, I::Run).await, 0);
}

#[tokio::test]
async fn one_id_in_two_namespaces_is_two_runs() {
    let (dir, store) = database().await;
    let path = dir.path().join("rsia.sqlite3");
    let other = Context::new("b", "admin", Role::Admin).unwrap();
    let put_other = async |body: &Value| {
        put_or_tamper(&store, &path, &other, "artifact", "service", body).await;
    };
    put(&store, "artifact", "service", &service_run("service")).await;
    put_other(&service_run("service")).await;
    assert_eq!(used(&store, I::Run).await, 2);
    // A marked row is not covered by the unmarked row of another namespace.
    put_other(&json!({"id":"service","schema_version":"rsia.redacted.v1"})).await;
    assert_eq!(used(&store, I::Run).await, 2);
}

#[tokio::test]
async fn source_selections_and_other_schemaless_artifacts_are_no_runs() {
    let (_dir, store) = database().await;
    put(&store, "artifact", "selection", &selection()).await;
    put(&store, "artifact", "other", &json!({"id":"other"})).await;
    assert_eq!(used(&store, I::Run).await, 0);
}

fn selection() -> Value {
    json!({"roots":[],"run_ids":["source"],"purpose":"development","allow_model_excerpts":true})
}

#[tokio::test]
async fn an_unfinished_cleanup_of_a_source_selection_holds_a_run_slot_until_it_completes() {
    let (_dir, store) = database().await;
    source_run(&store, "source").await;
    for id in ["first", "second", "third"] {
        put(&store, "artifact", id, &selection()).await;
        edge(&store, id, "run", "source").await;
    }
    // The source run alone.
    assert_eq!(used(&store, I::Run).await, 1);
    let ctx = admin();
    let source = TypedObjectRef {
        kind: "run".into(),
        id: "source".into(),
    };
    let mut status = LifecycleStore::begin_revoke(&ctx, &store, source, "fixture", 10)
        .await
        .unwrap();
    let mut held = 0;
    for now in 11..200 {
        status = LifecycleStore::cleanup_step(&ctx, &store, &status.job_id, 1, now)
            .await
            .unwrap();
        if status.state == CleanupState::Complete {
            break;
        }
        assert_ne!(status.state, CleanupState::Failed, "{status:?}");
        held = held.max(used(&store, I::Run).await);
    }
    assert_eq!(status.state, CleanupState::Complete);
    // The source and the selections already redacted.
    assert!(held > 1, "{held}");
    assert_eq!(used(&store, I::Run).await, 0);
}

#[tokio::test]
async fn a_staged_package_of_another_kind_is_no_skill() {
    let (_dir, store) = database().await;
    put(
        &store,
        "artifact",
        "staged",
        &json!({"id":"staged","schema_version":"rsia.e16.staged_asset.v1","payload":{"package_kind":"prompt"}}),
    )
    .await;
    assert_eq!(used(&store, I::Skill).await, 0);
    put(
        &store,
        "artifact",
        "staged",
        &json!({"id":"staged","schema_version":"rsia.redacted.v1",
          "original_schema":"rsia.e16.staged_asset.v1","metadata":{"payload":{"package_kind":"prompt"}}}),
    )
    .await;
    assert_eq!(used(&store, I::Skill).await, 0);
}

#[tokio::test]
async fn a_candidate_and_artifact_sharing_one_id_in_one_namespace_are_two_skills() {
    let (_dir, store) = database().await;
    put(
        &store,
        "candidate",
        "shared-id",
        &json!({"id":"shared-id","proposal":{"kind":"skill"}}),
    )
    .await;
    put(
        &store,
        "artifact",
        "shared-id",
        &json!({"id":"shared-id","schema_version":"rsia.release_candidate.v2"}),
    )
    .await;
    assert_eq!(used(&store, I::Skill).await, 2);

    // Fill to the Skill limit (200) using 198 more distinct skills so the index
    // bound must also count both rows for `shared-id` (200) instead of
    // deduplicating by `(namespace, id)` (199) and wrongly admitting one more.
    let fill = (I::Skill.limit() - 2) as usize;
    let ctx = admin();
    let mut session = store.session().await.unwrap();
    for i in 0..fill {
        let id = format!("fill-skill-{i}");
        session
            .put(
                &ctx,
                "artifact",
                &id,
                ctx.actor(),
                &json!({"id": id, "schema_version": "rsia.release_candidate.v2"}),
            )
            .await
            .unwrap();
    }
    let refused = session.admit_capacity(&[(I::Skill, 1)]).await;
    assert!(
        matches!(
            refused,
            Err(evo_core::Error::Capacity(ref conflict))
                if conflict.item == I::Skill && conflict.used == I::Skill.limit()
        ),
        "skill bound must refuse at limit when candidate and artifact share an id: {refused:?}"
    );
}

#[tokio::test]
async fn a_null_schema_service_run_is_not_freed_by_non_content_redacted_events() {
    let (dir, store) = database().await;
    source_run(&store, "source").await;
    put(&store, "artifact", "service", &service_run("service")).await;
    edge(&store, "service", "run", "source").await;
    revoke(&store, "source").await;
    assert_eq!(used(&store, I::Run).await, 0);

    // Replacing the proving `content_redacted` event with another proving event
    // kind (even with valid JSON details) must not prove a null-schema artifact.
    let db_path = dir.path().join("rsia.sqlite3");
    store.close().await;
    let mut conn = sqlx::ConnectOptions::connect(
        &sqlx::sqlite::SqliteConnectOptions::new().filename(&db_path),
    )
    .await
    .unwrap();
    for (event_kind, details) in [
        ("e16_content_redacted", r#"{"record_kind":"artifact"}"#),
        (
            "world_content_redacted",
            r#"{"original_digest":"0000000000000000000000000000000000000000000000000000000000000000"}"#,
        ),
    ] {
        sqlx::query(
            "UPDATE revoke_cleanup_events SET event_kind=?, details=? WHERE node_id='service'",
        )
        .bind(event_kind)
        .bind(details)
        .execute(&mut conn)
        .await
        .unwrap();
        let reopened = Store::open(&db_path).await.unwrap();
        assert_eq!(
            used(&reopened, I::Run).await,
            1,
            "null-schema service run must keep occupying under {event_kind}"
        );
        reopened.close().await;
    }
    sqlx::Connection::close(conn).await.unwrap();
}
