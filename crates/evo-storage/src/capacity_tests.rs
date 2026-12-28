//! The capacity indexes against the queries that read them (plan2:D-104,
//! plan2:A1-20).
use super::*;
use crate::Store;
use crate::lifecycle::{CleanupState, LifecycleStore, TypedObjectRef};
use evo_core::capacity::CapacityItem as I;
use evo_core::{Context, Role, hash};
use serde_json::json;
use std::time::Instant;

// The store-open inventory reads this file on its own: say it is test code.
#[cfg(test)]
async fn database() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("rsia.sqlite3")).await.unwrap();
    (dir, store)
}

fn words(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[tokio::test]
async fn index_predicates_are_the_predicates_the_queries_use() {
    let (_dir, store) = database().await;
    let mut session = store.session().await.unwrap();
    for (index, predicate, staged) in [
        ("objects_capacity_run", RUN_PREDICATE, false),
        ("objects_capacity_event", EVENT_PREDICATE, false),
        ("objects_capacity_skill", SKILL_PREDICATE, true),
    ] {
        let ddl: String = sqlx::query_scalar("SELECT sql FROM sqlite_master WHERE name=?")
            .bind(index)
            .fetch_one(&mut *session.tx)
            .await
            .unwrap();
        let mut columns = format!("(namespace, id, kind, {MARKER}");
        if staged {
            columns = format!("{columns}, {STAGED}");
        }
        assert_eq!(
            words(&ddl),
            words(&format!(
                "CREATE INDEX {index} ON objects{columns}, ({predicate})) WHERE {predicate}"
            ))
        );
    }
}

#[tokio::test]
async fn every_capacity_query_searches_its_partial_index() {
    let (_dir, store) = database().await;
    let mut session = store.session().await.unwrap();
    // Every scan is answered by the index alone: bodies are fetched afterwards,
    // by primary key, only for the identities that need them.
    for (query, index) in [
        (run_count_query(), "objects_capacity_run"),
        (run_marked_query(), "objects_capacity_run"),
        (event_count_query(), "objects_capacity_event"),
        (event_read_query(), "objects_capacity_event"),
        (skill_query(), "objects_capacity_skill"),
    ] {
        let plan: Vec<String> =
            sqlx::query(sqlx::AssertSqlSafe(format!("EXPLAIN QUERY PLAN {query}")))
                .fetch_all(&mut *session.tx)
                .await
                .unwrap()
                .iter()
                .map(|row| row.get("detail"))
                .collect();
        let used = format!("USING COVERING INDEX {index}");
        assert!(
            plan.iter().any(|line| line.contains(&used)),
            "{query}: {plan:?}"
        );
        for line in &plan {
            assert!(
                !line.contains("SCAN objects") || line.contains("INDEX"),
                "{query}: {plan:?}"
            );
        }
    }
}

/// The count read from every row of the store, as the earlier implementation did.
async fn reference(tx: &mut Transaction<'_, Sqlite>) -> (u64, u64, u64) {
    let rows = sqlx::query("SELECT namespace,kind,id,owner,body FROM objects")
        .fetch_all(&mut **tx)
        .await
        .unwrap();
    let mut runs = BTreeSet::new();
    let mut events = 0;
    let mut skills = BTreeSet::new();
    let mut current = BTreeSet::new();
    let mut staged = Vec::new();
    for row in rows {
        let namespace: String = row.get("namespace");
        let kind: String = row.get("kind");
        let id: String = row.get("id");
        let value = crate::lifecycle::parse_strict_json(row.get("body")).unwrap();
        let marked = value["schema_version"] == "rsia.redacted.v1";
        if marked
            && lawfully_redacted(tx, &namespace, &kind, &id, row.get("owner"), &value)
                .await
                .unwrap()
        {
            continue;
        }
        let schema = if marked {
            &value["original_schema"]
        } else {
            &value["schema_version"]
        };
        let schema = schema.as_str().unwrap_or("");
        let header = if marked { &value["metadata"] } else { &value };
        let artifact = kind == "artifact";
        let host = value["source"] == "trusted_host_snapshot";
        if kind == "run"
            || (artifact
                && ((value["schema_version"].is_null() && host)
                    || (marked
                        && (host
                            || (value["original_schema"].is_null()
                                && value["metadata"]["purpose"].is_null())))))
        {
            runs.insert((namespace.clone(), id.clone()));
        }
        if kind == "event" {
            events += 1;
        }
        if artifact && schema.starts_with("rsia.e16.import_result.v") {
            events += header["payload"]["aggregate_summary"]["total_events"]
                .as_u64()
                .unwrap_or(1);
        }
        if kind == "candidate" && (value["proposal"]["kind"] == "skill" || marked) {
            skills.insert((namespace.clone(), format!("candidate:{id}")));
        }
        if artifact && schema.starts_with("rsia.release_candidate.v") {
            skills.insert((namespace.clone(), format!("artifact:{id}")));
            if !marked {
                current.insert((namespace.clone(), id.clone()));
            }
        }
        if artifact
            && schema == "rsia.e16.staged_asset.v1"
            && header["payload"]["package_kind"] == "skill"
        {
            skills.insert((namespace.clone(), format!("artifact:{id}")));
            let candidate = header["payload"]["candidate_ref"].as_str();
            staged.push((namespace, id, candidate.map(str::to_owned)));
        }
    }
    for (namespace, id, candidate) in staged {
        let Some(candidate) = candidate else { continue };
        let edge: i64 = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM dependencies WHERE namespace=? AND src_kind='artifact' AND src_id=? AND dst_kind='artifact' AND dst_id=?)")
            .bind(&namespace).bind(&candidate).bind(&id).fetch_one(&mut **tx).await.unwrap();
        if edge != 0 && current.contains(&(namespace.clone(), candidate.clone())) {
            skills.remove(&(namespace, format!("artifact:{candidate}")));
        }
    }
    (runs.len() as u64, events, skills.len() as u64)
}

struct Random(u64);
impl Random {
    fn below(&mut self, bound: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) as usize % bound
    }
}

fn admin(namespace: &str) -> Context {
    Context::new(namespace, "admin", Role::Admin).unwrap()
}

async fn put(store: &Store, ctx: &Context, kind: &str, id: &str, body: &Value) {
    let mut session = store.session().await.unwrap();
    session.put(ctx, kind, id, ctx.actor(), body).await.unwrap();
    session.commit().await.unwrap();
}

async fn edge(store: &Store, ctx: &Context, src: &str, dst_kind: &str, dst: &str) {
    let mut session = store.session().await.unwrap();
    session
        .put_edge(ctx, "artifact", src, dst_kind, dst)
        .await
        .unwrap();
    session.commit().await.unwrap();
}

fn source_body(id: &str) -> Value {
    json!({"schema_version":"rsia.optimization.source.v1",
      "record":{"id":id,"body":id.as_bytes(),"parent_family":format!("family-{id}"),"task_origin":"trusted_run","execution_attestation":"trusted_host","purpose":"development"},
      "trace":{"run_id":id,"parent_family":format!("family-{id}"),"source_digest":hash(id.as_bytes()),"purpose":"development","outcome":"success","diagnosis":null,"excerpt":id,"seed":1},"excerpt_start":0,"excerpt_end":id.len()})
}

async fn revoke(store: &Store, ctx: &Context, source: &str) {
    let source = TypedObjectRef {
        kind: "run".into(),
        id: source.into(),
    };
    let mut status = LifecycleStore::begin_revoke(ctx, store, source, "fixture", 10)
        .await
        .unwrap();
    for now in 11..200 {
        if status.state == CleanupState::Complete {
            return;
        }
        assert_ne!(status.state, CleanupState::Failed, "{status:?}");
        status = LifecycleStore::cleanup_step(ctx, store, &status.job_id, 32, now)
            .await
            .unwrap();
    }
    panic!("cleanup did not complete: {status:?}");
}

#[tokio::test]
async fn indexed_counts_equal_full_reads_across_random_writes_cleanups_and_forgeries() {
    let (_dir, store) = database().await;
    let mut random = Random(0x5eed);
    let namespaces = [admin("a"), admin("b")];
    // Objects by namespace, and the sources not yet revoked.
    // Every object with the body it was first written with.
    let mut objects: Vec<(usize, &str, String, Value)> = Vec::new();
    // Service runs with their sources.
    let mut services: Vec<(usize, String, String)> = Vec::new();
    let mut sources: Vec<(usize, String)> = Vec::new();
    let mut releases: Vec<(usize, String)> = Vec::new();
    let (mut revocations, mut freed_something) = (0, 0);
    let mut previous = (0, 0, 0);
    for step in 0..1_000 {
        let n = random.below(2);
        let ctx = &namespaces[n];
        let id = format!("object-{step}");
        match random.below(20) {
            // A source run with a service run, release or staged package on it.
            0..=3 => {
                let source = format!("source-{step}");
                put(&store, ctx, "run", &source, &source_body(&source)).await;
                sources.push((n, source.clone()));
                let body = match random.below(4) {
                    0 => json!({"id":id,"owner":"admin","goal":"goal","snapshot_id":"snapshot",
                        "improver_version":"i0","capabilities":[],"status":"prepared",
                        "source":"trusted_host_snapshot","created_at":1}),
                    1 => json!({"id":id,"schema_version":"rsia.release_candidate.v2","sources":[]}),
                    kind => {
                        let candidate = releases
                            .iter()
                            .rev()
                            .find(|(owner, _)| *owner == n)
                            .map(|(_, id)| id.clone());
                        let schema = if kind == 2 {
                            "rsia.e16.staged_asset.v1"
                        } else {
                            "rsia.e16.import_result.v3"
                        };
                        let payload = if kind == 2 {
                            json!({"package_kind":"skill","candidate_ref":candidate,"state":"staged"})
                        } else {
                            json!({"aggregate_summary":{"total_events":random.below(5)}})
                        };
                        json!({"schema_version":schema,"id":id,"namespace":ctx.namespace(),
                            "owner_actor":"admin","request_key":id,"input_digest":hash(id.as_bytes()),
                            "created_at":1,"updated_at":1,"source_refs":[],"revoke_watermark":0,
                            "payload":payload})
                    }
                };
                put(&store, ctx, "artifact", &id, &body).await;
                edge(&store, ctx, &id, "run", &source).await;
                if body["schema_version"] == "rsia.release_candidate.v2" {
                    releases.push((n, id.clone()));
                } else if let Some(candidate) = body["payload"]["candidate_ref"].as_str()
                    && random.below(2) == 0
                {
                    edge(&store, ctx, candidate, "artifact", &id).await;
                }
                if body["source"] == "trusted_host_snapshot" {
                    services.push((n, id.clone(), source));
                }
                objects.push((n, "artifact", id, body));
            }
            4 => {
                let body =
                    json!({"id":id,"schema_version":"rsia.release_candidate.v2","sources":[]});
                put(&store, ctx, "artifact", &id, &body).await;
                objects.push((n, "artifact", id, body));
            }
            5 => {
                let body = json!({"id":id});
                put(&store, ctx, "event", &id, &body).await;
                objects.push((n, "event", id, body));
            }
            6 => {
                let kind = if random.below(3) == 0 {
                    "improver"
                } else {
                    "skill"
                };
                let body = json!({"id":id,"proposal":{"kind":kind}});
                put(&store, ctx, "candidate", &id, &body).await;
                objects.push((n, "candidate", id, body));
            }
            // Revoke a source and clean everything it reaches.
            7 | 8 if !sources.is_empty() => {
                let (n, source) = sources.swap_remove(random.below(sources.len()));
                revoke(&store, &namespaces[n], &source).await;
                revocations += 1;
            }
            // Archive a service run in place.
            9 if !services.is_empty() => {
                let (n, id, source) = services.swap_remove(random.below(services.len()));
                // Cleanup does not know the archive schema: never revoke the
                // source of an archived run.
                sources.retain(|(_, live)| *live != source);
                let body = json!({"schema_version":"rsia.service_run_archive.v1","id":id,
                    "owner":"admin","snapshot_id":"snapshot","created_at":1,
                    "original_sha256":hash(b"x"),"archived_at":2});
                put(&store, &namespaces[n], "artifact", &id, &body).await;
            }
            // Forge a marker: a bare tag, or the whole redaction shape.
            10 | 11 if !objects.is_empty() => {
                let (n, kind, id, _) = objects[random.below(objects.len())].clone();
                let original = [
                    None,
                    Some("rsia.release_candidate.v1"),
                    Some("rsia.e16.import_result.v2"),
                    Some("rsia.e16.staged_asset.v1"),
                ][random.below(4)];
                let body = if random.below(2) == 0 {
                    json!({"id":id,"schema_version":"rsia.redacted.v1","original_schema":original})
                } else {
                    json!({"id":id,"schema_version":"rsia.redacted.v1","state":"source_revoked",
                        "original_kind":kind,"original_schema":original,
                        "original_digest":hash(b"forged"),
                        "metadata":{"payload":{"package_kind":"skill"}}})
                };
                put(&store, &namespaces[n], kind, &id, &body).await;
            }
            // Write an object's genuine body again, over whatever replaced it.
            _ if !objects.is_empty() => {
                let (n, kind, id, body) = &objects[random.below(objects.len())];
                put(&store, &namespaces[*n], kind, id, body).await;
            }
            _ => {}
        }
        let mut session = store.session().await.unwrap();
        let indexed = (
            session.capacity_used(I::Run).await.unwrap(),
            session.capacity_used(I::Event).await.unwrap(),
            session.capacity_used(I::Skill).await.unwrap(),
        );
        assert_eq!(indexed, reference(&mut session.tx).await, "step {step}");
        session.commit().await.unwrap();
        freed_something +=
            u32::from(indexed.0 < previous.0 || indexed.1 < previous.1 || indexed.2 < previous.2);
        previous = indexed;
    }
    // The sequence really exercised cleanups that free slots.
    assert!(
        revocations > 50 && freed_something > 50,
        "{revocations} {freed_something}"
    );
}

/// `cargo test --release -p evo-storage --lib -- --ignored capacity --nocapture`
#[tokio::test]
#[ignore = "timing report"]
async fn counting_ten_thousand_runs_with_large_bodies() {
    let (_dir, store) = database().await;
    let ctx = admin("a");
    let mut session = store.session().await.unwrap();
    for index in 0..10_000 {
        let id = format!("run-{index}");
        let body = json!({"id":id,"owner":"admin","goal":"g".repeat(4096),"snapshot_id":"snapshot",
            "improver_version":"i0","capabilities":[],"status":"prepared",
            "source":"trusted_host_snapshot","created_at":1});
        sqlx::query("INSERT INTO objects(namespace,kind,id,owner,body) VALUES(?,'artifact',?,?,?)")
            .bind(ctx.namespace())
            .bind(&id)
            .bind(ctx.actor())
            .bind(body.to_string())
            .execute(&mut *session.tx)
            .await
            .unwrap();
    }
    session.commit().await.unwrap();
    let mut session = store.session().await.unwrap();
    let mut samples = Vec::new();
    for _ in 0..200 {
        let start = Instant::now();
        assert_eq!(session.capacity_used(I::Run).await.unwrap(), 10_000);
        samples.push(start.elapsed());
    }
    samples.sort();
    println!("run count median {:?} p99 {:?}", samples[100], samples[197]);
}
