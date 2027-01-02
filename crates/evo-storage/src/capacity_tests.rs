//! The capacity indexes against the queries that read them (plan2:D-104,
//! plan2:A1-20).
use super::*;
use crate::Store;
use crate::lifecycle::{CleanupState, LifecycleStore, TypedObjectRef};
use crate::memory::run_archive::{archive_predicate, archived_count_query};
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
        (run_bound_query(), "objects_capacity_run"),
        (skill_bound_query(), "objects_capacity_skill"),
        (run_marked_count_query(), "objects_capacity_run"),
        (event_marked_count_query(), "objects_capacity_event"),
        (skill_marked_count_query(), "objects_capacity_skill"),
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
            assert!(!line.contains("USE TEMP B-TREE"), "{query}: {plan:?}");
        }
    }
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

/// Capacity-index simulations overwrite live service-run rows in place; since
/// `Session::put` refuses in-place overwrites of current-form service runs,
/// assert that refusal and update `objects` directly for index testing.
async fn put_for_index_simulation(
    store: &Store,
    ctx: &Context,
    kind: &str,
    id: &str,
    body: &Value,
) {
    let mut session = store.session().await.unwrap();
    match session.put(ctx, kind, id, ctx.actor(), body).await {
        Ok(()) => session.commit().await.unwrap(),
        Err(evo_core::Error::Conflict(msg))
            if msg == "service run current form is immutable in place" =>
        {
            drop(session);
            let mut session = store.session().await.unwrap();
            let raw = serde_json::to_string(body).unwrap();
            let changed = sqlx::query(
                "UPDATE objects SET owner=?, body=?, revision=revision+1
                 WHERE namespace=? AND kind=? AND id=?",
            )
            .bind(ctx.actor())
            .bind(raw)
            .bind(ctx.namespace())
            .bind(kind)
            .bind(id)
            .execute(&mut *session.tx)
            .await
            .unwrap();
            assert_eq!(changed.rows_affected(), 1);
            session.commit().await.unwrap();
        }
        Err(other) => panic!("unexpected put failure in capacity simulation: {other:?}"),
    }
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
    for now in 11..2_000 {
        if status.state == CleanupState::Complete {
            return;
        }
        assert_ne!(status.state, CleanupState::Failed, "{status:?}");
        status = LifecycleStore::cleanup_step(ctx, store, &status.job_id, 256, now)
            .await
            .unwrap();
    }
    panic!("cleanup did not complete: {status:?}");
}

/// What a row was written as.
#[derive(Clone, Debug, PartialEq)]
enum Written {
    Source,
    PlainRun,
    Service,
    Archive,
    Selection,
    Release,
    Staged(Option<String>),
    Import(u64),
    Candidate {
        skill: bool,
    },
    /// A proposal in the stored form that a cleanup clears.
    Proposal {
        skill: bool,
    },
    Event,
}

/// What became of it.
#[derive(Clone, Copy, PartialEq)]
enum State {
    Genuine,
    /// A cleanup that reached it completed.
    Cleaned,
    /// Overwritten by a marker nothing proves: either every redaction field or a
    /// bare tag, naming the schema it claims to replace.
    Forged(bool, Option<&'static str>),
}

/// Namespace, kind and id.
type Key = (usize, &'static str, String);

/// The history of writes, and from it alone the expected counts.
#[derive(Default)]
struct Model {
    rows: BTreeMap<Key, (Written, State)>,
    /// (row, what it depends on).
    edges: Vec<(Key, Key)>,
    /// Rows a completed cleanup replaced at least once: its record stays.
    cleared: BTreeSet<Key>,
}

impl Model {
    fn write(&mut self, key: &Key, written: Written) {
        self.rows.insert(key.clone(), (written, State::Genuine));
    }

    fn revoke(&mut self, source: Key) {
        let mut reached = BTreeSet::from([source]);
        loop {
            let more: Vec<Key> = (self.edges.iter())
                .filter(|(row, on)| reached.contains(on) && !reached.contains(row))
                .map(|(row, _)| row.clone())
                .collect();
            if more.is_empty() {
                break;
            }
            reached.extend(more);
        }
        for key in reached {
            if let Some((_, state @ State::Genuine)) = self.rows.get_mut(&key) {
                *state = State::Cleaned;
                self.cleared.insert(key);
            }
        }
    }

    fn counts(&self) -> (u64, u64, u64) {
        let mut runs = BTreeSet::new();
        let mut events = 0;
        let mut skills = BTreeSet::new();
        let mut proven = Vec::new();
        for ((n, kind, id), (written, state)) in &self.rows {
            let (run, declared, skill) = match (*state, written) {
                (State::Cleaned, Written::Proposal { skill }) => (false, 0, *skill),
                (State::Cleaned, _) => (false, 0, false),
                (State::Genuine, written) => match written {
                    Written::Source | Written::PlainRun | Written::Service => (true, 0, false),
                    Written::Archive | Written::Selection => (false, 0, false),
                    Written::Release => (false, 0, true),
                    Written::Staged(candidate) => {
                        if let Some(candidate) = candidate {
                            proven.push((*n, candidate.clone(), id.clone()));
                        }
                        (false, 0, true)
                    }
                    Written::Import(total) => (false, *total, false),
                    Written::Candidate { skill } | Written::Proposal { skill } => {
                        (false, 0, *skill)
                    }
                    Written::Event => (false, 1, false),
                },
                (State::Forged(complete, schema), _) => {
                    let names = |prefix: &str| schema.is_some_and(|s| s.starts_with(prefix));
                    match *kind {
                        "run" => (true, 0, false),
                        "event" => (false, 1, false),
                        "candidate" => (false, 0, true),
                        // A complete shape naming a schema is past telling
                        // whether it was a run.
                        _ => (
                            !complete || schema.is_none(),
                            u64::from(names("rsia.e16.import_result.")),
                            names("rsia.release_candidate.")
                                || (complete && names("rsia.e16.staged_asset.")),
                        ),
                    }
                }
            };
            if run {
                runs.insert((*n, id.clone()));
            }
            events += declared;
            if skill {
                skills.insert((*n, *kind, id.clone()));
            }
        }
        for (n, candidate, package) in proven {
            let release = (n, "artifact", candidate.clone());
            let edge = (release.clone(), (n, "artifact", package));
            if self.edges.contains(&edge)
                && self.rows.get(&release) == Some(&(Written::Release, State::Genuine))
            {
                skills.remove(&release);
            }
        }
        (runs.len() as u64, events, skills.len() as u64)
    }
}

/// The set-wise judgement of every row against `lawfully_redacted`, one by one.
/// Returns the ids of the marked rows with their verdict.
async fn judged_alike(tx: &mut Transaction<'_, Sqlite>) -> Vec<(String, String, String, bool)> {
    let rows: Vec<Stored> = sqlx::query_as("SELECT namespace,kind,id,owner,body FROM objects")
        .fetch_all(&mut **tx)
        .await
        .unwrap();
    let together = occupy(tx, rows.clone()).await.unwrap();
    let mut marked = Vec::new();
    for ((namespace, kind, id, owner, body), occupant) in rows.into_iter().zip(together) {
        let value = crate::lifecycle::parse_strict_json(&body).unwrap_or_default();
        let marker = value["schema_version"] == "rsia.redacted.v1";
        let alone = marker
            && lawfully_redacted(tx, &namespace, &kind, &id, &owner, &value)
                .await
                .unwrap();
        assert_eq!(occupant.is_none(), alone, "{namespace} {kind} {id}");
        if marker {
            marked.push((namespace, kind, id, alone));
        }
    }
    marked
}

/// Whether a completed cleanup recorded that it replaced this proposal. The
/// tombstones of these histories are all well formed.
async fn cleanup_on_record(
    tx: &mut Transaction<'_, Sqlite>,
    namespace: &str,
    id: &str,
    digest: &Value,
) -> bool {
    let records: Vec<String> = sqlx::query_scalar(
        "SELECT e.details FROM revoke_cleanup_events e
         JOIN revoke_cleanup_jobs j ON j.namespace=e.namespace AND j.job_id=e.job_id
         JOIN revoke_cleanup_frontier f ON f.namespace=e.namespace AND f.job_id=e.job_id
              AND f.node_kind=e.node_kind AND f.node_id=e.node_id
         JOIN objects t ON t.namespace=j.namespace AND t.kind='tombstone' AND t.id=j.source_id
         WHERE e.namespace=? AND e.node_kind='candidate' AND e.node_id=?
           AND e.event_kind='content_redacted' AND j.state='complete' AND f.expanded=1",
    )
    .bind(namespace)
    .bind(id)
    .fetch_all(&mut **tx)
    .await
    .unwrap();
    records.iter().any(|details| {
        crate::lifecycle::parse_strict_json(details)
            .is_ok_and(|details| details["original_digest"] == *digest)
    })
}

/// Damage to the record of one cleared node; the last two leave details that do
/// not parse strictly.
const DAMAGE: [&str; 6] = [
    "UPDATE revoke_cleanup_frontier SET expanded=0 WHERE node_id=?",
    "UPDATE revoke_cleanup_events SET details=json_set(details,'$.original_digest','x') WHERE node_id=?",
    "UPDATE revoke_cleanup_events SET node_kind='event' WHERE node_id=?",
    "UPDATE revoke_cleanup_jobs SET state='failed' WHERE job_id IN (SELECT job_id FROM revoke_cleanup_events WHERE node_id=?)",
    "UPDATE revoke_cleanup_events SET details='{\"original_digest\":1,\"original_digest\":1}' WHERE node_id=?",
    "UPDATE revoke_cleanup_events SET event_kind='e16_content_redacted', details='{\"a\":1,\"a\":1}' WHERE node_id=?",
];

/// Every row and both exact counts, set-wise against one by one.
async fn alike(session: &mut Session, note: &str) -> Vec<(String, String, String, bool)> {
    let marked = judged_alike(&mut session.tx).await;
    for item in [I::Run, I::Skill] {
        let used = row_by_row(&mut session.tx, item).await;
        assert_eq!(
            session.capacity_used(item).await.unwrap(),
            used,
            "{note} {item}"
        );
    }
    marked
}

/// The count of `Run` or `Skill` with every row judged alone by
/// `lawfully_redacted`, nothing read set-wise or from an index expression.
async fn row_by_row(tx: &mut Transaction<'_, Sqlite>, item: I) -> u64 {
    let predicate = match item {
        I::Run => RUN_PREDICATE,
        I::Skill => SKILL_PREDICATE,
        _ => unreachable!(),
    };
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT namespace,kind,id,owner,body FROM objects WHERE {predicate}"
    )))
    .fetch_all(&mut **tx)
    .await
    .unwrap();
    let mut ids = BTreeSet::new();
    let mut releases = BTreeSet::new();
    let mut staged = Vec::new();
    for row in rows {
        let namespace: String = row.get("namespace");
        let kind: String = row.get("kind");
        let id: String = row.get("id");
        let value = crate::lifecycle::parse_strict_json(row.get("body")).unwrap_or_default();
        let marked = value["schema_version"] == "rsia.redacted.v1";
        if marked
            && lawfully_redacted(tx, &namespace, &kind, &id, row.get("owner"), &value)
                .await
                .unwrap()
        {
            continue;
        }
        if marked
            && kind == "candidate"
            && value["metadata"]["kind"] == "improver"
            && cleanup_on_record(tx, &namespace, &id, &value["original_digest"]).await
        {
            continue;
        }
        if item == I::Run {
            ids.insert((namespace, id));
            continue;
        }
        ids.insert((namespace.clone(), format!("{kind}:{id}")));
        let (schema, header) = if marked {
            (&value["original_schema"], &value["metadata"])
        } else {
            (&value["schema_version"], &value)
        };
        if kind == "artifact" && schema == "rsia.e16.staged_asset.v1" {
            if let Some(candidate) = header["payload"]["candidate_ref"].as_str() {
                staged.push((namespace, candidate.to_owned(), id));
            }
        } else if kind == "artifact" && !marked {
            releases.insert((namespace, id));
        }
    }
    for (namespace, candidate, package) in staged {
        let edge: i64 = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM dependencies WHERE namespace=? AND src_kind='artifact' AND src_id=? AND dst_kind='artifact' AND dst_id=?)")
            .bind(&namespace).bind(&candidate).bind(&package).fetch_one(&mut **tx).await.unwrap();
        if edge == 1 && releases.contains(&(namespace.clone(), candidate.clone())) {
            ids.remove(&(namespace, format!("artifact:{candidate}")));
        }
    }
    ids.len() as u64
}

async fn bound_of(tx: &mut Transaction<'_, Sqlite>, item: I) -> u64 {
    let query = match item {
        I::Run => run_bound_query(),
        I::Skill => skill_bound_query(),
        _ => unreachable!(),
    };
    count(tx, query).await.unwrap()
}

/// How an admission was answered.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Answer {
    ByBound,
    ByCount,
    Refused(u64),
}

async fn answer(session: &mut Session, item: I, limit: u64, delta: u64) -> Answer {
    match session.admit_within(item, limit, delta).await {
        Ok(true) => Answer::ByBound,
        Ok(false) => Answer::ByCount,
        Err(evo_core::Error::Capacity(conflict)) => {
            assert_eq!(
                (conflict.item, conflict.limit, conflict.delta),
                (item, limit, delta)
            );
            Answer::Refused(conflict.used)
        }
        Err(other) => panic!("{other:?}"),
    }
}

async fn write(
    store: &Store,
    ctx: &Context,
    model: &mut Model,
    key: &Key,
    what: (Written, &Value),
) {
    put(store, ctx, key.1, &key.2, what.1).await;
    model.write(key, what.0);
}

async fn depend(store: &Store, ctx: &Context, model: &mut Model, row: &Key, on: &Key) {
    let mut session = store.session().await.unwrap();
    session
        .put_edge(ctx, row.1, &row.2, on.1, &on.2)
        .await
        .unwrap();
    session.commit().await.unwrap();
    model.edges.push((row.clone(), on.clone()));
}

fn service_body(id: &str) -> Value {
    json!({"id":id,"owner":"admin","goal":"goal","snapshot_id":"snapshot",
        "improver_version":"i0","capabilities":[],"status":"prepared",
        "source":"trusted_host_snapshot","created_at":1})
}

fn improver(object: &(Key, Written, Value)) -> bool {
    object.1 == Written::Proposal { skill: false }
}

#[tokio::test]
async fn indexed_counts_follow_the_history_of_writes_cleanups_and_forgeries() {
    let (_dir, store) = database().await;
    let mut random = Random(0x5eed);
    let namespaces = [admin("a"), admin("b")];
    let mut model = Model::default();
    // Every object with the body it was first written with.
    let mut objects: Vec<(Key, Written, Value)> = Vec::new();
    // Service runs with their sources, and the sources not yet revoked.
    let mut services: Vec<(Key, Key)> = Vec::new();
    let mut sources: Vec<Key> = Vec::new();
    let mut releases: Vec<Key> = Vec::new();
    let (mut revocations, mut freed_something) = (0, 0);
    let mut forged_proposals = 0;
    let mut damaged = 0;
    let mut previous = (0, 0, 0);
    let mut seen = BTreeSet::new();
    // Limits are drawn apart, so they do not steer the history.
    let mut limits = Random(0xb0d);
    // Small enough that the history crosses it: answers under this limit by the
    // bound, by the exact count and refused, for runs and for skills.
    const SMALL: u64 = 40;
    let mut answered = [[0; 3]; 2];
    for step in 0..1_000 {
        let n = random.below(2);
        let ctx = &namespaces[n];
        let id = format!("object-{step}");
        match random.below(22) {
            // A source run with something derived from it.
            0..=3 => {
                let name = format!("source-{step}");
                let source = (n, "run", name.clone());
                let what = (Written::Source, &source_body(&name));
                write(&store, ctx, &mut model, &source, what).await;
                sources.push(source.clone());
                let candidate = releases.iter().rev().find(|key| key.0 == n).cloned();
                let envelope = |schema: &str, payload: Value| {
                    json!({"schema_version":schema,"id":id,"namespace":ctx.namespace(),
                        "owner_actor":"admin","request_key":id,"input_digest":hash(id.as_bytes()),
                        "created_at":1,"updated_at":1,"source_refs":[],"revoke_watermark":0,
                        "payload":payload})
                };
                let (kind, written, body) = match random.below(7) {
                    0 => ("artifact", Written::Service, service_body(&id)),
                    1 => (
                        "artifact",
                        Written::Release,
                        json!({"id":id,"schema_version":"rsia.release_candidate.v2","sources":[]}),
                    ),
                    2 => {
                        let target = candidate.as_ref().map(|key| key.2.clone());
                        let payload =
                            json!({"package_kind":"skill","candidate_ref":target,"state":"staged"});
                        let body = envelope("rsia.e16.staged_asset.v1", payload);
                        ("artifact", Written::Staged(target), body)
                    }
                    3 => {
                        let total = random.below(5) as u64;
                        let payload = json!({"aggregate_summary":{"total_events":total}});
                        let body = envelope("rsia.e16.import_result.v3", payload);
                        ("artifact", Written::Import(total), body)
                    }
                    4 => (
                        "artifact",
                        Written::Selection,
                        json!({"roots":[],"run_ids":[name],"purpose":"development","allow_model_excerpts":true}),
                    ),
                    5 => {
                        let skill = random.below(2) == 0;
                        let body =
                            proposal_body(&id, &name, if skill { "skill" } else { "improver" });
                        ("candidate", Written::Proposal { skill }, body)
                    }
                    _ => (
                        "candidate",
                        Written::Candidate { skill: true },
                        json!({"id":id,"schema_version":"rsia.release_candidate.v1",
                            "proposal":{"kind":"skill"}}),
                    ),
                };
                let key = (n, kind, id.clone());
                write(&store, ctx, &mut model, &key, (written.clone(), &body)).await;
                depend(&store, ctx, &mut model, &key, &source).await;
                match &written {
                    Written::Release => releases.push(key.clone()),
                    Written::Service => services.push((key.clone(), source)),
                    Written::Staged(Some(_)) if random.below(2) == 0 => {
                        depend(&store, ctx, &mut model, &candidate.unwrap(), &key).await;
                    }
                    _ => {}
                }
                objects.push((key, written, body));
            }
            4 => {
                let body =
                    json!({"id":id,"schema_version":"rsia.release_candidate.v2","sources":[]});
                let key = (n, "artifact", id.clone());
                write(&store, ctx, &mut model, &key, (Written::Release, &body)).await;
                objects.push((key, Written::Release, body));
            }
            5 => {
                let body = json!({"id":id});
                let key = (n, "event", id.clone());
                write(&store, ctx, &mut model, &key, (Written::Event, &body)).await;
                objects.push((key, Written::Event, body));
            }
            6 => {
                let skill = random.below(3) != 0;
                let proposal = if skill { "skill" } else { "improver" };
                let body = json!({"id":id,"proposal":{"kind":proposal}});
                let key = (n, "candidate", id.clone());
                let written = Written::Candidate { skill };
                write(&store, ctx, &mut model, &key, (written.clone(), &body)).await;
                objects.push((key, written, body));
            }
            // Revoke a source and clean everything it reaches.
            7..=9 if !sources.is_empty() => {
                let source = sources.swap_remove(random.below(sources.len()));
                revoke(&store, &namespaces[source.0], &source.2).await;
                model.revoke(source);
                revocations += 1;
            }
            // Archive a service run in place.
            10 if !services.is_empty() => {
                let (key, source) = services.swap_remove(random.below(services.len()));
                // Cleanup does not know the archive schema: never revoke the
                // source of an archived run.
                sources.retain(|live| *live != source);
                let body = json!({"schema_version":"rsia.service_run_archive.v1","id":key.2,
                    "owner":"admin","snapshot_id":"snapshot","created_at":1,
                    "original_sha256":hash(b"x"),"archived_at":2});
                put_for_index_simulation(&store, &namespaces[key.0], key.1, &key.2, &body).await;
                model.write(&key, Written::Archive);
            }
            // Write over an improver proposal what a cleanup would leave of it.
            11 if objects.iter().any(improver) => {
                let proposals: Vec<_> = objects.iter().filter(|o| improver(o)).collect();
                let (key, _, genuine) = proposals[random.below(proposals.len())];
                let body = improver_placeholder(&key.2, genuine);
                put(&store, &namespaces[key.0], key.1, &key.2, &body).await;
                // With a cleanup on record it is what that cleanup left.
                let proven = model.cleared.contains(key);
                forged_proposals += u32::from(!proven);
                model.rows.get_mut(key).unwrap().1 = if proven {
                    State::Cleaned
                } else {
                    State::Forged(true, None)
                };
            }
            // Forge a marker: a bare tag, or the whole redaction shape.
            11..=13 if !objects.is_empty() => {
                let (n, kind, id) = objects[random.below(objects.len())].0.clone();
                // A forged source run can no longer be revoked.
                sources.retain(|live| (live.0, live.1, &live.2) != (n, kind, &id));
                let original = [
                    None,
                    Some("rsia.release_candidate.v1"),
                    Some("rsia.e16.import_result.v2"),
                    Some("rsia.e16.staged_asset.v1"),
                ][random.below(4)];
                let complete = random.below(2) == 0;
                let body = if complete {
                    json!({"id":id,"schema_version":"rsia.redacted.v1","state":"source_revoked",
                        "original_kind":kind,"original_schema":original,
                        "original_digest":hash(b"forged"),
                        "metadata":{"payload":{"package_kind":"skill"}}})
                } else {
                    json!({"id":id,"schema_version":"rsia.redacted.v1","original_schema":original})
                };
                put_for_index_simulation(&store, &namespaces[n], kind, &id, &body).await;
                let row = model.rows.get_mut(&(n, kind, id)).unwrap();
                row.1 = State::Forged(complete, original);
            }
            // A plain run under the identity of another kind.
            14 if !objects.is_empty() => {
                let (n, _, id) = objects[random.below(objects.len())].0.clone();
                let key = (n, "run", id);
                if !model.rows.contains_key(&key) {
                    let body = json!({"id":key.2});
                    let what = (Written::PlainRun, &body);
                    write(&store, &namespaces[n], &mut model, &key, what).await;
                    objects.push((key, Written::PlainRun, body));
                }
            }
            // A service run under an id the other namespace already uses.
            15 if !objects.is_empty() => {
                let (n, _, id) = objects[random.below(objects.len())].0.clone();
                let key = (1 - n, "artifact", id);
                if !model.rows.contains_key(&key) {
                    let body = service_body(&key.2);
                    let what = (Written::Service, &body);
                    write(&store, &namespaces[key.0], &mut model, &key, what).await;
                    objects.push((key, Written::Service, body));
                }
            }
            // Write an object's genuine body again, over whatever replaced it.
            _ if !objects.is_empty() => {
                let (key, written, body) = &objects[random.below(objects.len())];
                put_for_index_simulation(&store, &namespaces[key.0], key.1, &key.2, body).await;
                model.write(key, written.clone());
            }
            _ => {}
        }
        for ((n, kind, id), (written, state)) in &model.rows {
            match (written, *state) {
                (_, State::Forged(..)) if *kind == "run" => seen.insert("marked run"),
                (Written::Import(_), State::Cleaned) => seen.insert("cleaned events"),
                (Written::Candidate { .. }, State::Cleaned) => seen.insert("cleaned candidate"),
                (Written::Selection, State::Cleaned) => seen.insert("cleaned selection"),
                (Written::Proposal { skill: false }, State::Cleaned) => {
                    seen.insert("cleaned improver proposal")
                }
                _ => false,
            };
            if *kind != "run" && model.rows.contains_key(&(*n, "run", id.clone())) {
                seen.insert("one identity under two kinds");
            }
            if *n == 0 && model.rows.contains_key(&(1, *kind, id.clone())) {
                seen.insert("one id in both namespaces");
            }
        }
        let mut session = store.session().await.unwrap();
        let indexed = (
            session.capacity_used(I::Run).await.unwrap(),
            session.capacity_used(I::Event).await.unwrap(),
            session.capacity_used(I::Skill).await.unwrap(),
        );
        assert_eq!(indexed, model.counts(), "step {step}");
        for (slot, item, exact) in [(0, I::Run, indexed.0), (1, I::Skill, indexed.2)] {
            let used = row_by_row(&mut session.tx, item).await;
            assert_eq!(used, exact, "step {step} {item}");
            let bound = bound_of(&mut session.tx, item).await;
            assert!(bound >= used, "step {step} {item}: {bound} < {used}");
            let delta = 1 + limits.below(2) as u64;
            // The small limit, and one at each edge of the count and the bound.
            let near = |at: u64, random: &mut Random| at + delta - random.below(2) as u64;
            for limit in [SMALL, near(used, &mut limits), near(bound, &mut limits)] {
                let expected = if used + delta > limit {
                    Answer::Refused(used)
                } else if bound + delta <= limit {
                    Answer::ByBound
                } else {
                    Answer::ByCount
                };
                let got = answer(&mut session, item, limit, delta).await;
                assert_eq!(got, expected, "step {step} {item} limit {limit}");
                if limit == SMALL {
                    answered[slot][match got {
                        Answer::ByBound => 0,
                        Answer::ByCount => 1,
                        Answer::Refused(_) => 2,
                    }] += 1;
                }
            }
        }
        let marked = judged_alike(&mut session.tx).await;
        session.commit().await.unwrap();
        // Damage the record of one cleared node, compare, and roll back.
        let cleared: Vec<&String> = marked
            .iter()
            .filter(|row| row.3)
            .map(|row| &row.2)
            .collect();
        if !cleared.is_empty() {
            let id = cleared[limits.below(cleared.len())];
            let mut session = store.session().await.unwrap();
            let damage = DAMAGE[step % DAMAGE.len()];
            let changed = sqlx::query(damage)
                .bind(id)
                .execute(&mut *session.tx)
                .await
                .unwrap();
            assert!(changed.rows_affected() > 0, "step {step}: {damage}");
            alike(&mut session, damage).await;
            damaged += 1;
        }
        freed_something +=
            u32::from(indexed.0 < previous.0 || indexed.1 < previous.1 || indexed.2 < previous.2);
        previous = indexed;
    }
    // The sequence really exercised cleanups that free slots.
    assert!(
        revocations > 50 && freed_something > 50,
        "{revocations} {freed_something}"
    );
    assert_eq!(seen.len(), 7, "{seen:?}");
    assert!(forged_proposals > 0);
    assert!(damaged > 500, "{damaged}");
    assert!(
        answered.iter().flatten().all(|&times| times > 0),
        "{answered:?}"
    );
}

#[tokio::test]
async fn admission_takes_the_bound_only_when_it_fits_and_refuses_only_on_the_count() {
    use Answer::*;
    let (_dir, store) = database().await;
    let ctx = admin("a");
    put(&store, &ctx, "run", "source", &source_body("source")).await;
    for id in ["cleaned-0", "cleaned-1", "cleaned-2", "live-0", "live-1"] {
        put(&store, &ctx, "artifact", id, &service_body(id)).await;
        if id.starts_with("cleaned") {
            edge(&store, &ctx, id, "run", "source").await;
        }
    }
    revoke(&store, &ctx, "source").await;
    // A staged projection of a current release candidate: two rows, one skill.
    let candidate = json!({"id":"candidate","schema_version":"rsia.release_candidate.v2"});
    put(&store, &ctx, "artifact", "candidate", &candidate).await;
    let staged = json!({"id":"staged","schema_version":"rsia.e16.staged_asset.v1",
        "payload":{"package_kind":"skill","candidate_ref":"candidate"}});
    put(&store, &ctx, "artifact", "staged", &staged).await;
    edge(&store, &ctx, "candidate", "artifact", "staged").await;

    let mut session = store.session().await.unwrap();
    for (item, used, bound) in [(I::Run, 2, 5), (I::Skill, 1, 2)] {
        assert_eq!(session.capacity_used(item).await.unwrap(), used);
        assert_eq!(bound_of(&mut session.tx, item).await, bound);
        for (limit, expected) in [
            (bound + 1, ByBound),
            (bound, ByCount),
            (used + 1, ByCount),
            (used, Refused(used)),
            (used - 1, Refused(used)),
        ] {
            let got = answer(&mut session, item, limit, 1).await;
            assert_eq!(got, expected, "{item} limit {limit}");
        }
    }
}

/// A proposal of a service run, as `propose` stores it.
fn proposal_body(id: &str, run: &str, kind: &str) -> Value {
    json!({"id":id,"owner":"admin","digest":hash(b"content-marker"),"state":"proposed",
        "improver_version":"unavailable","evaluation_id":null,"approved_by":null,"created_at":1,
        "proposal":{"request_key":id,"run_id":run,"kind":kind,"parent_snapshot":"snapshot",
            "hypothesis":"h","applicability":"a","counterexample":"c","content":"content-marker",
            "evidence_refs":[],"required_capabilities":[],"dependencies":[]}})
}

#[tokio::test]
async fn cleaning_leaves_the_skill_places_of_proposals_as_they_were() {
    use Answer::*;
    let (_dir, store) = database().await;
    let ctx = admin("a");
    let rows = [
        ("skill-1", "skill"),
        ("improver-1", "improver"),
        ("improver-2", "improver"),
        ("improver-3", "improver"),
    ];
    for (id, kind) in rows {
        let run = format!("source-of-{id}");
        put(&store, &ctx, "run", &run, &source_body(&run)).await;
        put(
            &store,
            &ctx,
            "candidate",
            id,
            &proposal_body(id, &run, kind),
        )
        .await;
        let mut session = store.session().await.unwrap();
        session
            .put_edge(&ctx, "candidate", id, "run", &run)
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    let used = async || {
        let mut session = store.session().await.unwrap();
        session.capacity_used(I::Skill).await.unwrap()
    };
    assert_eq!(used().await, 1);
    for (id, kind) in rows {
        revoke(&store, &ctx, &format!("source-of-{id}")).await;
        assert_eq!(used().await, 1, "{id}");
        let mut session = store.session().await.unwrap();
        let body: String = sqlx::query_scalar("SELECT body FROM objects WHERE id=?")
            .bind(id)
            .fetch_one(&mut *session.tx)
            .await
            .unwrap();
        assert!(!body.contains("content-marker"), "{body}");
        assert!(!body.contains(&hash(b"content-marker")), "{body}");
        let value: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(value["schema_version"], "rsia.redacted.v1");
        assert_eq!(value["metadata"], json!({"state":"proposed","kind":kind}));
    }
    // The index still holds all four, so a full bound is decided on the count.
    let mut session = store.session().await.unwrap();
    assert_eq!(bound_of(&mut session.tx, I::Skill).await, 4);
    let changes = async |session: &mut Session| -> i64 {
        sqlx::query_scalar("SELECT total_changes()")
            .fetch_one(&mut *session.tx)
            .await
            .unwrap()
    };
    let before = changes(&mut session).await;
    for (limit, expected) in [(5, ByBound), (4, ByCount), (2, ByCount), (1, Refused(1))] {
        let got = answer(&mut session, I::Skill, limit, 1).await;
        assert_eq!(got, expected, "limit {limit}");
    }
    assert_eq!(changes(&mut session).await, before);
}

/// What the cleanup leaves of the improver proposal stored as `genuine`.
fn improver_placeholder(id: &str, genuine: &Value) -> Value {
    json!({"id":id,"schema_version":"rsia.redacted.v1","state":"source_revoked",
        "original_kind":"candidate","original_schema":null,
        "original_digest":hash(genuine.to_string().as_bytes()),
        "metadata":{"state":"proposed","kind":"improver"}})
}

/// Every way `exact` can fall short of the placeholder of a non-skill proposal.
fn near_misses(exact: &Value) -> Vec<Value> {
    let mut misses = Vec::new();
    // As an earlier build wrote it.
    let mut older = exact.clone();
    older["metadata"] = json!({"state":"proposed"});
    misses.push(older);
    for kind in [
        json!("skill"),
        json!("other"),
        json!({"improver":null}),
        Value::Null,
    ] {
        let mut body = exact.clone();
        body["metadata"]["kind"] = kind;
        misses.push(body);
    }
    for (key, value) in [
        ("state", json!("revoked")),
        ("original_kind", json!("artifact")),
        ("original_schema", json!("rsia.other.v1")),
        ("original_digest", json!("x")),
        ("extra", json!(1)),
    ] {
        let mut body = exact.clone();
        body[key] = value;
        misses.push(body);
    }
    for (key, value) in [("state", json!("other")), ("extra", json!(1))] {
        let mut body = exact.clone();
        body["metadata"][key] = value;
        misses.push(body);
    }
    let mut short = exact.clone();
    short.as_object_mut().unwrap().remove("original_schema");
    misses.push(short);
    misses
}

async fn skills_used(store: &Store) -> u64 {
    let mut session = store.session().await.unwrap();
    session.capacity_used(I::Skill).await.unwrap()
}

#[tokio::test]
async fn a_placeholder_that_no_cleanup_wrote_takes_a_skill_place() {
    let (_dir, store) = database().await;
    let ctx = admin("a");
    let genuine = proposal_body("proposal", "source", "skill");
    put(&store, &ctx, "candidate", "proposal", &genuine).await;
    assert_eq!(skills_used(&store).await, 1);
    let exact = improver_placeholder("proposal", &genuine);
    for body in std::iter::once(exact.clone()).chain(near_misses(&exact)) {
        put(&store, &ctx, "candidate", "proposal", &body).await;
        assert_eq!(skills_used(&store).await, 1, "{body}");
    }
}

/// An improver proposal that a revocation cleared, with its placeholder.
async fn cleared_improver() -> (tempfile::TempDir, Store, Value) {
    let (dir, store) = database().await;
    let ctx = admin("a");
    put(&store, &ctx, "run", "source", &source_body("source")).await;
    let genuine = proposal_body("proposal", "source", "improver");
    put(&store, &ctx, "candidate", "proposal", &genuine).await;
    let mut session = store.session().await.unwrap();
    session
        .put_edge(&ctx, "candidate", "proposal", "run", "source")
        .await
        .unwrap();
    session.commit().await.unwrap();
    revoke(&store, &ctx, "source").await;
    assert_eq!(skills_used(&store).await, 0);
    let exact = improver_placeholder("proposal", &genuine);
    (dir, store, exact)
}

#[tokio::test]
async fn only_the_full_placeholder_of_another_kind_takes_no_skill_place() {
    let (_dir, store, exact) = cleared_improver().await;
    let ctx = admin("a");
    for body in near_misses(&exact) {
        // With a schema and its cleanup on record it is a lawful redaction of
        // another shape, which frees its place as any other does.
        if body["original_schema"].is_string() {
            continue;
        }
        put(&store, &ctx, "candidate", "proposal", &body).await;
        assert_eq!(skills_used(&store).await, 1, "{body}");
    }
    put(&store, &ctx, "candidate", "proposal", &exact).await;
    assert_eq!(skills_used(&store).await, 0);
}

#[tokio::test]
async fn a_cleanup_record_that_does_not_hold_keeps_the_skill_place() {
    let (_dir, store, exact) = cleared_improver().await;
    let digest = exact["original_digest"].as_str().unwrap();
    let event = "UPDATE revoke_cleanup_events SET";
    let redacted = "WHERE node_id='proposal' AND event_kind='content_redacted'";
    let twice = format!(r#"{{"original_digest":"{digest}","original_digest":"{digest}"}}"#);
    for change in [
        format!(
            "{event} details=json_set(details,'$.original_digest','{}') {redacted}",
            hash(b"other")
        ),
        "UPDATE revoke_cleanup_jobs SET state='failed'".into(),
        "DELETE FROM objects WHERE kind='tombstone'".into(),
        "UPDATE objects SET body=json_set(body,'$.reason','') WHERE kind='tombstone'".into(),
        "UPDATE objects SET body=json_set(body,'$.watermark_seq',json_extract(body,'$.watermark_seq')+1) \
         WHERE kind='tombstone'"
            .into(),
        format!("{event} event_kind='e16_content_redacted' {redacted}"),
        format!("{event} event_kind='world_content_redacted' {redacted}"),
        "UPDATE revoke_cleanup_frontier SET expanded=0 WHERE node_id='proposal'".into(),
        format!("{event} details='{twice}' {redacted}"),
    ] {
        let mut session = store.session().await.unwrap();
        let changed = sqlx::query(sqlx::AssertSqlSafe(change.clone()))
            .execute(&mut *session.tx)
            .await
            .unwrap();
        assert_eq!(changed.rows_affected(), 1, "{change}");
        let used = session.capacity_used(I::Skill).await.unwrap();
        assert_eq!(used, 1, "{change}");
    }
    assert_eq!(skills_used(&store).await, 0);
    // The record of one node proves nothing about another with the same digest.
    let mut other = exact.clone();
    other["id"] = json!("other");
    put(&store, &admin("a"), "candidate", "other", &other).await;
    assert_eq!(skills_used(&store).await, 1);
}

/// Shapes that the record of the cleanup would prove, so only the shape itself
/// keeps their place.
#[tokio::test]
async fn a_shape_the_record_would_prove_keeps_the_skill_place() {
    let (_dir, store, exact) = cleared_improver().await;
    let ctx = admin("a");
    // The table refuses another id, but not a null one.
    for (key, value) in [("id", Value::Null), ("original_schema", json!(1))] {
        let mut body = exact.clone();
        body[key] = value;
        put(&store, &ctx, "candidate", "proposal", &body).await;
        assert_eq!(skills_used(&store).await, 1, "{body}");
    }
    // The row and its record agree on something that is not a digest.
    let mut body = exact.clone();
    body["original_digest"] = json!("x");
    put(&store, &ctx, "candidate", "proposal", &body).await;
    let mut session = store.session().await.unwrap();
    let changed = sqlx::query(
        "UPDATE revoke_cleanup_events SET details=json_set(details,'$.original_digest','x')
         WHERE node_id='proposal' AND event_kind='content_redacted'",
    )
    .execute(&mut *session.tx)
    .await
    .unwrap();
    assert_eq!(changed.rows_affected(), 1);
    assert_eq!(session.capacity_used(I::Skill).await.unwrap(), 1);
}

/// An archived service run is not a run, so it never pushes the bound up.
#[tokio::test]
async fn an_archived_service_run_is_outside_the_run_index_and_its_bound() {
    let (_dir, store) = database().await;
    let ctx = admin("a");
    put(&store, &ctx, "artifact", "live", &service_body("live")).await;
    put(&store, &ctx, "artifact", "old", &service_body("old")).await;
    let archive = json!({"schema_version":"rsia.service_run_archive.v1","id":"old",
        "owner":"admin","snapshot_id":"snapshot","created_at":1,
        "original_sha256":hash(b"x"),"archived_at":2});
    put_for_index_simulation(&store, &ctx, "artifact", "old", &archive).await;
    let mut session = store.session().await.unwrap();
    let indexed: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT id FROM objects INDEXED BY objects_capacity_run WHERE {RUN_PREDICATE}"
    )))
    .fetch_all(&mut *session.tx)
    .await
    .unwrap();
    assert_eq!(indexed, ["live"]);
    let marked = sqlx::query(sqlx::AssertSqlSafe(run_marked_query()))
        .fetch_all(&mut *session.tx)
        .await
        .unwrap();
    assert!(marked.is_empty());
    assert_eq!(bound_of(&mut session.tx, I::Run).await, 1);
    assert_eq!(answer(&mut session, I::Run, 2, 1).await, Answer::ByBound);
}

/// Steps a revocation one edge at a time until `done`.
async fn revoke_until(store: &Store, ctx: &Context, source: &str, done: &str) {
    let source = TypedObjectRef {
        kind: "run".into(),
        id: source.into(),
    };
    let mut status = LifecycleStore::begin_revoke(ctx, store, source, "fixture", 10)
        .await
        .unwrap();
    for now in 11..200 {
        let mut session = store.session().await.unwrap();
        let body: String = sqlx::query_scalar("SELECT body FROM objects WHERE id=?")
            .bind(done)
            .fetch_one(&mut *session.tx)
            .await
            .unwrap();
        drop(session);
        if body.contains("rsia.redacted.v1") {
            assert_ne!(status.state, CleanupState::Complete);
            return;
        }
        status = LifecycleStore::cleanup_step(ctx, store, &status.job_id, 1, now)
            .await
            .unwrap();
    }
    panic!("never redacted: {status:?}");
}

#[tokio::test]
async fn set_wise_and_row_by_row_judgements_agree_on_every_row() {
    let (_dir, store) = database().await;
    let ctx = admin("a");
    for source in ["lawful", "mismatch", "unfinished"] {
        put(&store, &ctx, "run", source, &source_body(source)).await;
        for index in 0..3 {
            let id = format!("{source}-{index}");
            put(&store, &ctx, "artifact", &id, &service_body(&id)).await;
            edge(&store, &ctx, &id, "run", source).await;
        }
    }
    revoke(&store, &ctx, "lawful").await;
    revoke(&store, &ctx, "mismatch").await;
    revoke_until(&store, &ctx, "unfinished", "unfinished-0").await;
    put(&store, &ctx, "artifact", "forged", &service_body("forged")).await;
    let mut session = store.session().await.unwrap();
    // A forged row on a node the cleanup did reach, and one it did not.
    for (id, from) in [("lawful-2", "lawful-2"), ("forged", "lawful-1")] {
        sqlx::query("UPDATE objects SET body=(SELECT json_set(body,'$.id',?1,'$.original_digest',?2) FROM objects WHERE id=?3) WHERE id=?1")
            .bind(id)
            .bind(hash(b"forged"))
            .bind(from)
            .execute(&mut *session.tx)
            .await
            .unwrap();
    }
    sqlx::query("UPDATE objects SET body=json_set(body,'$.watermark_seq',json_extract(body,'$.watermark_seq')+1) WHERE kind='tombstone' AND id='mismatch'")
        .execute(&mut *session.tx)
        .await
        .unwrap();
    let marked = judged_alike(&mut session.tx).await;
    let lawful: Vec<&str> = marked
        .iter()
        .filter(|row| row.3 && row.1 == "artifact")
        .map(|row| row.2.as_str())
        .collect();
    assert_eq!(lawful, ["lawful-0", "lawful-1"]);
    for refused in ["lawful-2", "forged", "mismatch-0", "unfinished-0"] {
        assert!(
            marked.iter().any(|row| row.2 == refused && !row.3),
            "{refused}"
        );
    }
    // Nine service runs and the forged one, less the two cleaned ones. A
    // revocation removes its source run.
    assert_eq!(session.capacity_used(I::Run).await.unwrap(), 10 - 2);
    drop(session);
    for damage in DAMAGE {
        let mut session = store.session().await.unwrap();
        sqlx::query(damage)
            .bind("lawful-0")
            .execute(&mut *session.tx)
            .await
            .unwrap();
        let marked = alike(&mut session, damage).await;
        assert!(
            marked.iter().any(|row| row.2 == "lawful-0" && !row.3),
            "{damage}"
        );
    }
}

#[tokio::test]
async fn an_event_that_does_not_parse_proves_nothing_and_fails_no_count() {
    let (_dir, store) = beside_cleaned(2, 0, 1).await;
    let twice = r#"{"original_digest":1,"original_digest":1}"#;
    for kind in ["content_redacted", "e16_content_redacted"] {
        let mut session = store.session().await.unwrap();
        assert_eq!(session.capacity_used(I::Run).await.unwrap(), 1);
        sqlx::query(
            "UPDATE revoke_cleanup_events SET event_kind=?, details=?
             WHERE node_id='run-0' AND event_kind='content_redacted'",
        )
        .bind(kind)
        .bind(twice)
        .execute(&mut *session.tx)
        .await
        .unwrap();
        assert_eq!(session.capacity_used(I::Run).await.unwrap(), 2, "{kind}");
        let marked = judged_alike(&mut session.tx).await;
        assert!(
            marked.iter().any(|row| row.2 == "run-0" && !row.3),
            "{kind}"
        );
    }
}

#[tokio::test]
async fn the_proving_events_of_a_node_set_are_read_by_node() {
    let (_dir, store) = database().await;
    let mut session = store.session().await.unwrap();
    let plan: Vec<String> = sqlx::query(sqlx::AssertSqlSafe(format!(
        "EXPLAIN QUERY PLAN {}",
        proof_events_query()
    )))
    .bind("[]")
    .fetch_all(&mut *session.tx)
    .await
    .unwrap()
    .iter()
    .map(|row| row.get("detail"))
    .collect();
    let used = "SEARCH e USING INDEX revoke_cleanup_events_proof \
                (namespace=? AND node_kind=? AND node_id=?)";
    assert!(plan.iter().any(|line| line == used), "{plan:?}");
}

#[tokio::test]
async fn the_archived_run_count_is_answered_by_its_index() {
    let (_dir, store) = database().await;
    let ctx = admin("a");
    let mut session = store.session().await.unwrap();
    let ddl: String = sqlx::query_scalar("SELECT sql FROM sqlite_master WHERE name=?")
        .bind("objects_capacity_archive")
        .fetch_one(&mut *session.tx)
        .await
        .unwrap();
    drop(session);
    let predicate = archive_predicate();
    assert_eq!(
        words(&ddl),
        words(&format!(
            "CREATE INDEX objects_capacity_archive ON objects(namespace, id, kind, \
             ({predicate})) WHERE {predicate}"
        ))
    );
    // None, then several in two namespaces, one of them malformed, beside rows
    // that are not archived runs.
    for expected in [0, 4] {
        if expected != 0 {
            let archive = |id: &str| {
                json!({"schema_version":"rsia.service_run_archive.v1","id":id,
                    "owner":"admin","snapshot_id":"snapshot","created_at":1,
                    "original_sha256":hash(b"x"),"archived_at":2})
            };
            let malformed = json!({"schema_version":"rsia.service_run_archive.v1"});
            put(&store, &ctx, "artifact", "old-1", &archive("old-1")).await;
            put(&store, &ctx, "artifact", "old-2", &archive("old-2")).await;
            put(&store, &ctx, "artifact", "bare", &malformed).await;
            put(&store, &admin("b"), "artifact", "old-1", &archive("old-1")).await;
            put(&store, &ctx, "artifact", "live", &service_body("live")).await;
            put(&store, &ctx, "run", "old", &archive("old")).await;
        }
        let mut session = store.session().await.unwrap();
        let used: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(archived_count_query()))
            .fetch_one(&mut *session.tx)
            .await
            .unwrap();
        assert_eq!(used, expected);
        let plan: Vec<String> = sqlx::query(sqlx::AssertSqlSafe(format!(
            "EXPLAIN QUERY PLAN {}",
            archived_count_query()
        )))
        .fetch_all(&mut *session.tx)
        .await
        .unwrap()
        .iter()
        .map(|row| row.get("detail"))
        .collect();
        assert_eq!(
            plan,
            ["SCAN objects USING COVERING INDEX objects_capacity_archive"],
        );
    }
}

/// A null schema proves a redacted artifact only.
#[tokio::test]
async fn a_cleanup_of_schemaless_content_frees_an_artifact_and_no_other_kind() {
    let (_dir, store) = database().await;
    let ctx = admin("a");
    put(&store, &ctx, "run", "source", &source_body("source")).await;
    put(
        &store,
        &ctx,
        "artifact",
        "service",
        &service_body("service"),
    )
    .await;
    edge(&store, &ctx, "service", "run", "source").await;
    revoke(&store, &ctx, "source").await;
    let mut session = store.session().await.unwrap();
    assert_eq!(session.capacity_used(I::Run).await.unwrap(), 0);
    // The same proof, moved to an event object.
    sqlx::query("INSERT INTO objects(namespace,kind,id,owner,body) SELECT namespace,'event',id,owner,json_set(body,'$.original_kind','event') FROM objects WHERE id='service'")
        .execute(&mut *session.tx)
        .await
        .unwrap();
    for table in ["revoke_cleanup_frontier", "revoke_cleanup_events"] {
        let columns = if table == "revoke_cleanup_frontier" {
            "namespace,job_id,'event',node_id,expanded FROM revoke_cleanup_frontier"
        } else {
            "namespace,job_id,'event',node_id,event_kind,event_at,details FROM revoke_cleanup_events"
        };
        let names = if table == "revoke_cleanup_frontier" {
            "namespace,job_id,node_kind,node_id,expanded"
        } else {
            "namespace,job_id,node_kind,node_id,event_kind,event_at,details"
        };
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO {table}({names}) SELECT {columns} WHERE node_id='service'"
        )))
        .execute(&mut *session.tx)
        .await
        .unwrap();
    }
    assert_eq!(session.capacity_used(I::Event).await.unwrap(), 1);
    assert!(
        judged_alike(&mut session.tx)
            .await
            .iter()
            .any(|row| row.1 == "event" && !row.3)
    );
    // The artifact's own proof holds only for the digest it was made with.
    sqlx::query("UPDATE objects SET body=json_set(body,'$.original_digest',?) WHERE kind='artifact' AND id='service'")
        .bind(hash(b"forged"))
        .execute(&mut *session.tx)
        .await
        .unwrap();
    assert_eq!(session.capacity_used(I::Run).await.unwrap(), 1);
}

/// A release candidate that only a lenient parser accepts is not current.
#[tokio::test]
async fn an_ambiguous_release_candidate_proves_no_projection() {
    let (_dir, store) = database().await;
    let ctx = admin("a");
    let candidate = json!({"id":"candidate","schema_version":"rsia.release_candidate.v2"});
    put(&store, &ctx, "artifact", "candidate", &candidate).await;
    let staged = json!({"id":"staged","schema_version":"rsia.e16.staged_asset.v1",
        "payload":{"package_kind":"skill","candidate_ref":"candidate"}});
    put(&store, &ctx, "artifact", "staged", &staged).await;
    edge(&store, &ctx, "candidate", "artifact", "staged").await;
    let mut session = store.session().await.unwrap();
    assert_eq!(session.capacity_used(I::Skill).await.unwrap(), 1);
    sqlx::query("UPDATE objects SET body=? WHERE id='candidate'")
        .bind(r#"{"schema_version":"rsia.release_candidate.v2","id":"candidate","id":"other"}"#)
        .execute(&mut *session.tx)
        .await
        .unwrap();
    assert_eq!(session.capacity_used(I::Skill).await.unwrap(), 2);
}

/// Two namespaces share the exact same `job_id`: one cleanup job is `complete`
/// and the other is still unfinished (`running`). The unfinished namespace must
/// keep occupying its run and skill slots (neither freed by the other
/// namespace's completed job of the same `job_id`).
#[tokio::test]
async fn a_completed_job_in_another_namespace_with_the_same_job_id_frees_nothing() {
    let (_dir, store) = database().await;
    let ns_a = admin("a");
    let ns_b = admin("b");

    // Seed identical source run, service run, and non-skill improver proposal
    // in both namespaces.
    for ctx in [&ns_a, &ns_b] {
        put(&store, ctx, "run", "source", &source_body("source")).await;
        put(&store, ctx, "artifact", "service", &service_body("service")).await;
        put(
            &store,
            ctx,
            "candidate",
            "proposal",
            &proposal_body("proposal", "source", "improver"),
        )
        .await;
        edge(&store, ctx, "service", "run", "source").await;
        let mut session = store.session().await.unwrap();
        session
            .put_edge(ctx, "candidate", "proposal", "run", "source")
            .await
            .unwrap();
        session.commit().await.unwrap();
    }

    // Complete revocation in both namespaces first so every row has genuine
    // redacted bodies, tombstones, expanded frontier, and content_redacted
    // events, then give both namespaces the same `job_id` and mark namespace
    // "b"'s job as unfinished (`running`).
    revoke(&store, &ns_a, "source").await;
    revoke(&store, &ns_b, "source").await;

    let mut session = store.session().await.unwrap();
    let shared_job_id = "shared-cleanup-job-id";
    for (ns, state) in [("a", "complete"), ("b", "running")] {
        let old_job_id: String =
            sqlx::query_scalar("SELECT job_id FROM revoke_cleanup_jobs WHERE namespace=?")
                .bind(ns)
                .fetch_one(&mut *session.tx)
                .await
                .unwrap();
        let frontier: Vec<(String, String, i64)> = sqlx::query_as(
            "SELECT node_kind,node_id,expanded FROM revoke_cleanup_frontier WHERE namespace=?1 AND job_id=?2",
        )
        .bind(ns)
        .bind(&old_job_id)
        .fetch_all(&mut *session.tx)
        .await
        .unwrap();
        let events: Vec<(String, String, String, i64, String)> = sqlx::query_as(
            "SELECT node_kind,node_id,event_kind,event_at,details FROM revoke_cleanup_events WHERE namespace=?1 AND job_id=?2",
        )
        .bind(ns)
        .bind(&old_job_id)
        .fetch_all(&mut *session.tx)
        .await
        .unwrap();
        sqlx::query("DELETE FROM revoke_cleanup_events WHERE namespace=?1 AND job_id=?2")
            .bind(ns)
            .bind(&old_job_id)
            .execute(&mut *session.tx)
            .await
            .unwrap();
        sqlx::query("DELETE FROM revoke_cleanup_frontier WHERE namespace=?1 AND job_id=?2")
            .bind(ns)
            .bind(&old_job_id)
            .execute(&mut *session.tx)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE revoke_cleanup_jobs SET job_id=?2, state=?3 WHERE namespace=?1 AND job_id=?4",
        )
        .bind(ns)
        .bind(shared_job_id)
        .bind(state)
        .bind(&old_job_id)
        .execute(&mut *session.tx)
        .await
        .unwrap();
        for (node_kind, node_id, expanded) in frontier {
            sqlx::query(
                "INSERT INTO revoke_cleanup_frontier(namespace,job_id,node_kind,node_id,expanded) VALUES(?1,?2,?3,?4,?5)",
            )
            .bind(ns)
            .bind(shared_job_id)
            .bind(node_kind)
            .bind(node_id)
            .bind(expanded)
            .execute(&mut *session.tx)
            .await
            .unwrap();
        }
        for (node_kind, node_id, event_kind, event_at, details) in events {
            sqlx::query(
                "INSERT INTO revoke_cleanup_events(namespace,job_id,node_kind,node_id,event_kind,event_at,details) VALUES(?1,?2,?3,?4,?5,?6,?7)",
            )
            .bind(ns)
            .bind(shared_job_id)
            .bind(node_kind)
            .bind(node_id)
            .bind(event_kind)
            .bind(event_at)
            .bind(details)
            .execute(&mut *session.tx)
            .await
            .unwrap();
        }
    }
    session.commit().await.unwrap();

    // Namespace "a" is complete (0 runs, 0 skills), while namespace "b" is
    // still running under the exact same `job_id` so its service run and
    // marked candidate must both remain occupied: 1 run, 1 skill (source runs
    // are removed when revocation starts).
    let mut session = store.session().await.unwrap();
    assert_eq!(session.capacity_used(I::Run).await.unwrap(), 1);
    assert_eq!(session.capacity_used(I::Skill).await.unwrap(), 1);
    let marked = alike(&mut session, "same job_id across namespaces").await;
    assert!(
        marked.iter().any(|(ns, kind, id, lawful)| ns == "a"
            && kind == "artifact"
            && id == "service"
            && *lawful),
        "{marked:?}"
    );
    assert!(
        marked.iter().any(|(ns, kind, id, lawful)| ns == "b"
            && kind == "artifact"
            && id == "service"
            && !*lawful),
        "{marked:?}"
    );
}

#[tokio::test]
async fn marked_capacity_rows_counts_only_marked_rows_across_namespaces_with_zero_writes() {
    let (_dir, store) = database().await;
    let ns_a = admin("a");
    let ns_b = admin("b");

    // Empty database starts at zero.
    {
        let mut session = store.session().await.unwrap();
        assert_eq!(
            session.marked_capacity_rows().await.unwrap(),
            MarkedCapacityRows::default()
        );
    }

    // Live rows, archived service runs, and non-capacity marked rows do not count.
    put(&store, &ns_a, "run", "src-a", &source_body("src-a")).await;
    put(
        &store,
        &ns_a,
        "artifact",
        "svc-live",
        &service_body("svc-live"),
    )
    .await;
    put(
        &store,
        &ns_a,
        "artifact",
        "svc-clean",
        &service_body("svc-clean"),
    )
    .await;
    edge(&store, &ns_a, "svc-clean", "run", "src-a").await;
    put(
        &store,
        &ns_a,
        "artifact",
        "svc-archived",
        &json!({"schema_version":"rsia.service_run_archive.v1","id":"svc-archived","owner":"admin",
          "snapshot_id":"snapshot","created_at":1,"original_sha256":hash(b"x"),"archived_at":2}),
    )
    .await;
    put(
        &store,
        &ns_a,
        "candidate",
        "prop-clean",
        &proposal_body("prop-clean", "src-a", "improver"),
    )
    .await;
    {
        let mut session = store.session().await.unwrap();
        session
            .put_edge(&ns_a, "candidate", "prop-clean", "run", "src-a")
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    put(&store, &ns_a, "event", "ev-live", &json!({"id":"ev-live"})).await;
    put(
        &store,
        &ns_b,
        "event",
        "ev-marked",
        &json!({"id":"ev-marked","schema_version":"rsia.redacted.v1"}),
    )
    .await;
    put(
        &store,
        &ns_b,
        "artifact",
        "rel-marked",
        &json!({"id":"rel-marked","schema_version":"rsia.redacted.v1","state":"source_revoked","original_kind":"artifact","original_schema":"rsia.release_candidate.v2","original_digest":hash(b"rel"),"metadata":{}}),
    )
    .await;
    put(&store, &ns_b, "artifact", "other-marked", &json!({"id":"other-marked","schema_version":"rsia.redacted.v1","original_schema":"rsia.management_private_input.v1","state":"source_revoked","original_kind":"artifact","original_digest":hash(b"x"),"metadata":{}})).await;

    revoke(&store, &ns_a, "src-a").await;

    // Marked rows:
    // - runs: `svc-clean` (redacted service run; `src-a` is removed on revoke) = 1
    // - events: `ev-marked` = 1
    // - skills: `prop-clean` + `rel-marked` = 2
    let expected = MarkedCapacityRows {
        runs: 1,
        events: 1,
        skills: 2,
    };
    let mut session = store.session().await.unwrap();
    let changes_before: i64 = sqlx::query_scalar("SELECT total_changes()")
        .fetch_one(&mut *session.tx)
        .await
        .unwrap();
    assert_eq!(session.marked_capacity_rows().await.unwrap(), expected);
    let changes_after: i64 = sqlx::query_scalar("SELECT total_changes()")
        .fetch_one(&mut *session.tx)
        .await
        .unwrap();
    assert_eq!(changes_before, changes_after);
    session.commit().await.unwrap();

    // ReadOnlyTx reports the exact same counts and proves covering index plans.
    let ro = crate::views::ReadOnlyStore::from_store(&store);
    let mut tx = ro.begin_read("a").await.unwrap();
    assert_eq!(tx.marked_capacity_rows().await.unwrap(), expected);
    let plans = tx.explain_marked_capacity_queries().await.unwrap();
    assert_eq!(plans.len(), 3);
    for (name, plan) in &plans {
        assert!(
            plan.contains("USING COVERING INDEX objects_capacity_"),
            "{name}: {plan}"
        );
        assert!(!plan.contains("USE TEMP B-TREE"), "{name}: {plan}");
    }
    tx.close().await.unwrap();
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

/// A store with `cleaned` lawfully cleaned service runs, `others` cleaned
/// ordinary artifacts and `live` service runs.
async fn beside_cleaned(cleaned: usize, others: usize, live: usize) -> (tempfile::TempDir, Store) {
    let (dir, store) = database().await;
    let ctx = admin("a");
    put(&store, &ctx, "run", "source", &source_body("source")).await;
    let mut session = store.session().await.unwrap();
    let runs = (0..cleaned + live).map(|index| {
        let id = format!("run-{index}");
        let body = service_body(&id);
        (id, body, index < cleaned)
    });
    let others = (0..others).map(|index| {
        let id = format!("input-{index}");
        let body = json!({"id":id,"schema_version":"rsia.management_private_input.v1"});
        (id, body, true)
    });
    for (id, body, reached) in runs.chain(others) {
        session
            .put(&ctx, "artifact", &id, ctx.actor(), &body)
            .await
            .unwrap();
        if reached {
            session
                .put_edge(&ctx, "artifact", &id, "run", "source")
                .await
                .unwrap();
        }
    }
    session.commit().await.unwrap();
    revoke(&store, &ctx, "source").await;
    (dir, store)
}

/// Cleaned service runs stay for ever: the exact count reads them.
/// Ordinary cleaned artifacts add frontier rows and events beside them.
#[tokio::test]
#[ignore = "timing report"]
async fn counting_ten_thousand_runs_beside_cleaned_ones() {
    for (cleaned, others) in [(2_000, 0), (2_000, 2_000), (8_000, 0)] {
        let (_dir, store) = beside_cleaned(cleaned, others, 10_000).await;
        let mut session = store.session().await.unwrap();
        let events: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM revoke_cleanup_events")
            .fetch_one(&mut *session.tx)
            .await
            .unwrap();
        let mut samples = Vec::new();
        for _ in 0..200 {
            let start = Instant::now();
            assert_eq!(session.capacity_used(I::Run).await.unwrap(), 10_000);
            samples.push(start.elapsed());
        }
        samples.sort();
        println!(
            "run count, {cleaned} cleaned, {events} events: median {:?} p99 {:?}",
            samples[100], samples[197]
        );
    }
}

/// Admission of one run, answered by the index bound and, beside it, by the
/// exact count. These sizes are past the item's own limit, so the test passes
/// its own: one above the bound, then the bound itself.
/// `cargo test --release -p evo-storage --lib -- --ignored admitting_one_run --nocapture`
#[tokio::test]
#[ignore = "timing report"]
async fn admitting_one_run_beside_cleaned_ones() {
    for (cleaned, others, live) in [(2_000, 0, 0), (2_000, 0, 7_000), (2_000, 2_000, 7_000)] {
        let (_dir, store) = beside_cleaned(cleaned, others, live).await;
        let mut session = store.session().await.unwrap();
        let bound = (cleaned + live) as u64;
        assert_eq!(bound_of(&mut session.tx, I::Run).await, bound);
        for (path, limit, expected) in [
            ("bound", bound + 1, Answer::ByBound),
            ("exact", bound, Answer::ByCount),
        ] {
            let mut samples = Vec::new();
            for _ in 0..200 {
                let start = Instant::now();
                assert_eq!(answer(&mut session, I::Run, limit, 1).await, expected);
                samples.push(start.elapsed());
            }
            samples.sort();
            println!(
                "admit one run by {path}, {cleaned} cleaned, {others} other cleaned, {live} live: median {:?} p99 {:?}",
                samples[100], samples[197]
            );
        }
    }
}

#[test]
fn a_tombstone_of_any_revocable_kind_can_prove_a_cleanup() {
    for (kind, known) in [
        ("run", true),
        ("artifact", true),
        ("memory_record", true),
        ("candidate", false),
    ] {
        let body = serde_json::json!({"id": "s",
            "schema_version": crate::lifecycle::REVOKE_TOMBSTONE_SCHEMA,
            "source_kind": kind, "reason": "r", "watermark_seq": 1,
            "watermark_digest": "d", "created_at": 1});
        assert_eq!(
            super::tombstone(&body.to_string()).is_some(),
            known,
            "{kind}"
        );
    }
}
