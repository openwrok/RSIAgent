//! A0A-19: cleaning a release candidate also clears its compiled bundle record,
//! which holds the same skill text. Records written here are claimed-schema
//! cleanup fixtures on a real SQLite store, not producer or evaluation proofs.

use evo_core::{Context, Role};
use evo_storage::Store;
use evo_storage::lifecycle::{CleanupState, CleanupStatus, LifecycleStore, TypedObjectRef};
use serde_json::{Value, json};
use sqlx::{Connection, SqliteConnection, sqlite::SqliteConnectOptions};
use std::path::PathBuf;

const TEXT: &str = "PRIVATE-SKILL-TEXT";
const V1: &str = "rsia.release_candidate.v1";
const V2: &str = "rsia.release_candidate.v2";
const V3: &str = "rsia.release_candidate.v3";
const BUNDLE_V1: &str = "rsia.authenticated_bundle.v1";
const BUNDLE_V3: &str = "rsia.authenticated_bundle.v3";

fn admin(namespace: &str) -> Context {
    Context::new(namespace, "admin", Role::Admin).unwrap()
}

struct Fixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    store: Store,
}

impl Fixture {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rsia.sqlite3");
        let store = Store::open(&path).await.unwrap();
        Self {
            _dir: dir,
            path,
            store,
        }
    }

    async fn put(&self, namespace: &str, kind: &str, id: &str, body: &Value, source: Option<&str>) {
        let ctx = admin(namespace);
        let mut session = self.store.session().await.unwrap();
        session
            .put(&ctx, kind, id, ctx.actor(), body)
            .await
            .unwrap();
        if let Some(source) = source {
            session
                .put_edge(&ctx, kind, id, "run", source)
                .await
                .unwrap();
        }
        session.commit().await.unwrap();
    }

    async fn source(&self, namespace: &str, id: &str) {
        self.put(
            namespace,
            "run",
            id,
            &json!({"id":id,"body":"source content"}),
            None,
        )
        .await;
    }

    /// A candidate with an edge to its source only: none to its bundle.
    async fn candidate(&self, kind: &str, id: &str, schema: &str, digest: &str, source: &str) {
        let body = json!({"id":id,"schema_version":schema,"bundle_digest":digest,
            "bundle":{"skill":{"content":TEXT}}});
        self.put("n", kind, id, &body, Some(source)).await;
    }

    async fn bundle(&self, namespace: &str, digest: &str, schema: &str) {
        let id = format!("formal-bundle-{digest}");
        let body = json!({"id":id,"schema_version":schema,"bundle":{"skill":{"content":TEXT}}});
        self.put(namespace, "artifact", &id, &body, None).await;
    }

    async fn unknown(&self, id: &str, source: &str) {
        let body = json!({"id":id,"schema_version":"rsia.unknown.v9"});
        self.put("n", "artifact", id, &body, Some(source)).await;
    }

    async fn resolve_unknown(&self, id: &str) {
        let body = json!({"id":id,"schema_version":"rsia.redacted.v1"});
        self.put("n", "artifact", id, &body, None).await;
    }

    async fn connection(&self) -> SqliteConnection {
        SqliteConnection::connect_with(
            &SqliteConnectOptions::new()
                .filename(&self.path)
                .read_only(true),
        )
        .await
        .unwrap()
    }

    /// Stored body and revision, byte for byte.
    async fn row(&self, namespace: &str, id: &str) -> (String, i64) {
        let mut connection = self.connection().await;
        sqlx::query_as("SELECT body,revision FROM objects WHERE namespace=? AND id=?")
            .bind(namespace)
            .bind(id)
            .fetch_one(&mut connection)
            .await
            .unwrap()
    }

    async fn value(&self, id: &str) -> Value {
        serde_json::from_str(&self.row("n", id).await.0).unwrap()
    }

    /// Every `table.column` of the whole database that holds the text.
    async fn holding_text(&self) -> Vec<String> {
        let mut connection = self.connection().await;
        let columns: Vec<(String, String)> = sqlx::query_as(
            "SELECT m.name,p.name FROM sqlite_master m, pragma_table_info(m.name) p
             WHERE m.type='table'",
        )
        .fetch_all(&mut connection)
        .await
        .unwrap();
        let mut holding = Vec::new();
        for (table, column) in columns {
            let sql = format!(
                "SELECT COUNT(*) FROM \"{table}\" WHERE instr(CAST(\"{column}\" AS TEXT),?)>0"
            );
            let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
                .bind(TEXT)
                .fetch_one(&mut connection)
                .await
                .unwrap();
            if count != 0 {
                holding.push(format!("{table}.{column}"));
            }
        }
        holding
    }

    async fn events(&self, event: &str, id: &str) -> i64 {
        let mut connection = self.connection().await;
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM revoke_cleanup_events WHERE event_kind=? AND node_id=?",
        )
        .bind(event)
        .bind(id)
        .fetch_one(&mut connection)
        .await
        .unwrap()
    }

    async fn begin(&self, source: &str) -> CleanupStatus {
        LifecycleStore::begin_revoke(
            &admin("n"),
            &self.store,
            TypedObjectRef {
                kind: "run".into(),
                id: source.into(),
            },
            "bundle cleanup fixture",
            10,
        )
        .await
        .unwrap()
    }

    /// Admin steps until the job settles; on a failed job this is one retry.
    async fn drive(&self, job: &str) -> (CleanupStatus, usize) {
        for step in 1..1_000 {
            let status = LifecycleStore::cleanup_step(&admin("n"), &self.store, job, 128, 100)
                .await
                .unwrap();
            if status.state == CleanupState::Complete
                || (status.state == CleanupState::Failed && status.pending_nodes == 0)
            {
                return (status, step);
            }
        }
        panic!("cleanup did not terminate");
    }

    async fn complete(&self, source: &str) -> String {
        let job = self.begin(source).await.job_id;
        let status = self.drive(&job).await.0;
        assert_eq!(status.state, CleanupState::Complete, "{status:?}");
        job
    }

    async fn assert_cleared(&self, digest: &str, original_schema: &str) {
        let body = self.value(&format!("formal-bundle-{digest}")).await;
        assert_eq!(body["schema_version"], "rsia.redacted.v1");
        assert_eq!(body["state"], "source_revoked");
        assert_eq!(body["original_schema"], original_schema);
    }
}

#[tokio::test]
async fn every_candidate_and_bundle_version_is_cleared_by_digest_alone() {
    for (kind, candidate, bundle) in [
        ("artifact", V1, BUNDLE_V1),
        ("candidate", V1, "rsia.authenticated_bundle.v2"),
        ("artifact", V2, BUNDLE_V3),
        ("artifact", V3, BUNDLE_V3),
    ] {
        let fx = Fixture::new().await;
        fx.source("n", "S").await;
        fx.bundle("n", "d1", bundle).await;
        fx.candidate(kind, "c1", candidate, "d1", "S").await;
        assert!(!fx.holding_text().await.is_empty());
        fx.complete("S").await;
        assert_eq!(fx.holding_text().await, Vec::<String>::new(), "{candidate}");
        fx.assert_cleared("d1", bundle).await;
        assert_eq!(fx.events("content_redacted", "formal-bundle-d1").await, 1);
    }
}

#[tokio::test]
async fn a_failed_job_of_an_older_build_clears_the_bundle_when_resumed() {
    for (kind, schema) in [
        ("artifact", V1),
        ("candidate", V1),
        ("artifact", V2),
        ("artifact", V3),
    ] {
        let fx = Fixture::new().await;
        fx.source("n", "S").await;
        fx.bundle("n", "d1", BUNDLE_V3).await;
        let plain = fx.value("formal-bundle-d1").await;
        fx.candidate(kind, "c1", schema, "d1", "S").await;
        fx.unknown("u1", "S").await;
        assert!(!fx.holding_text().await.is_empty());
        let job = fx.begin("S").await.job_id;
        assert_eq!(fx.drive(&job).await.0.state, CleanupState::Failed);
        // What an older build leaves: the candidate replaced, the bundle plain.
        fx.put("n", "artifact", "formal-bundle-d1", &plain, None)
            .await;
        fx.resolve_unknown("u1").await;
        assert_eq!(fx.value("c1").await["schema_version"], "rsia.redacted.v1");
        assert!(!fx.holding_text().await.is_empty());
        assert_eq!(fx.drive(&job).await.0.state, CleanupState::Complete);
        assert_eq!(fx.holding_text().await, Vec::<String>::new(), "{schema}");
        fx.assert_cleared("d1", BUNDLE_V3).await;
    }
}

#[tokio::test]
async fn paging_and_retry_reach_bundles_behind_more_than_128_dependents() {
    let fx = Fixture::new().await;
    fx.source("n", "S").await;
    for index in 0..300 {
        let id = format!("fact-{index:03}");
        let body = json!({"id":id,"schema_version":"rsia.optimization.stage_fact.v1",
            "kind":"terminal_rejected","payload":TEXT});
        fx.put("n", "artifact", &id, &body, Some("S")).await;
    }
    let mut plain = Vec::new();
    for index in 0..3 {
        let digest = format!("d{index}");
        fx.bundle("n", &digest, BUNDLE_V3).await;
        plain.push(fx.value(&format!("formal-bundle-{digest}")).await);
        // Sorts after every fact, so it is behind the first edge page.
        fx.candidate("artifact", &format!("z-{index}"), V2, &digest, "S")
            .await;
    }
    fx.unknown("zz-unknown", "S").await;
    assert!(!fx.holding_text().await.is_empty());
    let job = fx.begin("S").await.job_id;
    let (status, steps) = fx.drive(&job).await;
    assert_eq!(status.state, CleanupState::Failed);
    assert!(steps > 1);
    assert_eq!(fx.holding_text().await, Vec::<String>::new());
    for body in &plain {
        let id = body["id"].as_str().unwrap();
        fx.put("n", "artifact", id, body, None).await;
    }
    fx.resolve_unknown("zz-unknown").await;
    assert!(!fx.holding_text().await.is_empty());
    let (status, steps) = fx.drive(&job).await;
    assert_eq!(status.state, CleanupState::Complete);
    assert!(steps > 1);
    assert_eq!(fx.holding_text().await, Vec::<String>::new());
}

#[tokio::test]
async fn a_bundle_another_live_candidate_names_is_kept_until_the_last_one() {
    // The survivor is found by digest, whichever kind and version it has.
    for (kind, schema) in [
        ("artifact", V1),
        ("candidate", V1),
        ("artifact", V2),
        ("artifact", V3),
    ] {
        for first in ["S1", "S2"] {
            let second = if first == "S1" { "S2" } else { "S1" };
            let fx = Fixture::new().await;
            fx.source("n", "S1").await;
            fx.source("n", "S2").await;
            fx.bundle("n", "d1", BUNDLE_V3).await;
            fx.candidate("artifact", "c-S1", V2, "d1", "S1").await;
            fx.candidate(kind, "c-S2", schema, "d1", "S2").await;
            let before = fx.row("n", "formal-bundle-d1").await;
            fx.complete(first).await;
            assert_eq!(fx.row("n", "formal-bundle-d1").await, before, "{schema}");
            assert_eq!(
                fx.events("shared_bundle_preserved", "formal-bundle-d1")
                    .await,
                1
            );
            fx.complete(second).await;
            assert_eq!(fx.holding_text().await, Vec::<String>::new());
            fx.assert_cleared("d1", BUNDLE_V3).await;
        }
    }
    // Two users under one source are both cleared by one job.
    let fx = Fixture::new().await;
    fx.source("n", "S").await;
    fx.bundle("n", "d1", BUNDLE_V3).await;
    fx.candidate("artifact", "c1", V1, "d1", "S").await;
    fx.candidate("artifact", "c2", V2, "d1", "S").await;
    assert!(!fx.holding_text().await.is_empty());
    fx.complete("S").await;
    assert_eq!(fx.holding_text().await, Vec::<String>::new());
    fx.assert_cleared("d1", BUNDLE_V3).await;
}

#[tokio::test]
async fn a_missing_digest_or_record_is_skipped() {
    let fx = Fixture::new().await;
    fx.source("n", "S").await;
    fx.candidate("artifact", "c-no-record", V2, "absent", "S")
        .await;
    let body = json!({"id":"c-no-digest","schema_version":V1,"bundle":{"skill":{"content":TEXT}}});
    fx.put("n", "artifact", "c-no-digest", &body, Some("S"))
        .await;
    assert!(!fx.holding_text().await.is_empty());
    fx.complete("S").await;
    assert_eq!(fx.holding_text().await, Vec::<String>::new());
    assert_eq!(
        fx.events("content_redacted", "formal-bundle-absent").await,
        0
    );
}

#[tokio::test]
async fn an_unknown_bundle_schema_fails_the_job_on_every_round() {
    let fx = Fixture::new().await;
    fx.source("n", "S").await;
    fx.bundle("n", "d1", "rsia.authenticated_bundle.v99").await;
    fx.candidate("artifact", "c1", V2, "d1", "S").await;
    let before = fx.row("n", "formal-bundle-d1").await;
    assert!(!fx.holding_text().await.is_empty());
    let job = fx.begin("S").await.job_id;
    for _ in 0..3 {
        let status = fx.drive(&job).await.0;
        assert_eq!(status.state, CleanupState::Failed, "{status:?}");
        assert_eq!(
            status.last_error.as_deref(),
            Some("blocked_unknown_scope:candidate_bundle_schema")
        );
        assert_eq!(fx.row("n", "formal-bundle-d1").await, before);
    }
    fx.bundle("n", "d1", BUNDLE_V3).await;
    assert_eq!(fx.drive(&job).await.0.state, CleanupState::Complete);
    assert_eq!(fx.holding_text().await, Vec::<String>::new());
}

#[tokio::test]
async fn a_bundle_body_the_strict_parser_refuses_fails_the_job_and_clears_the_candidate() {
    let fx = Fixture::new().await;
    fx.source("n", "S").await;
    fx.bundle("n", "d1", BUNDLE_V3).await;
    fx.candidate("artifact", "c1", V2, "d1", "S").await;
    // A duplicate key: valid for SQLite, so it can be stored.
    let body = format!(
        r#"{{"id":"formal-bundle-d1","schema_version":"{BUNDLE_V3}","schema_version":"{BUNDLE_V3}","bundle":{{"skill":{{"content":"{TEXT}"}}}}}}"#
    );
    let mut connection =
        SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(&fx.path))
            .await
            .unwrap();
    sqlx::query("UPDATE objects SET body=? WHERE namespace='n' AND id='formal-bundle-d1'")
        .bind(&body)
        .execute(&mut connection)
        .await
        .unwrap();
    connection.close().await.unwrap();
    let before = fx.row("n", "formal-bundle-d1").await;
    assert_eq!(before.0, body);
    assert!(!fx.holding_text().await.is_empty());
    let job = fx.begin("S").await.job_id;
    for _ in 0..2 {
        let status = fx.drive(&job).await.0;
        assert_eq!(status.state, CleanupState::Failed, "{status:?}");
        assert_eq!(
            status.last_error.as_deref(),
            Some("blocked_unknown_scope:candidate_bundle_schema")
        );
        assert_eq!(fx.value("c1").await["schema_version"], "rsia.redacted.v1");
        assert_eq!(fx.row("n", "formal-bundle-d1").await, before);
    }
    fx.bundle("n", "d1", BUNDLE_V3).await;
    assert_eq!(fx.drive(&job).await.0.state, CleanupState::Complete);
    assert_eq!(fx.holding_text().await, Vec::<String>::new());
}

#[tokio::test]
async fn another_namespace_neither_loses_its_bundle_nor_keeps_ours() {
    let fx = Fixture::new().await;
    fx.source("n", "S").await;
    fx.source("other", "S").await;
    for digest in ["d1", "only-there"] {
        fx.bundle("other", digest, BUNDLE_V3).await;
    }
    let body = json!({"id":"c-there","schema_version":V2,"bundle_digest":"d1"});
    fx.put("other", "artifact", "c-there", &body, Some("S"))
        .await;
    fx.bundle("n", "d1", BUNDLE_V3).await;
    fx.candidate("artifact", "c1", V2, "d1", "S").await;
    fx.candidate("artifact", "c2", V2, "only-there", "S").await;
    let theirs = [
        fx.row("other", "formal-bundle-d1").await,
        fx.row("other", "formal-bundle-only-there").await,
    ];
    fx.complete("S").await;
    fx.assert_cleared("d1", BUNDLE_V3).await;
    assert_eq!(
        [
            fx.row("other", "formal-bundle-d1").await,
            fx.row("other", "formal-bundle-only-there").await,
        ],
        theirs
    );
    assert_eq!(
        fx.events("content_redacted", "formal-bundle-only-there")
            .await,
        0
    );
}

#[tokio::test]
async fn retries_do_not_rewrite_a_cleared_bundle() {
    let fx = Fixture::new().await;
    fx.source("n", "S").await;
    fx.bundle("n", "d1", BUNDLE_V3).await;
    fx.candidate("artifact", "c1", V2, "d1", "S").await;
    fx.unknown("u1", "S").await;
    assert!(!fx.holding_text().await.is_empty());
    let job = fx.begin("S").await.job_id;
    assert_eq!(fx.drive(&job).await.0.state, CleanupState::Failed);
    let cleared = fx.row("n", "formal-bundle-d1").await;
    assert_eq!(cleared.1, 2);
    assert_eq!(fx.drive(&job).await.0.state, CleanupState::Failed);
    fx.resolve_unknown("u1").await;
    assert_eq!(fx.drive(&job).await.0.state, CleanupState::Complete);
    assert_eq!(fx.drive(&job).await.0.state, CleanupState::Complete);
    assert_eq!(fx.row("n", "formal-bundle-d1").await, cleared);
    assert_eq!(fx.events("content_redacted", "formal-bundle-d1").await, 1);
    assert_eq!(fx.holding_text().await, Vec::<String>::new());
}

/// `rsia.actual_formal_provider_capture.v1` is redacted together with the
/// candidate bundle so no raw provider response survives (`plan2:D-124`),
/// while an unclassified capture version still fails the cleanup closed.
#[tokio::test]
async fn a_provider_capture_is_redacted_while_an_unknown_capture_version_fails_closed() {
    const CAPTURE_SECRET: &str = "RAW-PROVIDER-RESPONSE-SENTINEL-A0A19";
    // Before and after the candidate in the cleanup queue: v1 capture redacts
    // cleanly and the cleanup completes.
    for capture in ["a-capture", "z-capture"] {
        let fx = Fixture::new().await;
        fx.source("n", "S").await;
        fx.bundle("n", "d1", BUNDLE_V3).await;
        fx.candidate("artifact", "c1", V2, "d1", "S").await;
        let body = json!({
            "id": capture,
            "schema_version": "rsia.actual_formal_provider_capture.v1",
            "provider_response_utf8": CAPTURE_SECRET,
        });
        fx.put("n", "artifact", capture, &body, Some("S")).await;
        assert!(!fx.holding_text().await.is_empty());
        let job = fx.begin("S").await.job_id;
        let status = fx.drive(&job).await.0;
        assert_eq!(status.state, CleanupState::Complete, "{status:?}");
        assert_eq!(status.last_error, None);
        assert_eq!(fx.holding_text().await, Vec::<String>::new());
        fx.assert_cleared("d1", BUNDLE_V3).await;
        let cleared_capture = fx.row("n", capture).await.0;
        assert!(
            !cleared_capture.contains(CAPTURE_SECRET),
            "{cleared_capture}"
        );
        let parsed: Value = serde_json::from_str(&cleared_capture).unwrap();
        assert_eq!(parsed["schema_version"], "rsia.redacted.v1");
        assert_eq!(
            parsed["original_schema"],
            "rsia.actual_formal_provider_capture.v1"
        );
    }

    // Unknown capture schema version still fails closed while clearing the bundle.
    const ERROR: &str = "blocked_unknown_scope:artifact:rsia.actual_formal_provider_capture.v2:";
    for capture in ["a-capture-v2", "z-capture-v2"] {
        let fx = Fixture::new().await;
        fx.source("n", "S").await;
        fx.bundle("n", "d1", BUNDLE_V3).await;
        fx.candidate("artifact", "c1", V2, "d1", "S").await;
        let body = json!({"id":capture,"schema_version":"rsia.actual_formal_provider_capture.v2"});
        fx.put("n", "artifact", capture, &body, Some("S")).await;
        assert!(!fx.holding_text().await.is_empty());
        let job = fx.begin("S").await.job_id;
        for _ in 0..2 {
            let status = fx.drive(&job).await.0;
            assert_eq!(status.state, CleanupState::Failed, "{status:?}");
            assert_eq!(status.last_error.as_deref(), Some(ERROR));
            assert_eq!(fx.holding_text().await, Vec::<String>::new());
            fx.assert_cleared("d1", BUNDLE_V3).await;
        }
    }
}
