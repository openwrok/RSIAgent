//! Archiving of old service runs: admission, the page, the instance bound and
//! the archived run as a revocable source (plan2:A1-17, plan2:A1-19,
//! plan2:D-84, plan2:D-104, plan2:AM-50, plan2:RV-61).
use evo_core::capacity::{CapacityItem, CapacityLimits, MAX_ARCHIVED_SERVICE_RUNS};
use evo_core::clock::Clock;
use evo_core::extraction_permit::ExtractionPermit;
use evo_core::{Context, Error, Role, hash};
use evo_storage::Store;
use evo_storage::lifecycle::{CleanupState, LifecycleStore, TypedObjectRef};
use evo_storage::memory::banks::{
    ArchiveBankRequest, ConfigureBankRequest, CreateBankRequest, DataUse, InstanceKind,
};
use evo_storage::memory::error::MemoryError;
use evo_storage::memory::ingest::{
    CodeRoundInput, IngestCandidate, IngestInput, IngestPreflight, IngestPreflightRequest,
    IngestStatus,
};
use evo_storage::memory::run_archive::{ArchivedPage, ServiceRunArchive};
use evo_storage::sqlx::{self, Connection, SqliteConnection, sqlite::SqliteConnectOptions};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const DAY: i64 = 86_400;
const SNAPSHOT: &str = "snapshot-1";

struct Fixture {
    dir: tempfile::TempDir,
    path: PathBuf,
    store: Store,
    /// The time the pages are run at, in milliseconds; never after the clock.
    now_ms: i64,
}

fn admin() -> Context {
    Context::new("n", "admin", Role::Admin).unwrap()
}

fn host() -> Context {
    Context::new("n", "host-1", Role::Host).unwrap()
}

async fn fixture_with(limits: CapacityLimits) -> Fixture {
    // A backup needs a private data directory.
    let dir = tempfile::Builder::new()
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir()
        .unwrap();
    let path = dir.path().canonicalize().unwrap().join("rsia.sqlite3");
    let store = Store::open_with_seams(&path, Clock::injected(std::time::SystemTime::now), limits)
        .await
        .unwrap();
    let now_ms = store.now_millis().unwrap();
    Fixture {
        dir,
        path,
        store,
        now_ms,
    }
}

async fn fixture() -> Fixture {
    fixture_with(CapacityLimits::default()).await
}

/// The stored text of a service run; its goal is `goal-<id>-marker`.
fn run_body(id: &str, created_at: i64) -> Value {
    json!({
        "id": id, "owner": "agent", "goal": format!("goal-{id}-marker"),
        "snapshot_id": SNAPSHOT, "improver_version": "unavailable",
        "capabilities": ["fs_read"], "status": "prepared",
        "source": "trusted_host_snapshot", "created_at": created_at,
        "host_class": "claude", "ingress": "http", "session_id": "session-1",
    })
}

impl Fixture {
    fn days_ago(&self, days: i64) -> i64 {
        self.now_ms / 1000 - days * DAY
    }

    /// An object, a run's edge and the stored response of its prepare.
    async fn put_in(&self, namespace: &str, id: &str, body: &Value) {
        let ctx = Context::new(namespace, "admin", Role::Admin).unwrap();
        let mut session = self.store.session().await.unwrap();
        session
            .put(&ctx, "artifact", id, "agent", body)
            .await
            .unwrap();
        session
            .put_edge(&ctx, "artifact", id, "artifact", SNAPSHOT)
            .await
            .unwrap();
        session
            .cache(&ctx, "service.prepare", id, &1, id, body)
            .await
            .unwrap();
        session.commit().await.unwrap();
    }

    async fn put(&self, id: &str, body: &Value) {
        self.put_in("n", id, body).await;
    }

    async fn old_run(&self, id: &str, days: i64) {
        self.put(id, &run_body(id, self.days_ago(days))).await;
    }

    async fn page_of(&self, now_ms: i64, size: usize) -> ArchivedPage {
        let mut session = self.store.session().await.unwrap();
        let page = session
            .archive_service_runs(&admin(), now_ms, 30, size)
            .await
            .unwrap();
        session.commit().await.unwrap();
        page
    }

    async fn page(&self) -> ArchivedPage {
        self.page_of(self.now_ms, 500).await
    }

    async fn places(&self) -> u64 {
        let mut session = self.store.session().await.unwrap();
        session.archived_service_run_places(&admin()).await.unwrap()
    }

    async fn connect(&self) -> SqliteConnection {
        connect(&self.path).await
    }

    async fn sql(&self, statement: String) {
        let mut connection = self.connect().await;
        sqlx::raw_sql(sqlx::AssertSqlSafe(statement))
            .execute(&mut connection)
            .await
            .unwrap();
        connection.close().await.unwrap();
    }

    async fn strings(&self, sql: &'static str) -> Vec<String> {
        let mut connection = self.connect().await;
        let rows = sqlx::query_scalar(sql)
            .fetch_all(&mut connection)
            .await
            .unwrap();
        connection.close().await.unwrap();
        rows
    }

    async fn count(&self, sql: &'static str) -> i64 {
        let mut connection = self.connect().await;
        let count = sqlx::query_scalar(sql)
            .fetch_one(&mut connection)
            .await
            .unwrap();
        connection.close().await.unwrap();
        count
    }

    async fn body(&self, id: &str) -> String {
        let mut connection = self.connect().await;
        let body = sqlx::query_scalar("SELECT body FROM objects WHERE kind='artifact' AND id=?")
            .bind(id)
            .fetch_one(&mut connection)
            .await
            .unwrap();
        connection.close().await.unwrap();
        body
    }

    async fn archived(&self, id: &str) -> bool {
        let body: Value = serde_json::from_str(&self.body(id).await).unwrap();
        body["schema_version"] == "rsia.service_run_archive.v1"
    }

    /// Rows of `objects` and `idempotency` that hold the goal of the run.
    async fn goal_rows(&self, id: &str) -> (i64, i64) {
        let marker = format!("goal-{id}-marker");
        let mut connection = self.connect().await;
        let mut rows = [0i64; 2];
        for (count, sql) in rows.iter_mut().zip([
            "SELECT COUNT(*) FROM objects WHERE instr(body,?)>0",
            "SELECT COUNT(*) FROM idempotency WHERE instr(response,?)>0",
        ]) {
            *count = sqlx::query_scalar(sql)
                .bind(&marker)
                .fetch_one(&mut connection)
                .await
                .unwrap();
        }
        connection.close().await.unwrap();
        (rows[0], rows[1])
    }

    async fn edges(&self) -> Vec<String> {
        self.strings(
            "SELECT namespace||' '||src_kind||' '||src_id||' '||dst_kind||' '||dst_id
             FROM dependencies ORDER BY 1",
        )
        .await
    }

    /// Every row of every table, to prove that a refused call wrote nothing.
    async fn everything(&self) -> BTreeMap<String, Vec<String>> {
        let mut connection = self.connect().await;
        let tables: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master
             WHERE type='table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY name",
        )
        .fetch_all(&mut connection)
        .await
        .unwrap();
        let mut out = BTreeMap::new();
        for table in tables {
            let columns: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT name FROM pragma_table_info('{table}') ORDER BY cid"
            )))
            .fetch_all(&mut connection)
            .await
            .unwrap();
            let row = columns
                .iter()
                .map(|column| format!("quote(\"{column}\")"))
                .collect::<Vec<_>>()
                .join(" || '|' || ");
            let rows: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT {row} FROM \"{table}\" ORDER BY 1"
            )))
            .fetch_all(&mut connection)
            .await
            .unwrap();
            out.insert(table, rows);
        }
        connection.close().await.unwrap();
        out
    }

    async fn bank(&self) -> (String, String) {
        let mut session = self.store.session().await.unwrap();
        let request = CreateBankRequest {
            request_key: "create".into(),
            repo_id: "repo".into(),
            bank_label: "main".into(),
            data_use: DataUse::Development,
        };
        let created = session
            .create_memory_bank(&admin(), InstanceKind::PersistentDev, &request)
            .await
            .unwrap();
        let request = ConfigureBankRequest {
            request_key: "on".into(),
            bank_id: created.bank_id.clone(),
            allow_host_scope_promotion: None,
            extraction_enabled: Some(true),
        };
        session
            .configure_memory_bank(&admin(), &request)
            .await
            .unwrap();
        session.commit().await.unwrap();
        (created.bank_id, created.bank_epoch_id)
    }

    /// A snapshot row written by hand; it expires `expires_in_ms` after now.
    async fn snapshot(&self, bank: &str, epoch: &str, run: &str, expires_in_ms: i64) {
        let created = self.now_ms - 10_000;
        let expires = self.now_ms + expires_in_ms;
        let digest = "a".repeat(64);
        self.sql(format!(
            "INSERT INTO memory_snapshots(snapshot_id,bank_id,bank_epoch_id,freeze_request_id,
               anchor_run_id,allowed_scopes_json,read_watermark_seq,ns_revoke_seq,ns_revoke_digest,
               index_version,initial_lease_secs,request_digest,first_response_digest,
               created_at_ms,expires_at_ms)
             VALUES('snap-{run}','{bank}','{epoch}','freeze-{run}','{run}','[\"project\"]',0,0,
               '{digest}','v1',60,'{digest}','{digest}',{created},{expires})"
        ))
        .await;
    }

    async fn job(&self, run: &str, state: &str) {
        self.sql(format!(
            "INSERT INTO revoke_cleanup_jobs(namespace,job_id,source_kind,source_id,
               watermark_seq,watermark_digest,state,created_at,updated_at)
             VALUES('n','job-{run}','artifact','{run}',1,'digest','{state}',1,1)"
        ))
        .await;
    }
}

async fn connect(path: &Path) -> SqliteConnection {
    SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(path))
        .await
        .unwrap()
}

async fn revoke(store: &Store, kind: &str, id: &str) -> Result<CleanupState, Error> {
    let mut status = LifecycleStore::begin_revoke(
        &admin(),
        store,
        TypedObjectRef {
            kind: kind.into(),
            id: id.into(),
        },
        "revoked by the operator",
        store.now().unwrap(),
    )
    .await?;
    for _ in 0..40 {
        if matches!(status.state, CleanupState::Complete | CleanupState::Failed) {
            break;
        }
        let now = store.now().unwrap();
        status = LifecycleStore::cleanup_step(&admin(), store, &status.job_id, 16, now).await?;
    }
    Ok(status.state)
}

#[tokio::test]
async fn only_an_old_free_run_is_archived() {
    let f = fixture().await;
    let (bank, epoch) = f.bank().await;
    for id in [
        "old",
        "anchored",
        "expired",
        "cleaning",
        "failed",
        "tombstoned",
        "done",
    ] {
        f.old_run(id, 31).await;
    }
    // Archiving must not filter on `status`: old non-`prepared` runs archive too.
    for (id, status) in [
        ("feedback-old", "feedback_recorded"),
        ("proposed-old", "proposed"),
    ] {
        let mut body = run_body(id, f.days_ago(31));
        body["status"] = json!(status);
        f.put(id, &body).await;
    }
    f.old_run("young", 29).await;
    f.snapshot(&bank, &epoch, "anchored", 60_000).await;
    f.snapshot(&bank, &epoch, "expired", 0).await;
    f.job("cleaning", "running").await;
    f.job("failed", "failed").await;
    f.job("done", "complete").await;
    f.sql(
        "INSERT INTO objects(namespace,kind,id,owner,body) VALUES('n','tombstone','tombstoned',
           'admin','{\"id\":\"tombstoned\"}')"
            .into(),
    )
    .await;
    // Not recognised: an unknown field, another id's body shape, or no edge.
    let mut unknown = run_body("unknown", f.days_ago(31));
    unknown["note"] = json!("x");
    f.put("unknown", &unknown).await;
    f.old_run("edgeless", 31).await;
    f.sql("DELETE FROM dependencies WHERE src_id='edgeless'".into())
        .await;
    let edges = f.edges().await;
    let original = f.body("old").await;

    let page = f.page().await;

    assert_eq!(
        page,
        ArchivedPage {
            archived: 5,
            remaining_capacity: MAX_ARCHIVED_SERVICE_RUNS - 5,
            more: false,
        }
    );
    for id in ["old", "expired", "done", "feedback-old", "proposed-old"] {
        assert!(f.archived(id).await, "{id}");
        assert_eq!(f.goal_rows(id).await, (0, 0), "{id}");
    }
    for id in [
        "young",
        "anchored",
        "cleaning",
        "failed",
        "tombstoned",
        "unknown",
        "edgeless",
    ] {
        assert!(!f.archived(id).await, "{id}");
        assert_eq!(f.goal_rows(id).await, (1, 1), "{id}");
    }
    assert_eq!(f.edges().await, edges);
    let stored: Value = serde_json::from_str(&f.body("old").await).unwrap();
    assert_eq!(
        stored,
        json!({
            "schema_version": "rsia.service_run_archive.v1", "id": "old", "owner": "agent",
            "snapshot_id": SNAPSHOT, "created_at": f.days_ago(31),
            "original_sha256": hash(original.as_bytes()), "archived_at_ms": f.now_ms,
            "host_class": "claude", "ingress": "http", "session_id": "session-1",
        })
    );
    serde_json::from_value::<ServiceRunArchive>(stored).unwrap();
    assert_eq!(
        f.strings(
            "SELECT subject_id FROM idempotency WHERE redacted=1 AND response='null' ORDER BY 1"
        )
        .await,
        ["done", "expired", "feedback-old", "old", "proposed-old"]
    );
    assert_eq!(
        f.count("SELECT COUNT(*) FROM audit WHERE instr(payload,'archive_service_runs')>0")
            .await,
        1
    );
    let mut session = f.store.session().await.unwrap();
    let replay = session
        .cached::<Value, _>(&admin(), "service.prepare", "old", &1)
        .await;
    assert!(matches!(replay, Err(Error::Conflict(_))), "{replay:?}");
}

#[tokio::test]
async fn the_age_boundary_is_exact() {
    let f = fixture().await;
    let now_ms = f.now_ms / 1000 * 1000;
    let created = now_ms / 1000 - 30 * DAY;
    f.put("exact", &run_body("exact", created)).await;
    f.put("short", &run_body("short", created + 1)).await;
    assert_eq!(f.page_of(now_ms, 500).await.archived, 1);
    assert!(f.archived("exact").await);
    assert!(!f.archived("short").await);
    // A millisecond before the second is full is still short of it.
    assert_eq!(f.page_of(now_ms + 999, 500).await.archived, 0);
    assert_eq!(f.page_of(now_ms + 1000, 500).await.archived, 1);
}

#[tokio::test]
async fn pages_go_oldest_first_over_one_namespace_and_end() {
    let f = fixture().await;
    f.old_run("b", 40).await;
    f.old_run("c", 40).await;
    f.old_run("a", 35).await;
    f.put_in("other", "elsewhere", &run_body("elsewhere", f.days_ago(90)))
        .await;
    let first = f.page_of(f.now_ms, 1).await;
    assert_eq!((first.archived, first.more), (1, true));
    assert!(f.archived("b").await && !f.archived("c").await);
    let second = f.page_of(f.now_ms, 1).await;
    assert_eq!((second.archived, second.more), (1, true));
    assert!(f.archived("c").await && !f.archived("a").await);
    let third = f.page_of(f.now_ms, 1).await;
    assert_eq!((third.archived, third.more), (1, false));
    let before = f.everything().await;
    let again = f.page().await;
    assert_eq!((again.archived, again.more), (0, false));
    assert_eq!(f.everything().await, before);
    assert!(!f.archived("elsewhere").await);
}

#[tokio::test]
async fn a_page_holds_at_most_500_runs() {
    let f = fixture().await;
    f.old_run("run-0", 31).await;
    let created = f.days_ago(31);
    f.sql(format!(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<500)
         INSERT INTO objects(namespace,kind,id,owner,body)
           SELECT 'n','artifact','run-'||i,'agent',json_object('id','run-'||i,'owner','agent',
             'goal','g','snapshot_id','{SNAPSHOT}','improver_version','unavailable',
             'capabilities',json_array(),'status','prepared',
             'source','trusted_host_snapshot','created_at',{created}) FROM n;
         INSERT INTO dependencies SELECT 'n','artifact',id,'artifact','{SNAPSHOT}'
           FROM objects WHERE id LIKE 'run-%' AND id<>'run-0'"
    ))
    .await;
    let page = f.page_of(f.now_ms, usize::MAX).await;
    assert_eq!((page.archived, page.more), (500, true));
    assert_eq!(f.page().await.archived, 1);
}

#[tokio::test]
async fn refused_calls_write_nothing() {
    let f = fixture().await;
    f.old_run("old", 31).await;
    let before = f.everything().await;
    let mut session = f.store.session().await.unwrap();
    let denied = session
        .archive_service_runs(&host(), f.now_ms, 30, 500)
        .await;
    assert!(matches!(denied, Err(Error::Forbidden)), "{denied:?}");
    let denied = session.archived_service_run_places(&host()).await;
    assert!(matches!(denied, Err(Error::Forbidden)), "{denied:?}");
    for (days, page) in [(29, 500), (30, 0)] {
        let refused = session
            .archive_service_runs(&admin(), f.now_ms, days, page)
            .await;
        assert!(matches!(refused, Err(Error::Invalid(_))), "{refused:?}");
    }
    session.commit().await.unwrap();
    assert_eq!(f.everything().await, before);
}

#[tokio::test]
async fn a_page_that_fails_in_the_middle_leaves_nothing() {
    let f = fixture().await;
    f.old_run("first", 40).await;
    f.old_run("second", 31).await;
    f.sql(
        "CREATE TRIGGER stop BEFORE UPDATE ON objects WHEN old.id='second'
         BEGIN SELECT RAISE(ABORT,'stopped'); END"
            .into(),
    )
    .await;
    let before = f.everything().await;
    let mut session = f.store.session().await.unwrap();
    let failed = session
        .archive_service_runs(&admin(), f.now_ms, 30, 500)
        .await;
    assert!(failed.is_err(), "{failed:?}");
    // Even a caller that commits keeps nothing of the page.
    session.commit().await.unwrap();
    assert_eq!(f.everything().await, before);
}

#[tokio::test]
async fn archiving_frees_one_run_slot() {
    let f = fixture_with(CapacityLimits {
        runs: 2,
        ..CapacityLimits::default()
    })
    .await;
    f.old_run("old", 31).await;
    f.old_run("young", 1).await;
    let mut session = f.store.session().await.unwrap();
    assert_eq!(session.capacity_used(CapacityItem::Run).await.unwrap(), 2);
    let full = session.admit_capacity(&[(CapacityItem::Run, 1)]).await;
    assert!(full.is_err(), "{full:?}");
    drop(session);
    f.page().await;
    let mut session = f.store.session().await.unwrap();
    assert_eq!(session.capacity_used(CapacityItem::Run).await.unwrap(), 1);
    session
        .admit_capacity(&[(CapacityItem::Run, 1)])
        .await
        .unwrap();
    assert!(
        session
            .admit_capacity(&[(CapacityItem::Run, 2)])
            .await
            .is_err()
    );
}

/// Archived rows of other namespaces, as fixtures.
async fn preset_archived(f: &Fixture, count: u64) {
    f.sql(format!(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<{count})
         INSERT INTO objects(namespace,kind,id,owner,body)
           SELECT 'ns-'||(i%3),'artifact','arch-'||i,'agent',json_object(
             'schema_version','rsia.service_run_archive.v1','id','arch-'||i,'owner','agent',
             'snapshot_id','{SNAPSHOT}','created_at',1,'original_sha256','{}',
             'archived_at_ms',2000) FROM n",
        "a".repeat(64)
    ))
    .await;
}

#[tokio::test]
async fn the_last_place_of_the_instance_takes_one_run() {
    let f = fixture().await;
    preset_archived(&f, MAX_ARCHIVED_SERVICE_RUNS - 1).await;
    assert_eq!(f.places().await, 1);
    f.old_run("first", 40).await;
    f.old_run("second", 31).await;
    assert_eq!(
        f.page().await,
        ArchivedPage {
            archived: 1,
            remaining_capacity: 0,
            more: true,
        }
    );
    assert!(f.archived("first").await && !f.archived("second").await);
    assert_eq!(f.places().await, 0);
    let before = f.everything().await;
    let full = f.page().await;
    assert_eq!((full.archived, full.more), (0, true));
    assert_eq!(f.everything().await, before);
}

struct Bank {
    bank: String,
    epoch: String,
}

fn ingest(b: &Bank, ingest_id: &str, run: &str) -> IngestInput {
    let patch = "patch text of the round";
    IngestInput {
        bank_id: b.bank.clone(),
        bank_epoch_id: b.epoch.clone(),
        ingest_id: ingest_id.into(),
        run_id: run.into(),
        scope_id: "project".into(),
        role_tag: "coder".into(),
        payload_sha256: "a".repeat(64),
        actor_host: "host-1".into(),
        actor_host_class: "claude".into(),
        echo_spans_json: "[]".into(),
        echo_spans_truncated: false,
        redactions: BTreeMap::new(),
        gap_reasons: Vec::new(),
        candidates: vec![IngestCandidate {
            signal_sha256: "1".repeat(64),
            narrative_summary: "a summary".into(),
            own_details: None,
        }],
        code_round: Some(CodeRoundInput {
            step_key: "step".into(),
            pre_tree_sha: "pre".into(),
            post_tree_sha: "post".into(),
            worktree_side: "none".into(),
            worktree_state_sha256: None,
            patch: patch.into(),
            original_patch_sha256: hash(patch.as_bytes()),
            redacted_patch_sha256: None,
            exact_replayable: false,
            gap_reasons: Vec::new(),
        }),
    }
}

async fn ingested(f: &Fixture, input: &IngestInput) -> Result<bool, String> {
    let mut session = f.store.session().await.unwrap();
    let outcome = session
        .ingest_memory_trace(
            ExtractionPermit::test_only_bypass_kill_switch(),
            &host(),
            input,
        )
        .await;
    session.commit().await.unwrap();
    match outcome {
        Ok(response) => {
            assert_eq!(response.status, IngestStatus::Committed, "{response:?}");
            Ok(response.replayed)
        }
        Err(MemoryError::Refused(refusal)) => Err(refusal.code.into()),
        Err(MemoryError::Store(error)) => Err(error.to_string()),
    }
}

/// A record and a code round written from a run that is archived afterwards.
async fn written_then_archived(f: &Fixture, run: &str) -> Bank {
    let (bank, epoch) = f.bank().await;
    let b = Bank { bank, epoch };
    f.old_run(run, 31).await;
    assert_eq!(ingested(f, &ingest(&b, "first", run)).await, Ok(false));
    assert_eq!(f.page().await.archived, 1);
    b
}

const LIVE_TEXT: &str = "SELECT COUNT(*) FROM memory_records
     WHERE state<>'revoked' OR narrative_summary IS NOT NULL";
const PATCHES: &str = "SELECT COUNT(*) FROM code_rounds WHERE patch_blob IS NOT NULL";

#[tokio::test]
async fn an_archived_run_takes_no_new_ingest_but_replays_the_first() {
    let f = fixture().await;
    let b = written_then_archived(&f, "run1").await;
    let before = f.everything().await;
    let first = ingest(&b, "first", "run1");
    assert_eq!(ingested(&f, &first).await, Ok(true));
    let refused = |code: &str| Err(code.to_string());
    assert_eq!(
        ingested(&f, &ingest(&b, "second", "run1")).await,
        refused("run_archived")
    );
    // Cross-host caller against an archived run still gets 404 (not 410), zero writes.
    let mut other_host = ingest(&b, "second", "run1");
    other_host.actor_host_class = "codex".into();
    assert_eq!(
        ingested(&f, &other_host).await,
        Err(Error::NotFound.to_string())
    );
    let mut other_epoch = ingest(&b, "second", "run1");
    other_epoch.bank_epoch_id = "another".into();
    assert_eq!(ingested(&f, &other_epoch).await, refused("epoch_mismatch"));
    let mut other_payload = first.clone();
    other_payload.payload_sha256 = "b".repeat(64);
    assert_eq!(
        ingested(&f, &other_payload).await,
        refused("ingest_payload_mismatch")
    );
    assert_eq!(f.everything().await, before);
    // The archived run is refused before the state of the bank.
    let mut session = f.store.session().await.unwrap();
    let request = ArchiveBankRequest {
        request_key: "archive".into(),
        bank_id: b.bank.clone(),
    };
    session
        .archive_memory_bank(&admin(), &request)
        .await
        .unwrap();
    session.commit().await.unwrap();
    assert_eq!(
        ingested(&f, &ingest(&b, "second", "run1")).await,
        refused("run_archived")
    );
}

#[tokio::test]
async fn preflight_memory_ingest_on_archived_run_replays_first_and_refuses_new_with_run_archived() {
    let f = fixture().await;
    let b = written_then_archived(&f, "run1").await;
    let before = f.everything().await;
    let first = ingest(&b, "first", "run1");
    let make_req = |input: &IngestInput| IngestPreflightRequest {
        bank_id: input.bank_id.clone(),
        bank_epoch_id: input.bank_epoch_id.clone(),
        ingest_id: input.ingest_id.clone(),
        run_id: input.run_id.clone(),
        scope_id: input.scope_id.clone(),
        payload_sha256: input.payload_sha256.clone(),
        actor_host_class: input.actor_host_class.clone(),
    };

    // 1. Replay of an ingest committed before archival returns Replayed with replayed=true.
    match f
        .store
        .preflight_memory_ingest(&host(), &make_req(&first))
        .await
    {
        Ok(IngestPreflight::Replayed(resp)) => {
            assert!(resp.replayed);
            assert_eq!(resp.status, IngestStatus::Committed);
        }
        other => panic!("expected Replayed for pre-archive ingest, got {other:?}"),
    }

    // 2. New ingest on the archived run returns run_archived (410), not 404.
    let second = ingest(&b, "second", "run1");
    match f
        .store
        .preflight_memory_ingest(&host(), &make_req(&second))
        .await
    {
        Err(MemoryError::Refused(refusal)) => assert_eq!(refusal.code, "run_archived"),
        other => panic!("expected run_archived, got {other:?}"),
    }

    // 3. Cross-host caller against an archived run still returns 404 NotFound.
    let mut other_host = make_req(&second);
    other_host.actor_host_class = "codex".into();
    assert!(matches!(
        f.store.preflight_memory_ingest(&host(), &other_host).await,
        Err(MemoryError::Store(Error::NotFound))
    ));

    // 4. Stale bank_epoch_id returns epoch_mismatch.
    let mut other_epoch = make_req(&second);
    other_epoch.bank_epoch_id = "another".into();
    assert!(matches!(
        f.store.preflight_memory_ingest(&host(), &other_epoch).await,
        Err(MemoryError::Refused(ref r)) if r.code == "epoch_mismatch"
    ));

    // 5. Same ingest_id with mismatched payload digest returns ingest_payload_mismatch.
    let mut other_payload = make_req(&first);
    other_payload.payload_sha256 = "b".repeat(64);
    assert!(matches!(
        f.store
            .preflight_memory_ingest(&host(), &other_payload)
            .await,
        Err(MemoryError::Refused(ref r)) if r.code == "ingest_payload_mismatch"
    ));

    assert_eq!(f.everything().await, before);
}

#[tokio::test]
async fn revoking_an_archived_run_reaches_what_it_wrote() {
    let f = fixture().await;
    written_then_archived(&f, "run1").await;
    assert_eq!((f.count(LIVE_TEXT).await, f.count(PATCHES).await), (1, 1));
    let archive = f.body("run1").await;
    let edges = f.edges().await;
    assert_eq!(
        revoke(&f.store, "artifact", "run1").await.unwrap(),
        CleanupState::Complete
    );
    assert_eq!((f.count(LIVE_TEXT).await, f.count(PATCHES).await), (0, 0));
    // Nothing was left to clear in the run itself.
    assert_eq!(f.body("run1").await, archive);
    assert_eq!(f.edges().await, edges);
}

/// An archived run below another source is preserved, its patches are not.
#[tokio::test]
async fn an_archived_run_below_a_revoked_record_loses_its_patches() {
    let f = fixture().await;
    let b = written_then_archived(&f, "run1").await;
    let record = f.strings("SELECT record_id FROM memory_records").await;
    f.old_run("run2", 31).await;
    f.sql(format!(
        "INSERT INTO dependencies VALUES('n','artifact','run2','memory_record','{}');
         INSERT INTO code_threads(thread_id,bank_id,run_id,step_key,scope_id,state,created_at_ms)
           SELECT 'thr_00000000000000000000000000000002',bank_id,'run2',step_key,scope_id,state,
             created_at_ms FROM code_threads",
        record[0]
    ))
    .await;
    f.sql(format!(
        "INSERT INTO code_rounds(thread_id,bank_id,round_seq,record_id,pre_tree_sha,post_tree_sha,
           original_patch_sha256,patch_blob,exact_replayable,gap_reasons_json,recorded_at_ms)
         SELECT 'thr_00000000000000000000000000000002','{}',round_seq,NULL,pre_tree_sha,
           post_tree_sha,original_patch_sha256,patch_blob,exact_replayable,gap_reasons_json,
           recorded_at_ms FROM code_rounds",
        b.bank
    ))
    .await;
    assert_eq!(f.page().await.archived, 1);
    assert_eq!(f.count(PATCHES).await, 2);
    let archive = f.body("run2").await;
    assert_eq!(
        revoke(&f.store, "memory_record", &record[0]).await.unwrap(),
        CleanupState::Complete
    );
    assert_eq!(f.body("run2").await, archive);
    assert_eq!(
        f.strings(
            "SELECT thread_id FROM code_rounds WHERE patch_blob IS NOT NULL
            AND thread_id='thr_00000000000000000000000000000002'"
        )
        .await,
        Vec::<String>::new()
    );
}

#[tokio::test]
async fn a_malformed_archive_below_a_revoked_record_keeps_patches_and_blocks_cleanup() {
    let f = fixture().await;
    let b = written_then_archived(&f, "run1").await;
    let record = f.strings("SELECT record_id FROM memory_records").await;
    f.old_run("run2", 31).await;
    f.sql(format!(
        "INSERT INTO dependencies VALUES('n','artifact','run2','memory_record','{}');
         INSERT INTO code_threads(thread_id,bank_id,run_id,step_key,scope_id,state,created_at_ms)
           SELECT 'thr_00000000000000000000000000000002',bank_id,'run2',step_key,scope_id,state,
             created_at_ms FROM code_threads",
        record[0]
    ))
    .await;
    f.sql(format!(
        "INSERT INTO code_rounds(thread_id,bank_id,round_seq,record_id,pre_tree_sha,post_tree_sha,
           original_patch_sha256,patch_blob,exact_replayable,gap_reasons_json,recorded_at_ms)
         SELECT 'thr_00000000000000000000000000000002','{}',round_seq,NULL,pre_tree_sha,
           post_tree_sha,original_patch_sha256,patch_blob,exact_replayable,gap_reasons_json,
           recorded_at_ms FROM code_rounds",
        b.bank
    ))
    .await;
    assert_eq!(f.page().await.archived, 1);
    let mut forged: Value = serde_json::from_str(&f.body("run2").await).unwrap();
    forged["extra"] = json!(1);
    f.sql(format!(
        "UPDATE objects SET body='{forged}' WHERE id='run2'"
    ))
    .await;
    assert_eq!(
        revoke(&f.store, "memory_record", &record[0]).await.unwrap(),
        CleanupState::Failed
    );
    assert_eq!(
        f.strings(
            "SELECT thread_id FROM code_rounds WHERE patch_blob IS NOT NULL
            AND thread_id='thr_00000000000000000000000000000002'"
        )
        .await,
        vec!["thr_00000000000000000000000000000002".to_string()]
    );
}

#[tokio::test]
async fn an_archive_with_mismatched_body_id_keeps_patches_and_blocks_cleanup() {
    let f = fixture().await;
    let b = written_then_archived(&f, "run1").await;
    let record = f.strings("SELECT record_id FROM memory_records").await;
    f.old_run("run2", 31).await;
    f.sql(format!(
        "INSERT INTO dependencies VALUES('n','artifact','run2','memory_record','{}');
         INSERT INTO code_threads(thread_id,bank_id,run_id,step_key,scope_id,state,created_at_ms)
           SELECT 'thr_00000000000000000000000000000002',bank_id,'run2',step_key,scope_id,state,
             created_at_ms FROM code_threads",
        record[0]
    ))
    .await;
    f.sql(format!(
        "INSERT INTO code_rounds(thread_id,bank_id,round_seq,record_id,pre_tree_sha,post_tree_sha,
           original_patch_sha256,patch_blob,exact_replayable,gap_reasons_json,recorded_at_ms)
         SELECT 'thr_00000000000000000000000000000002','{}',round_seq,NULL,pre_tree_sha,
           post_tree_sha,original_patch_sha256,patch_blob,exact_replayable,gap_reasons_json,
           recorded_at_ms FROM code_rounds",
        b.bank
    ))
    .await;
    assert_eq!(f.page().await.archived, 1);
    let mut forged: Value = serde_json::from_str(&f.body("run2").await).unwrap();
    forged["id"] = json!("other-run");
    // Bypass the SQLite CHECK(json_extract(body,'$.id') = id) to simulate a drifted row
    // whose JSON body is a valid archive record for a different id.
    f.sql(format!(
        "PRAGMA ignore_check_constraints = ON;
         UPDATE objects SET body='{forged}' WHERE id='run2';
         PRAGMA ignore_check_constraints = OFF;"
    ))
    .await;
    assert_eq!(
        revoke(&f.store, "memory_record", &record[0]).await.unwrap(),
        CleanupState::Failed
    );
    assert_eq!(
        f.strings(
            "SELECT thread_id FROM code_rounds WHERE patch_blob IS NOT NULL
            AND thread_id='thr_00000000000000000000000000000002'"
        )
        .await,
        vec!["thr_00000000000000000000000000000002".to_string()]
    );
}

#[tokio::test]
async fn an_archive_that_is_not_exact_is_not_a_source() {
    let f = fixture().await;
    f.old_run("run1", 31).await;
    f.page().await;
    let good: Value = serde_json::from_str(&f.body("run1").await).unwrap();
    for (key, value) in [
        ("goal", json!("x")),
        ("capabilities", json!([])),
        ("original_sha256", json!("ab")),
        ("original_sha256", json!("g".repeat(64))),
        ("original_sha256", json!("A".repeat(64))),
        ("schema_version", json!("rsia.service_run_archive.v2")),
    ] {
        let mut body = good.clone();
        body[key] = value;
        f.sql(format!("UPDATE objects SET body='{body}' WHERE id='run1'"))
            .await;
        let before = f.everything().await;
        let refused = revoke(&f.store, "artifact", "run1").await;
        assert!(
            matches!(refused, Err(Error::Invalid(_))),
            "{key}: {refused:?}"
        );
        assert_eq!(f.everything().await, before, "{key}");
    }
    // A 13-element JSON array matching ServiceRunArchive field order is never a valid object.
    let array_body = json!([
        "rsia.service_run_archive.v1",
        "run1",
        "agent",
        SNAPSHOT,
        f.days_ago(31),
        "a".repeat(64),
        f.now_ms,
        null,
        null,
        null,
        null,
        null,
        null
    ]);
    f.sql(format!(
        "PRAGMA ignore_check_constraints = ON;
         UPDATE objects SET body='{array_body}' WHERE id='run1';
         PRAGMA ignore_check_constraints = OFF;"
    ))
    .await;
    let before = f.everything().await;
    let refused = revoke(&f.store, "artifact", "run1").await;
    assert!(
        matches!(refused, Err(Error::Invalid(_))),
        "array body: {refused:?}"
    );
    assert_eq!(f.everything().await, before, "array body");
    // Without its edge the exact form is no source either.
    f.sql(format!(
        "UPDATE objects SET body='{good}' WHERE id='run1';
         DELETE FROM dependencies WHERE src_id='run1'"
    ))
    .await;
    let refused = revoke(&f.store, "artifact", "run1").await;
    assert!(matches!(refused, Err(Error::Invalid(_))), "{refused:?}");
}

/// A copy taken after the archive, with a later revocation of the run written
/// into it by the restore script, is scrubbed like the live database.
#[tokio::test]
async fn a_restored_copy_with_an_archived_run_is_usable() {
    let f = fixture().await;
    written_then_archived(&f, "run1").await;
    // A restore replays only into a namespace that has a watermark.
    let mut session = f.store.session().await.unwrap();
    session
        .bump_watermark(&admin(), &hash(b"first"))
        .await
        .unwrap();
    session.commit().await.unwrap();
    let copy = f.dir.path().join("copy.sqlite3");
    f.sql(format!("VACUUM INTO '{}'", copy.display())).await;
    let status = LifecycleStore::begin_revoke(
        &admin(),
        &f.store,
        TypedObjectRef {
            kind: "artifact".into(),
            id: "run1".into(),
        },
        "revoked",
        7,
    )
    .await
    .unwrap();
    let event = json!([{"namespace": "n", "source_kind": "artifact", "source_id": "run1",
        "reason": "revoked", "seq": status.watermark_seq, "digest": status.watermark_digest,
        "created_at": 7}]);
    let code = "import importlib.util,json,sys
spec=importlib.util.spec_from_file_location('restore_backup',sys.argv[1])
module=importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
module.replay_delta(sys.argv[2],json.loads(sys.argv[3]))";
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../scripts/restore_backup.py"
    );
    let output = std::process::Command::new("python3")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .args(["-c", code, script])
        .arg(&copy)
        .arg(event.to_string())
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");

    assert!(Store::open(&copy).await.is_err());
    let restored = Store::open_for_restore_scrub(&copy).await.unwrap();
    let report = evo_storage::memory::scrub::restore_scrub(&restored)
        .await
        .unwrap();
    assert_eq!(report.cleanup_jobs_run, 1);
    restored.close().await;
    Store::open(&copy).await.unwrap().close().await;
    let mut connection = connect(&copy).await;
    for (sql, left) in [(LIVE_TEXT, 0i64), (PATCHES, 0)] {
        let count: i64 = sqlx::query_scalar(sql)
            .fetch_one(&mut connection)
            .await
            .unwrap();
        assert_eq!(count, left);
    }
}

/// The store's own backup holds the archived run as the live database does.
#[tokio::test]
async fn a_backup_holds_the_archived_run() {
    let f = fixture().await;
    f.old_run("run1", 31).await;
    f.page().await;
    let mut session = f.store.session().await.unwrap();
    session
        .bump_watermark(&admin(), &hash(b"first"))
        .await
        .unwrap();
    session.commit().await.unwrap();
    f.store
        .backup(
            &admin(),
            evo_storage::lifecycle::BackupName::parse("copy").unwrap(),
        )
        .unwrap()
        .complete()
        .await
        .unwrap();
    let mut connection = connect(&f.dir.path().join("backups/copy/rsia.sqlite3")).await;
    let body: String = sqlx::query_scalar("SELECT body FROM objects WHERE id='run1'")
        .fetch_one(&mut connection)
        .await
        .unwrap();
    assert_eq!(body, f.body("run1").await);
}

#[tokio::test]
async fn an_archived_run_is_a_protected_fact_of_a_restore() {
    let f = fixture().await;
    f.old_run("run1", 31).await;
    let mut session = f.store.session().await.unwrap();
    session
        .bump_watermark(&admin(), &hash(b"first"))
        .await
        .unwrap();
    session.commit().await.unwrap();
    let key = ("n".to_owned(), "artifact".to_owned(), "run1".to_owned());
    let facts = evo_storage::lifecycle::read_control_plane_facts(&f.path)
        .await
        .unwrap();
    assert!(!facts.protected_objects.contains_key(&key));
    f.page().await;
    let facts = evo_storage::lifecycle::read_control_plane_facts(&f.path)
        .await
        .unwrap();
    assert!(facts.protected_objects.contains_key(&key));
}

#[tokio::test]
async fn archiving_preserves_all_six_optional_fields_verbatim() {
    let f = fixture().await;
    let eval_arm = "e".repeat(64);
    let original = json!({
        "id": "run-six-fields",
        "owner": "agent",
        "goal": "goal-run-six-fields-marker",
        "snapshot_id": SNAPSHOT,
        "improver_version": "unavailable",
        "capabilities": ["fs_read"],
        "status": "prepared",
        "source": "trusted_host_snapshot",
        "created_at": f.days_ago(35),
        "host_class": "host-class",
        "ingress": "mcp_bridge",
        "host_registration": "registered",
        "session_id": "session-six-fields",
        "host_model": "model-alpha-1",
        "eval_arm_sha256": eval_arm,
    });
    f.put("run-six-fields", &original).await;

    let page = f.page().await;
    assert_eq!(page.archived, 1);

    let archived: Value = serde_json::from_str(&f.body("run-six-fields").await).unwrap();
    let parsed: ServiceRunArchive = serde_json::from_value(archived.clone()).unwrap();
    assert_eq!(parsed.id, "run-six-fields");

    for removed in [
        "goal",
        "capabilities",
        "improver_version",
        "status",
        "source",
    ] {
        assert!(
            archived.get(removed).is_none(),
            "field {removed} must be removed on archive: {archived}"
        );
    }
    for key in [
        "host_class",
        "ingress",
        "host_registration",
        "session_id",
        "host_model",
        "eval_arm_sha256",
    ] {
        assert_eq!(
            archived.get(key),
            original.get(key),
            "optional field {key} must equal original value verbatim: {archived}"
        );
    }
}

#[tokio::test]
async fn archiving_omits_all_six_optional_keys_when_absent() {
    let f = fixture().await;
    let minimal = json!({
        "id": "run-no-optional",
        "owner": "agent",
        "goal": "goal-run-no-optional-marker",
        "snapshot_id": SNAPSHOT,
        "improver_version": "unavailable",
        "capabilities": ["fs_read"],
        "status": "prepared",
        "source": "trusted_host_snapshot",
        "created_at": f.days_ago(35),
    });
    f.put("run-no-optional", &minimal).await;

    let page = f.page().await;
    assert_eq!(page.archived, 1);

    let archived: Value = serde_json::from_str(&f.body("run-no-optional").await).unwrap();
    let parsed: ServiceRunArchive = serde_json::from_value(archived.clone()).unwrap();
    assert!(parsed.host_class.is_none());
    assert!(parsed.ingress.is_none());
    assert!(parsed.host_registration.is_none());
    assert!(parsed.session_id.is_none());
    assert!(parsed.host_model.is_none());
    assert!(parsed.eval_arm_sha256.is_none());

    let obj = archived.as_object().unwrap();
    assert_eq!(
        obj.len(),
        7,
        "expected only the 7 required keys: {archived}"
    );
    for key in [
        "host_class",
        "ingress",
        "host_registration",
        "session_id",
        "host_model",
        "eval_arm_sha256",
    ] {
        assert!(
            !obj.contains_key(key),
            "absent optional key {key} must not appear in archived body: {archived}"
        );
    }
}

#[tokio::test]
async fn tombstoned_run_is_not_archived() {
    let f = fixture().await;
    f.old_run("tombstoned-run", 35).await;
    let before = f.body("tombstoned-run").await;
    let tombstone = json!({
        "schema_version": "rsia.revoke_tombstone.v1",
        "id": "tombstoned-run",
        "source_kind": "artifact",
        "watermark_seq": 1,
        "watermark_digest": "a".repeat(64),
        "reason": "operator revoked run",
        "created_at": f.days_ago(1),
    });
    f.sql(format!(
        "INSERT INTO objects(namespace,kind,id,owner,body) VALUES('n','tombstone','tombstoned-run','admin','{tombstone}')"
    ))
    .await;

    let page = f.page().await;
    assert_eq!(page.archived, 0);
    assert!(!f.archived("tombstoned-run").await);
    assert_eq!(f.body("tombstoned-run").await, before);
}

#[tokio::test]
async fn run_inside_another_revoked_source_cleanup_closure_is_archived() {
    let f = fixture().await;
    let b = written_then_archived(&f, "run1").await;
    let record = f.strings("SELECT record_id FROM memory_records").await;
    f.old_run("run-downstream", 35).await;
    f.sql(format!(
        "INSERT INTO dependencies VALUES('n','artifact','run-downstream','memory_record','{}');
         INSERT INTO code_threads(thread_id,bank_id,run_id,step_key,scope_id,state,created_at_ms)
           SELECT 'thr_00000000000000000000000000000009',bank_id,'run-downstream',step_key,scope_id,state,
             created_at_ms FROM code_threads;
         INSERT INTO code_rounds(thread_id,bank_id,round_seq,record_id,pre_tree_sha,post_tree_sha,
           original_patch_sha256,patch_blob,exact_replayable,gap_reasons_json,recorded_at_ms)
         SELECT 'thr_00000000000000000000000000000009','{}',round_seq,NULL,pre_tree_sha,
           post_tree_sha,original_patch_sha256,patch_blob,exact_replayable,gap_reasons_json,
           recorded_at_ms FROM code_rounds",
        record[0], b.bank
    ))
    .await;

    // Begin revocation of the upstream memory record without running cleanup steps yet,
    // so run-downstream sits inside another source's pending cleanup closure.
    let mut status = LifecycleStore::begin_revoke(
        &admin(),
        &f.store,
        TypedObjectRef {
            kind: "memory_record".into(),
            id: record[0].clone(),
        },
        "revoke upstream record",
        f.store.now().unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(status.state, CleanupState::Pending);

    // Archiving still archives run-downstream while preserving its dependency edge.
    let page = f.page().await;
    assert_eq!(page.archived, 1);
    assert!(f.archived("run-downstream").await);
    let archive_body = f.body("run-downstream").await;

    for _ in 0..40 {
        if matches!(status.state, CleanupState::Complete | CleanupState::Failed) {
            break;
        }
        let now = f.store.now().unwrap();
        status = LifecycleStore::cleanup_step(&admin(), &f.store, &status.job_id, 16, now)
            .await
            .unwrap();
    }
    assert_eq!(status.state, CleanupState::Complete);
    assert_eq!(f.body("run-downstream").await, archive_body);
    assert_eq!(
        f.strings(
            "SELECT thread_id FROM code_rounds WHERE patch_blob IS NOT NULL
             AND thread_id='thr_00000000000000000000000000000009'"
        )
        .await,
        Vec::<String>::new()
    );
}

/// Bounded `(created_at, id)` keyset continuation must advance past > 500
/// older skipped/malformed rows and archive > 500 valid runs across multiple
/// pages, including `created_at` ties spanning a 500-row boundary
/// (`plan2:A1-17`, `plan2:D-84`).
#[tokio::test]
async fn archive_service_runs_from_paginates_by_created_at_and_id_past_500_with_skipped_noise() {
    let f = fixture().await;
    // Initialize namespace `n`'s level-0 revocation watermark through a normal Session write.
    let base_ts = f.days_ago(90);
    let tie_ts = f.days_ago(45);
    f.put("valid-0001", &run_body("valid-0001", tie_ts - 499))
        .await;
    let mut sql = String::from("BEGIN;\n");
    // 550 older malformed artifact rows (missing dependency edge + extra key) sitting
    // ahead of all valid runs in index order (`550 > MAX_ARCHIVE_PAGE`).
    for i in 1..=550 {
        let ts = base_ts + i;
        sql.push_str(&format!(
            "INSERT INTO objects(namespace,kind,id,owner,body) VALUES('n','artifact','noise-{i:04}','agent',\
             '{{\"id\":\"noise-{i:04}\",\"owner\":\"agent\",\"goal\":\"skip\",\"snapshot_id\":\"{SNAPSHOT}\",\
             \"improver_version\":\"unavailable\",\"capabilities\":[],\"status\":\"prepared\",\
             \"source\":\"trusted_host_snapshot\",\"created_at\":{ts},\"extra_noise\":true}}');\n"
        ));
    }
    // 1,204 more valid eligible old service runs (1,205 total), with a 25-run `created_at` tie
    // spanning positions 490..514 across the first 500-row page boundary.
    for i in 2..=1205 {
        let ts = if (490..=514).contains(&i) {
            tie_ts
        } else if i < 490 {
            tie_ts - (500 - i)
        } else {
            tie_ts + (i - 514)
        };
        let id = format!("valid-{i:04}");
        let body = run_body(&id, ts).to_string();
        sql.push_str(&format!(
            "INSERT INTO objects(namespace,kind,id,owner,body) VALUES('n','artifact','{id}','agent','{body}');\n\
             INSERT INTO dependencies(namespace,src_kind,src_id,dst_kind,dst_id) VALUES('n','artifact','{id}','artifact','{SNAPSHOT}');\n"
        ));
    }
    sql.push_str("COMMIT;\n");
    f.sql(sql).await;

    let mut cursor: Option<(i64, String)> = None;
    let mut page_counts = Vec::new();
    let mut total_archived = 0u64;
    for _ in 0..10 {
        let mut session = f.store.session().await.unwrap();
        let (page, next) = session
            .archive_service_runs_from(&admin(), f.now_ms, 30, 500, cursor.as_ref())
            .await
            .unwrap();
        session.commit().await.unwrap();
        page_counts.push(page.archived);
        total_archived += page.archived;
        cursor = next;
        if !page.more {
            break;
        }
    }

    assert_eq!(total_archived, 1_205, "pages={page_counts:?}");
    assert_eq!(page_counts, vec![500, 500, 205]);
    assert_eq!(
        f.count(
            "SELECT COUNT(*) FROM objects WHERE namespace='n' AND kind='artifact' \
             AND json_extract(body,'$.schema_version')='rsia.service_run_archive.v1'"
        )
        .await,
        1_205
    );
    assert_eq!(
        f.count(
            "SELECT COUNT(*) FROM objects WHERE namespace='n' AND kind='artifact' \
             AND id LIKE 'noise-%' AND json_extract(body,'$.schema_version') IS NULL"
        )
        .await,
        550
    );
}

/// The cost of the instance count at the bound. Release build:
/// `cargo test --release -p evo-storage --test service_run_archive -- --ignored --nocapture`.
#[tokio::test]
#[ignore = "measurement"]
async fn the_count_at_the_instance_bound_takes() {
    let f = fixture().await;
    preset_archived(&f, MAX_ARCHIVED_SERVICE_RUNS).await;
    let mut session = f.store.session().await.unwrap();
    let mut times = Vec::new();
    for _ in 0..101 {
        let start = std::time::Instant::now();
        assert_eq!(
            session.archived_service_run_places(&admin()).await.unwrap(),
            0
        );
        times.push(start.elapsed());
    }
    times.sort();
    println!("median {:?}, max {:?}", times[50], times[100]);
}
