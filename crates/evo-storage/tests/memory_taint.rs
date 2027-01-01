//! The influence walk of `memory.taint.trace` (plan2:A2-08, plan2:RV-71).
use evo_core::extraction_permit::ExtractionPermit;
use evo_core::{Context, Error, Role, hash};
use evo_storage::Store;
use evo_storage::memory::banks::{ConfigureBankRequest, CreateBankRequest, DataUse, InstanceKind};
use evo_storage::memory::error::MemoryError;
use evo_storage::memory::ingest::{IngestCandidate, IngestInput, IngestResponse};
use evo_storage::memory::taint::{
    TaintItem, TaintKind, TaintLimits, TaintPage, TaintRole, TaintSource, TaintSourceKind,
};
use evo_storage::sqlx::{self, Connection, SqliteConnection};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

struct Fixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    store: Store,
    bank: String,
    epoch: String,
}

fn admin(namespace: &str) -> Context {
    Context::new(namespace, "admin", Role::Admin).unwrap()
}

async fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rsia.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let mut session = store.session().await.unwrap();
    let bank = session
        .create_memory_bank(
            &admin("n"),
            InstanceKind::PersistentDev,
            &CreateBankRequest {
                request_key: "create".into(),
                repo_id: "repo".into(),
                bank_label: "main".into(),
                data_use: DataUse::Development,
            },
        )
        .await
        .unwrap();
    session
        .configure_memory_bank(
            &admin("n"),
            &ConfigureBankRequest {
                request_key: "on".into(),
                bank_id: bank.bank_id.clone(),
                allow_host_scope_promotion: None,
                extraction_enabled: Some(true),
            },
        )
        .await
        .unwrap();
    session.commit().await.unwrap();
    let f = Fixture {
        _dir: dir,
        path,
        store,
        bank: bank.bank_id,
        epoch: bank.bank_epoch_id,
    };
    // A service run, so that the run the records come from can be revoked too.
    put(
        &f,
        "artifact",
        "run1",
        &json!({"id": "run1", "owner": "agent", "goal": "g", "snapshot_id": "snapshot",
            "improver_version": "unavailable", "capabilities": [], "status": "prepared",
            "source": "trusted_host_snapshot", "created_at": 1,
            "host_class": "claude", "ingress": "http"}),
    )
    .await;
    edge(&f, ("artifact", "run1"), ("artifact", "snapshot")).await;
    f
}

async fn put(f: &Fixture, kind: &str, id: &str, body: &Value) {
    let mut session = f.store.session().await.unwrap();
    session
        .put(&admin("n"), kind, id, "admin", body)
        .await
        .unwrap();
    session.commit().await.unwrap();
}

async fn edge(f: &Fixture, src: (&str, &str), dst: (&str, &str)) {
    let mut session = f.store.session().await.unwrap();
    session
        .put_edge(&admin("n"), src.0, src.1, dst.0, dst.1)
        .await
        .unwrap();
    session.commit().await.unwrap();
}

fn input(f: &Fixture, ingest_id: &str, summary: &str) -> IngestInput {
    IngestInput {
        bank_id: f.bank.clone(),
        bank_epoch_id: f.epoch.clone(),
        ingest_id: ingest_id.into(),
        run_id: "run1".into(),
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
            signal_sha256: hash(b"signal"),
            narrative_summary: summary.into(),
            own_details: Some(format!("details of {summary}")),
        }],
        code_round: None,
    }
}

async fn ingest(f: &Fixture, input: &IngestInput) -> Result<IngestResponse, MemoryError> {
    let host = Context::new("n", "host-1", Role::Host).unwrap();
    let mut session = f.store.session().await.unwrap();
    let out = session
        .ingest_memory_trace(
            ExtractionPermit::test_only_bypass_kill_switch(),
            &host,
            input,
        )
        .await;
    session.commit().await.unwrap();
    out
}

async fn connect(f: &Fixture) -> SqliteConnection {
    SqliteConnection::connect(&format!("sqlite://{}", f.path.display()))
        .await
        .unwrap()
}

/// Every table's row count.
async fn counts(f: &Fixture) -> Vec<String> {
    let mut connection = connect(f).await;
    let tables: Vec<String> =
        sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
            .fetch_all(&mut connection)
            .await
            .unwrap();
    let mut out = Vec::new();
    for table in tables {
        let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT COUNT(*) FROM \"{table}\""
        )))
        .fetch_one(&mut connection)
        .await
        .unwrap();
        out.push(format!("{table}:{count}"));
    }
    out
}

async fn record(f: &Fixture, ingest_id: &str, signal: &str, summary: &str) -> String {
    let mut input = input(f, ingest_id, summary);
    input.candidates[0].signal_sha256 = hash(signal.as_bytes());
    ingest(f, &input).await.unwrap().records[0]
        .record_id
        .clone()
}

async fn sql(f: &Fixture, statement: String) {
    let mut connection = connect(f).await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(statement))
        .execute(&mut connection)
        .await
        .unwrap();
}

async fn service_run(f: &Fixture, id: &str) {
    put(
        f,
        "artifact",
        id,
        &json!({"id": id, "owner": "agent", "goal": "g", "snapshot_id": "snapshot",
            "improver_version": "unavailable", "capabilities": [], "status": "prepared",
            "source": "trusted_host_snapshot", "created_at": 1,
            "host_class": "claude", "ingress": "http"}),
    )
    .await;
    edge(f, ("artifact", id), ("artifact", "snapshot")).await;
}

fn rec(n: u32) -> String {
    format!("rec_{n:032x}")
}

/// A record written past the store: `promoted_from` of another, or a human one.
async fn row(f: &Fixture, id: &str, state: &str, promoted_from: Option<&str>, seq: u32) {
    let ended = if state == "active" {
        "NULL".into()
    } else {
        (seq + 1).to_string()
    };
    let (origin, promoted) = match promoted_from {
        Some(from) => ("extracted", format!("'{from}'")),
        None => ("human", "NULL".into()),
    };
    sql(
        f,
        format!(
            "INSERT INTO memory_records(record_id,bank_id,lineage_id,signal_sha256,scope_id,kind,origin,state,narrative_summary,content_sha256,promoted_from,commit_seq,ended_seq,created_at_ms)
             VALUES('{id}','{}','lin_{id}','{}','project','working_fact','{origin}','{state}','secret text','{}',{promoted},{seq},{ended},1)",
            f.bank,
            "b".repeat(64),
            "c".repeat(64),
        ),
    )
    .await;
}

async fn receipt(f: &Fixture, id: &str, run: &str, snapshot: Option<&str>, items: &[(&str, &str)]) {
    let snapshot = snapshot.map_or("NULL".into(), |s| format!("'{s}'"));
    let delivered = items
        .iter()
        .filter(|(role, _)| *role == "delivered")
        .count();
    let context = if delivered == 0 { "NULL" } else { "'x'" };
    sql(
        f,
        format!(
            "INSERT INTO memory_recall_receipts(receipt_id,bank_id,bank_epoch_id,snapshot_id,actor,actor_host_class,request_key,request_payload_sha256,run_id,read_watermark_seq,ns_revoke_seq,ns_revoke_digest,memory_context_sha256,policy_digest,offered_count,delivered_count,recorded_at_ms)
             VALUES('{id}','{}','{}',{snapshot},'agent','claude','{id}','{}','{run}',1,0,'d',{context},'p',{},{delivered},1)",
            f.bank,
            f.epoch,
            "a".repeat(64),
            items.len(),
        ),
    )
    .await;
    for (rank, (role, record)) in items.iter().enumerate() {
        sql(
            f,
            format!(
                "INSERT INTO memory_recall_receipt_items(receipt_id,bank_id,role,rank,record_id) VALUES('{id}','{}','{role}',{},'{record}')",
                f.bank,
                rank + 1
            ),
        )
        .await;
    }
}

struct Graph {
    f: Fixture,
    r1: String,
    r2: String,
    r3: String,
}

/// run1 wrote r1, its version r2 and the unrelated r3; r2 was promoted (to an
/// archived record) and has another derivation; receipts offered r1 to the
/// archived run3 and delivered r2 to run2, which wrote r4.
async fn graph() -> Graph {
    let f = fixture().await;
    let r1 = record(&f, "i1", "s1", "first").await;
    let r2 = record(&f, "i2", "s1", "second").await;
    let r3 = record(&f, "i3", "s3", "third").await;
    row(&f, &rec(1), "archived", Some(&r2), 100).await;
    edge(&f, ("memory_record", &rec(1)), ("memory_record", &r2)).await;
    row(&f, &rec(2), "active", None, 102).await;
    edge(&f, ("memory_record", &rec(2)), ("memory_record", &r2)).await;
    service_run(&f, "run2").await;
    row(&f, &rec(4), "active", None, 104).await;
    edge(&f, ("memory_record", &rec(4)), ("artifact", "run2")).await;
    sql(
        &f,
        format!(
            "INSERT INTO objects(namespace,kind,id,owner,body) VALUES('n','artifact','run3','admin','{}')",
            json!({"schema_version": "rsia.service_run_archive.v1", "id": "run3"})
        ),
    )
    .await;
    sql(
        &f,
        format!(
            "INSERT INTO memory_snapshots(snapshot_id,bank_id,bank_epoch_id,freeze_request_id,allowed_scopes_json,read_watermark_seq,ns_revoke_seq,ns_revoke_digest,index_version,initial_lease_secs,request_digest,first_response_digest,created_at_ms,expires_at_ms)
             VALUES('snap1','{}','{}','fr','[\"project\"]',1,0,'d','v1',60,'{}','{}',1,2)",
            f.bank,
            f.epoch,
            "e".repeat(64),
            "f".repeat(64),
        ),
    )
    .await;
    receipt(
        &f,
        "rc1",
        "run2",
        Some("snap1"),
        &[("offered", &r2), ("delivered", &r2)],
    )
    .await;
    receipt(&f, "rc2", "run3", None, &[("offered", &r1)]).await;
    Graph { f, r1, r2, r3 }
}

fn source(kind: TaintSourceKind, id: &str) -> TaintSource {
    TaintSource {
        kind,
        id: id.into(),
    }
}

async fn trace(
    f: &Fixture,
    source: &TaintSource,
    cursor: Option<&str>,
    limits: TaintLimits,
) -> Result<TaintPage, Error> {
    f.store
        .trace_memory_taint(&admin("n"), &f.bank, source, cursor, limits)
        .await
}

async fn full(f: &Fixture, source: &TaintSource) -> Vec<TaintItem> {
    let page = trace(f, source, None, TaintLimits::default())
        .await
        .unwrap();
    assert!(!page.truncated && page.next_cursor.is_none());
    page.items
}

/// `kind id role state` of each item, in order.
fn lines(items: &[TaintItem]) -> Vec<(TaintKind, &str, TaintRole, Option<&str>)> {
    items
        .iter()
        .map(|i| (i.kind, i.id.as_str(), i.role, i.state.as_deref()))
        .collect()
}

#[tokio::test]
async fn the_closure_follows_six_edges_and_lists_eight_roles() {
    use TaintKind::{Receipt, Record, Run, Snapshot};
    use TaintRole as R;
    let g = graph().await;
    let before = counts(&g.f).await;
    let items = full(&g.f, &source(TaintSourceKind::Record, &g.r1)).await;
    let (p, d, late) = (rec(1), rec(2), rec(4));
    assert_eq!(
        lines(&items),
        [
            (Record, g.r1.as_str(), R::Root, Some("superseded")),
            (Record, g.r2.as_str(), R::Version, Some("active")),
            (Receipt, "rc2", R::Offered, None),
            (Run, "run3", R::ReceiptRun, Some("archived")),
            (Record, p.as_str(), R::Promotion, Some("archived")),
            (Record, d.as_str(), R::Derived, Some("active")),
            (Receipt, "rc1", R::Delivered, None),
            (Run, "run2", R::ReceiptRun, Some("live")),
            (Snapshot, "snap1", R::ReceiptSnapshot, Some("expired")),
            (Record, late.as_str(), R::Derived, Some("active")),
        ]
    );
    let digests: Vec<bool> = items.iter().map(|i| i.digest.is_some()).collect();
    assert_eq!(
        digests,
        [
            true, true, false, false, true, true, false, false, true, true
        ]
    );
    assert_eq!(items[8].digest.as_deref(), Some("e".repeat(64).as_str()));
    for item in &items {
        let value = serde_json::to_value(item).unwrap();
        let keys: BTreeSet<&str> = value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            BTreeSet::from(["digest", "id", "kind", "role", "state"])
        );
        assert!(!value.to_string().contains("secret text"));
    }
    assert_eq!(before, counts(&g.f).await);
}

#[tokio::test]
async fn a_run_and_an_ingest_expand_to_what_they_wrote() {
    let g = graph().await;
    let run = full(&g.f, &source(TaintSourceKind::Run, "run1")).await;
    assert_eq!(
        (run[0].kind, run[0].role, run[0].state.as_deref()),
        (TaintKind::Run, TaintRole::Root, Some("live"))
    );
    let ids: BTreeSet<&str> = run.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(ids.len(), run.len(), "every node once");
    assert!(ids.contains(g.r3.as_str()) && ids.contains("rc1") && ids.contains("run3"));

    let ingested = full(&g.f, &source(TaintSourceKind::Ingest, "i3")).await;
    assert_eq!(
        lines(&ingested),
        [
            (TaintKind::Ingest, "i3", TaintRole::Root, Some("committed")),
            (
                TaintKind::Record,
                g.r3.as_str(),
                TaintRole::Root,
                Some("active")
            ),
        ]
    );
    assert_eq!(ingested[0].digest.as_deref(), Some("a".repeat(64).as_str()));

    let archived = full(&g.f, &source(TaintSourceKind::Run, "run3")).await;
    assert_eq!(
        lines(&archived),
        [(TaintKind::Run, "run3", TaintRole::Root, Some("archived"))]
    );
}

#[tokio::test]
async fn a_deleted_snapshot_and_a_tombstoned_run_stay_traceable() {
    let g = graph().await;
    sql(&g.f, "DELETE FROM memory_snapshots".into()).await;
    let items = full(&g.f, &source(TaintSourceKind::Record, &g.r2)).await;
    assert!(items.iter().all(|i| i.kind != TaintKind::Snapshot));

    sql(
        &g.f,
        "DELETE FROM objects WHERE kind='artifact' AND id='run2';
         INSERT INTO objects(namespace,kind,id,owner,body) VALUES('n','tombstone','run2','admin','{\"id\":\"run2\"}')"
            .into(),
    )
    .await;
    let items = full(&g.f, &source(TaintSourceKind::Record, &g.r2)).await;
    let run = items.iter().find(|i| i.id == "run2").unwrap();
    assert_eq!(run.state.as_deref(), Some("redacted"));
    assert!(items.iter().any(|i| i.id == rec(4)), "still walked");
}

#[tokio::test]
async fn other_namespaces_banks_and_roles_see_nothing() {
    let g = graph().await;
    let r1 = source(TaintSourceKind::Record, &g.r1);
    let limits = TaintLimits::default();
    let other = admin("m");
    let refused =
        g.f.store
            .trace_memory_taint(&other, &g.f.bank, &r1, None, limits)
            .await;
    assert!(matches!(refused, Err(Error::NotFound)), "{refused:?}");
    let agent = Context::new("n", "agent", Role::Agent).unwrap();
    let refused =
        g.f.store
            .trace_memory_taint(&agent, &g.f.bank, &r1, None, limits)
            .await;
    assert!(matches!(refused, Err(Error::Forbidden)), "{refused:?}");
    for missing in [
        source(TaintSourceKind::Record, &rec(9)),
        source(TaintSourceKind::Run, "nowhere"),
        source(TaintSourceKind::Ingest, "nothing"),
    ] {
        let refused = trace(&g.f, &missing, None, limits).await;
        assert!(matches!(refused, Err(Error::NotFound)), "{refused:?}");
    }
    let refused =
        g.f.store
            .trace_memory_taint(&admin("n"), "bank_absent", &r1, None, limits)
            .await;
    assert!(matches!(refused, Err(Error::NotFound)), "{refused:?}");

    // A record of another namespace named by an edge of this one.
    sql(
        &g.f,
        format!(
            "INSERT INTO memory_banks(bank_id,namespace,repo_id,bank_label,data_use,bank_epoch_id,created_at_ms,updated_at_ms) VALUES('foreign','m','r','l','development','e',1,1);
             INSERT INTO memory_records(record_id,bank_id,lineage_id,signal_sha256,scope_id,kind,origin,state,narrative_summary,content_sha256,commit_seq,created_at_ms)
             VALUES('{0}','foreign','l','{1}','project','working_fact','human','active','t','{1}',1,1);
             INSERT INTO dependencies VALUES('n','memory_record','{0}','memory_record','{2}')",
            rec(7),
            "b".repeat(64),
            g.r1
        ),
    )
    .await;
    let refused = trace(&g.f, &r1, None, limits).await;
    assert!(matches!(refused, Err(Error::Conflict(_))), "{refused:?}");
}

#[tokio::test]
async fn a_broken_edge_refuses_the_whole_report() {
    let cases = [
        "INSERT INTO dependencies VALUES('n','memory_record','rec_000000000000000000000000000000ff','memory_record','R1')",
        "INSERT INTO dependencies VALUES('n','artifact','gone','memory_record','R1')",
        "INSERT INTO dependencies VALUES('n','run','gone','memory_record','R1')",
        "DELETE FROM objects WHERE kind='artifact' AND id='run3'",
        "UPDATE objects SET body='{\"id\":\"run3\"}' WHERE id='run3'",
        "DELETE FROM dependencies WHERE src_id='run2' AND dst_id='snapshot'",
    ];
    for case in cases {
        let g = graph().await;
        let r1 = source(TaintSourceKind::Record, &g.r1);
        assert!(trace(&g.f, &r1, None, TaintLimits::default()).await.is_ok());
        sql(&g.f, case.replace("R1", &g.r1)).await;
        let refused = trace(&g.f, &r1, None, TaintLimits::default()).await;
        assert!(
            matches!(refused, Err(Error::Conflict(_))),
            "{case}: {refused:?}"
        );
    }
}

#[tokio::test]
async fn pages_join_to_the_whole_report_and_a_cursor_is_bound() {
    let g = graph().await;
    let r1 = source(TaintSourceKind::Record, &g.r1);
    let all = full(&g.f, &r1).await;
    let three = TaintLimits {
        page_items: 3,
        ..TaintLimits::default()
    };
    let mut joined = Vec::new();
    let mut cursors: Vec<String> = Vec::new();
    loop {
        let cursor = cursors.last().map(String::as_str);
        let page = trace(&g.f, &r1, cursor, three).await.unwrap();
        assert!(page.items.len() <= 3);
        assert_eq!(page.truncated, page.next_cursor.is_some());
        joined.extend(page.items);
        let Some(next) = page.next_cursor else { break };
        cursors.push(next);
    }
    assert_eq!(joined, all);
    assert_eq!(cursors.len(), 3);

    // The byte limit cuts a page as the item limit does.
    let one = serde_json::to_vec(&all[0]).unwrap().len() + 1;
    let narrow = TaintLimits {
        page_bytes: one,
        ..TaintLimits::default()
    };
    let page = trace(&g.f, &r1, None, narrow).await.unwrap();
    assert_eq!((page.items.len(), page.truncated), (1, true));
    let narrow = TaintLimits {
        page_bytes: one - 1,
        ..TaintLimits::default()
    };
    assert!(matches!(
        trace(&g.f, &r1, None, narrow).await,
        Err(Error::Conflict(_))
    ));

    let first = &cursors[0];
    let bad_offset = first.replacen("t1.3.", "t1.03.", 1);
    let other_source = source(TaintSourceKind::Record, &g.r2);
    for (source, cursor) in [
        (&r1, "garbage"),
        (&r1, bad_offset.as_str()),
        (&other_source, first.as_str()),
    ] {
        let refused = trace(&g.f, source, Some(cursor), three).await;
        assert!(
            matches!(refused, Err(Error::Invalid(_))),
            "{cursor}: {refused:?}"
        );
    }
    // The served items changed: continuing would skip or repeat.
    sql(
        &g.f,
        "DELETE FROM memory_recall_receipt_items WHERE receipt_id='rc2'".into(),
    )
    .await;
    let refused = trace(&g.f, &r1, Some(&cursors[1]), three).await;
    assert!(matches!(refused, Err(Error::Conflict(_))), "{refused:?}");
}

#[tokio::test]
async fn the_walk_has_a_node_limit() {
    let g = graph().await;
    let r1 = source(TaintSourceKind::Record, &g.r1);
    let items = full(&g.f, &r1).await.len();
    let exact = TaintLimits {
        walk_nodes: items,
        ..TaintLimits::default()
    };
    assert_eq!(
        trace(&g.f, &r1, None, exact).await.unwrap().items.len(),
        items
    );
    let short = TaintLimits {
        walk_nodes: items - 1,
        ..TaintLimits::default()
    };
    assert!(matches!(
        trace(&g.f, &r1, None, short).await,
        Err(Error::Conflict(_))
    ));
}

#[tokio::test]
async fn more_than_ten_thousand_items_truncate_and_continue() {
    let f = fixture().await;
    let r1 = record(&f, "i1", "s1", "first").await;
    let r2 = record(&f, "i2", "s2", "second").await;
    // Two roots of one ingest would do the same; the union is what is cut.
    sql(
        &f,
        format!(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<10000)
             INSERT INTO memory_records(record_id,bank_id,lineage_id,signal_sha256,scope_id,kind,origin,state,narrative_summary,content_sha256,commit_seq,created_at_ms)
             SELECT printf('rec_%032x',i),'{0}','lin_'||i,'{1}','project','working_fact','human','active','t','{1}',1000+i,1 FROM n;
             INSERT INTO dependencies SELECT 'n','memory_record',record_id,'artifact','run1' FROM memory_records WHERE origin='human';",
            f.bank,
            "b".repeat(64),
        ),
    )
    .await;
    let run = source(TaintSourceKind::Run, "run1");
    let first = trace(&f, &run, None, TaintLimits::default()).await.unwrap();
    assert_eq!((first.items.len(), first.truncated), (10_000, true));
    let cursor = first.next_cursor.unwrap();
    let second = trace(&f, &run, Some(&cursor), TaintLimits::default())
        .await
        .unwrap();
    assert_eq!((second.items.len(), second.truncated), (3, false));
    let ids: BTreeSet<&str> = first
        .items
        .iter()
        .chain(&second.items)
        .map(|i| i.id.as_str())
        .collect();
    assert_eq!(ids.len(), 10_003);
    assert!(ids.contains(r1.as_str()) && ids.contains(r2.as_str()));
    let over = TaintLimits {
        page_items: 10_001,
        ..TaintLimits::default()
    };
    assert!(matches!(
        trace(&f, &run, None, over).await,
        Err(Error::Invalid(_))
    ));
}
