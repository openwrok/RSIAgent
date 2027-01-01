//! Selection and receipt writes of one memory read (plan2:A2-09, plan2:A2-11).
use evo_core::extraction_permit::ExtractionPermit;
use evo_core::memory_policy::Bm25PlusV1;
use evo_core::{Context, Role};
use evo_storage::Store;
use evo_storage::lifecycle::{LifecycleStore, TypedObjectRef};
use evo_storage::memory::banks::{ConfigureBankRequest, CreateBankRequest, DataUse, InstanceKind};
use evo_storage::memory::error::MemoryError;
use evo_storage::memory::ids::session_scope_id;
use evo_storage::memory::ingest::{IngestCandidate, IngestInput};
use evo_storage::memory::recall::{RecallMode, RecallQuery, RecallReceiptInput, RecallSelection};
use evo_storage::sqlx::{self, Connection, SqliteConnection};
use serde_json::json;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

struct Fixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    store: Store,
    bank: String,
    epoch: String,
    seq: AtomicU32,
}

fn admin() -> Context {
    Context::new("n", "admin", Role::Admin).unwrap()
}

fn host(actor: &str) -> Context {
    Context::new("n", actor, Role::Host).unwrap()
}

async fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rsia.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let mut session = store.session().await.unwrap();
    let bank = session
        .create_memory_bank(
            &admin(),
            InstanceKind::PersistentDev,
            &CreateBankRequest {
                request_key: "bank".into(),
                repo_id: "repo".into(),
                bank_label: "main".into(),
                data_use: DataUse::Development,
            },
        )
        .await
        .unwrap();
    session
        .configure_memory_bank(
            &admin(),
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
        seq: AtomicU32::new(0),
    };
    run(&f, "run1").await;
    f
}

async fn run(f: &Fixture, id: &str) {
    let mut session = f.store.session().await.unwrap();
    session
        .put(
            &admin(),
            "artifact",
            id,
            "admin",
            &json!({"id": id, "owner": "host-1", "goal": "g", "snapshot_id": "snap-shared",
                "improver_version": "0.2.0", "capabilities": [], "status": "prepared",
                "source": "trusted_host_snapshot", "created_at": 1,
                "host_class": "claude", "ingress": "http"}),
        )
        .await
        .unwrap();
    session
        .put_edge(&admin(), "artifact", id, "artifact", "snap-shared")
        .await
        .unwrap();
    session.commit().await.unwrap();
}

/// Writes records in `scope` from `run_id`; `(signal, summary, details)`.
async fn write(
    f: &Fixture,
    run_id: &str,
    scope: &str,
    records: &[(u32, &str, Option<&str>)],
) -> Vec<String> {
    let mut ids = Vec::new();
    for chunk in records.chunks(16) {
        let n = f.seq.fetch_add(1, Ordering::Relaxed);
        let mut session = f.store.session().await.unwrap();
        let response = session
            .ingest_memory_trace(
                ExtractionPermit::test_only_bypass_kill_switch(),
                &host("host-1"),
                &IngestInput {
                    bank_id: f.bank.clone(),
                    bank_epoch_id: f.epoch.clone(),
                    ingest_id: format!("ingest-{n}"),
                    run_id: run_id.into(),
                    scope_id: scope.into(),
                    role_tag: "coder".into(),
                    payload_sha256: "a".repeat(64),
                    actor_host: "host-1".into(),
                    actor_host_class: "claude".into(),
                    echo_spans_json: "[]".into(),
                    echo_spans_truncated: false,
                    redactions: Default::default(),
                    gap_reasons: Vec::new(),
                    candidates: chunk
                        .iter()
                        .map(|(signal, summary, details)| IngestCandidate {
                            signal_sha256: format!("{signal:064x}"),
                            narrative_summary: (*summary).into(),
                            own_details: details.map(str::to_owned),
                        })
                        .collect(),
                    code_round: None,
                },
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
        ids.extend(response.records.into_iter().map(|r| r.record_id));
    }
    ids
}

struct Ask<'a> {
    actor: &'a str,
    chain: Vec<&'a str>,
    session_id: Option<&'a str>,
    mode: RecallMode,
    query: &'a str,
    epoch: Option<&'a str>,
    key: String,
}

impl Ask<'_> {
    fn new(f: &Fixture) -> Self {
        Ask {
            actor: "host-1",
            chain: vec!["project"],
            session_id: None,
            mode: RecallMode::Relevance,
            query: "cargo",
            epoch: None,
            key: format!("key-{}", f.seq.fetch_add(1, Ordering::Relaxed)),
        }
    }
}

struct Got {
    selection: RecallSelection,
    receipt_id: String,
}

impl Got {
    fn offered(&self) -> Vec<String> {
        self.selection
            .offered
            .iter()
            .map(|c| c.record_id.clone())
            .collect()
    }
}

/// Selects, then delivers the first five.
async fn ask(f: &Fixture, ask: &Ask<'_>) -> Result<Got, MemoryError> {
    let chain: Vec<String> = ask.chain.iter().map(|s| (*s).to_owned()).collect();
    let mut session = f.store.write_session().await.unwrap();
    let ctx = host(ask.actor);
    let query = RecallQuery {
        bank_id: &f.bank,
        bank_epoch_id: ask.epoch.unwrap_or(&f.epoch),
        scope_chain: &chain,
        session_id: ask.session_id,
        snapshot_id: None,
        mode: ask.mode,
        text: ask.query,
        ranking: Some(Bm25PlusV1 {
            k1_milli: 1200,
            b_milli: 750,
            delta_milli: 1000,
        }),
    };
    let out = async {
        let selection = session.select_memory_recall(&ctx, &query).await?;
        let delivered: Vec<String> = selection
            .offered
            .iter()
            .take(5)
            .map(|c| c.record_id.clone())
            .collect();
        let digest = "e".repeat(64);
        let written = session
            .write_memory_recall_receipt(
                &ctx,
                &selection,
                &RecallReceiptInput {
                    request_key: &ask.key,
                    request_payload_sha256: &"b".repeat(64),
                    run_id: "prepared-run",
                    actor_host_class: "claude",
                    source_ingress: None,
                    policy_digest: "p",
                    memory_context_sha256: (!delivered.is_empty()).then_some(digest.as_str()),
                    delivered_ids: &delivered,
                },
            )
            .await?;
        Ok::<_, MemoryError>(Got {
            selection,
            receipt_id: written.receipt_id,
        })
    }
    .await;
    session.commit().await.unwrap();
    out
}

async fn raw(f: &Fixture) -> SqliteConnection {
    SqliteConnection::connect(&format!("sqlite://{}", f.path.display()))
        .await
        .unwrap()
}

async fn execute(f: &Fixture, sql: String) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(&mut raw(f).await)
        .await
        .unwrap();
}

async fn items(f: &Fixture, receipt: &str, role: &str) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT record_id FROM memory_recall_receipt_items WHERE receipt_id=? AND role=? ORDER BY rank",
    )
    .bind(receipt)
    .bind(role)
    .fetch_all(&mut raw(f).await)
    .await
    .unwrap()
}

async fn count(f: &Fixture, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(&mut raw(f).await)
        .await
        .unwrap()
}

async fn written_rows(f: &Fixture) -> (i64, i64) {
    (
        count(f, "SELECT COUNT(*) FROM memory_recall_receipts").await,
        count(f, "SELECT COUNT(*) FROM memory_recall_receipt_items").await,
    )
}

fn assert_refused(out: Result<Got, MemoryError>, code: &str) {
    match out {
        Err(MemoryError::Refused(refusal)) => assert_eq!(refusal.code, code),
        Err(other) => panic!("expected {code}, got {other:?}"),
        Ok(_) => panic!("expected {code}"),
    }
}

#[tokio::test]
async fn fifty_are_offered_and_at_most_the_policy_count_delivered() {
    let f = fixture().await;
    let texts: Vec<String> = (0..60).map(|i| format!("cargo fact {i}")).collect();
    let records: Vec<_> = texts
        .iter()
        .enumerate()
        .map(|(i, text)| (i as u32, text.as_str(), None))
        .collect();
    let ids = write(&f, "run1", "project", &records).await;
    let got = ask(&f, &Ask::new(&f)).await.unwrap();
    // Equal scores: the newer commit comes first.
    let newest: Vec<String> = ids.iter().rev().take(50).cloned().collect();
    assert_eq!(got.offered(), newest);
    assert_eq!(items(&f, &got.receipt_id, "offered").await, newest);
    assert_eq!(items(&f, &got.receipt_id, "delivered").await, newest[..5]);
    assert_eq!(written_rows(&f).await, (1, 55));
    assert_eq!(got.selection.read_watermark_seq, 60);
}

#[tokio::test]
async fn revoked_superseded_archived_and_foreign_records_never_appear() {
    let f = fixture().await;
    run(&f, "run2").await;
    let old = write(&f, "run1", "project", &[(1, "cargo old", None)]).await;
    let new = write(&f, "run1", "project", &[(1, "cargo new", None)]).await;
    let archived = write(&f, "run1", "project", &[(2, "cargo archived", None)]).await;
    execute(
        &f,
        format!(
            "UPDATE memory_records SET state='archived',ended_seq=commit_seq+1 WHERE record_id='{}'",
            archived[0]
        ),
    )
    .await;
    let elsewhere = write(&f, "run1", "other", &[(3, "cargo elsewhere", None)]).await;
    let mine = session_scope_id("n", "host-1", "s1").unwrap();
    let mine = write(&f, "run1", &mine, &[(4, "cargo mine", None)]).await;
    let doomed = write(&f, "run2", "project", &[(5, "cargo doomed", None)]).await;

    let own = Ask {
        session_id: Some("s1"),
        ..Ask::new(&f)
    };
    let got = ask(&f, &own).await.unwrap();
    assert_eq!(
        got.offered(),
        [doomed[0].clone(), mine[0].clone(), new[0].clone()]
    );
    assert!(!got.offered().contains(&old[0]));
    assert!(!got.offered().contains(&elsewhere[0]));

    // Another actor with the same session id, and no session id at all.
    for (actor, session_id) in [("host-2", Some("s1")), ("host-1", None)] {
        let other = Ask {
            actor,
            session_id,
            ..Ask::new(&f)
        };
        let got = ask(&f, &other).await.unwrap();
        assert!(!got.offered().contains(&mine[0]));
    }

    // The tombstone is there; the cleanup has not run.
    LifecycleStore::begin_revoke(
        &admin(),
        &f.store,
        TypedObjectRef {
            kind: "artifact".into(),
            id: "run2".into(),
        },
        "revoked",
        7,
    )
    .await
    .unwrap();
    for mode in [RecallMode::Relevance, RecallMode::Recent] {
        let after = Ask {
            session_id: Some("s1"),
            mode,
            ..Ask::new(&f)
        };
        let got = ask(&f, &after).await.unwrap();
        // A new version also holds its parent's words, so by relevance the
        // order of the two is the scores'; newest first is exact.
        let mut offered = got.offered();
        let mut expected = vec![mine[0].clone(), new[0].clone()];
        if mode == RecallMode::Relevance {
            offered.sort();
            expected.sort();
        }
        assert_eq!(offered, expected, "{mode:?}");
    }
}

#[tokio::test]
async fn one_record_per_signal_the_first_layer_wins_and_a_revoked_head_gives_way() {
    let f = fixture().await;
    run(&f, "run2").await;
    let team = write(&f, "run1", "team", &[(1, "cargo team copy", None)]).await;
    let project = write(&f, "run2", "project", &[(1, "cargo project copy", None)]).await;
    let chain = || Ask {
        chain: vec!["project", "team"],
        ..Ask::new(&f)
    };
    let got = ask(&f, &chain()).await.unwrap();
    assert_eq!(got.offered(), project);
    LifecycleStore::begin_revoke(
        &admin(),
        &f.store,
        TypedObjectRef {
            kind: "artifact".into(),
            id: "run2".into(),
        },
        "revoked",
        7,
    )
    .await
    .unwrap();
    assert_eq!(ask(&f, &chain()).await.unwrap().offered(), team);
}

#[tokio::test]
async fn relevance_needs_a_shared_term_and_recent_does_not() {
    let f = fixture().await;
    let ids = write(
        &f,
        "run1",
        "project",
        &[(1, "cargo build", None), (2, "python wheel", None)],
    )
    .await;
    let got = ask(&f, &Ask::new(&f)).await.unwrap();
    assert_eq!(got.offered(), [ids[0].clone()]);
    let none = Ask {
        query: "nothing",
        ..Ask::new(&f)
    };
    let got = ask(&f, &none).await.unwrap();
    assert!(got.offered().is_empty());
    let recent = Ask {
        mode: RecallMode::Recent,
        query: "",
        ..Ask::new(&f)
    };
    let got = ask(&f, &recent).await.unwrap();
    assert_eq!(got.offered(), [ids[1].clone(), ids[0].clone()]);
}

#[tokio::test]
async fn refusals_write_nothing() {
    let f = fixture().await;
    write(&f, "run1", "project", &[(1, "cargo build", None)]).await;
    let stale = Ask {
        epoch: Some("epoch_other"),
        ..Ask::new(&f)
    };
    assert_refused(ask(&f, &stale).await, "epoch_mismatch");
    for scope in ["sess:0000", "@session"] {
        let reserved = Ask {
            chain: vec!["project", scope],
            ..Ask::new(&f)
        };
        assert_refused(ask(&f, &reserved).await, "reserved_scope_prefix");
    }
    for chain in [vec![], vec!["project"; 9]] {
        let bad = Ask {
            chain,
            ..Ask::new(&f)
        };
        assert!(ask(&f, &bad).await.is_err());
    }
    assert_eq!(written_rows(&f).await, (0, 0));

    let first = Ask::new(&f);
    ask(&f, &first).await.unwrap();
    let before = written_rows(&f).await;
    assert!(matches!(
        ask(&f, &first).await,
        Err(MemoryError::Store(evo_core::Error::Conflict(_)))
    ));
    assert_eq!(written_rows(&f).await, before);
}

#[tokio::test]
async fn a_receipt_that_fails_halfway_leaves_nothing_when_the_caller_commits() {
    let f = fixture().await;
    write(&f, "run1", "project", &[(1, "cargo build", None)]).await;
    execute(
        &f,
        "CREATE TRIGGER stop_item BEFORE INSERT ON memory_recall_receipt_items \
         WHEN NEW.role='delivered' BEGIN SELECT RAISE(ABORT, 'stop'); END"
            .into(),
    )
    .await;
    assert!(ask(&f, &Ask::new(&f)).await.is_err());
    assert_eq!(written_rows(&f).await, (0, 0));
    execute(&f, "DROP TRIGGER stop_item".into()).await;
    ask(&f, &Ask::new(&f)).await.unwrap();
}

#[tokio::test]
async fn the_receipt_limit_of_a_bank_is_the_last_accepted_write() {
    let f = fixture().await;
    let digest = "a".repeat(64);
    execute(
        &f,
        format!(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<99999) INSERT INTO memory_recall_receipts(receipt_id,bank_id,bank_epoch_id,actor,actor_host_class,request_key,request_payload_sha256,run_id,read_watermark_seq,ns_revoke_seq,ns_revoke_digest,policy_digest,offered_count,delivered_count,recorded_at_ms) SELECT 'r'||i,'{}','{}','seed','claude','k'||i,'{digest}','r',0,0,'d','none',0,0,0 FROM n",
            f.bank, f.epoch
        ),
    )
    .await;
    ask(&f, &Ask::new(&f)).await.unwrap();
    match ask(&f, &Ask::new(&f)).await {
        Err(MemoryError::Refused(refusal)) => {
            assert_eq!(refusal.code, "memory_capacity_exceeded");
            assert_eq!(refusal.details.unwrap()["limit_name"], "recall_receipts");
        }
        Err(other) => panic!("expected the limit, got {other:?}"),
        Ok(_) => panic!("expected the limit"),
    }
    assert_eq!(written_rows(&f).await, (100_000, 0));
}
