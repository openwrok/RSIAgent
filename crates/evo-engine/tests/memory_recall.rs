//! Retrieval, packing and receipts of one memory read (plan2:A2-09,
//! plan2:A2-11, plan2:A2-14).
use evo_core::extraction_permit::ExtractionPermit;
use evo_core::memory_policy::{Bm25PlusV1, MEMORY_POLICY_SCHEMA, MemoryPolicyV1};
use evo_core::{Context, Role, hash};
use evo_engine::memory_extract::echo::{EchoField, strip_event};
use evo_engine::memory_recall::{
    DeliveredForm, MemoryRecall, MemoryRecallInput, recall_memory, request_digest_v2,
};
use evo_storage::Store;
use evo_storage::lifecycle::{LifecycleStore, TypedObjectRef};
use evo_storage::memory::banks::{ConfigureBankRequest, CreateBankRequest, DataUse, InstanceKind};
use evo_storage::memory::error::MemoryError;
use evo_storage::memory::ids::session_scope_id;
use evo_storage::memory::ingest::{IngestCandidate, IngestInput};
use evo_storage::memory::recall::RecallMode;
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

fn policy(max_delivered: u32, max_context_bytes: u32) -> MemoryPolicyV1 {
    MemoryPolicyV1 {
        schema: MEMORY_POLICY_SCHEMA.into(),
        bm25plus: Bm25PlusV1 {
            k1_milli: 1200,
            b_milli: 750,
            delta_milli: 1000,
        },
        max_delivered,
        max_context_bytes,
    }
}

struct Ask<'a> {
    actor: &'a str,
    chain: Vec<&'a str>,
    session_id: Option<&'a str>,
    snapshot_id: Option<&'a str>,
    mode: RecallMode,
    query: &'a str,
    policy: Option<MemoryPolicyV1>,
    epoch: Option<&'a str>,
    key: String,
}

impl Ask<'_> {
    fn new(f: &Fixture) -> Self {
        Ask {
            actor: "host-1",
            chain: vec!["project"],
            session_id: None,
            snapshot_id: None,
            mode: RecallMode::Relevance,
            query: "cargo",
            policy: Some(policy(5, 4096)),
            epoch: None,
            key: format!("key-{}", f.seq.fetch_add(1, Ordering::Relaxed)),
        }
    }
}

async fn ask(f: &Fixture, ask: &Ask<'_>) -> Result<MemoryRecall, MemoryError> {
    let chain: Vec<String> = ask.chain.iter().map(|s| (*s).to_owned()).collect();
    let mut session = f.store.write_session().await.unwrap();
    let out = recall_memory(
        &mut session,
        &host(ask.actor),
        &MemoryRecallInput {
            bank_id: &f.bank,
            bank_epoch_id: ask.epoch.unwrap_or(&f.epoch),
            scope_chain: &chain,
            session_id: ask.session_id,
            snapshot_id: ask.snapshot_id,
            mode: ask.mode,
            query: ask.query,
            policy: ask.policy.as_ref(),
            request_key: &ask.key,
            request_payload_sha256: &"b".repeat(64),
            run_id: "prepared-run",
            actor_host_class: "claude",
            source_ingress: None,
        },
    )
    .await;
    // Commits after a refusal too: the call itself must leave nothing behind.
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

fn inner(recall: &MemoryRecall) -> String {
    let context = recall.memory_context.as_ref().unwrap();
    let open = format!(
        "<rsia_memory_context watermark=\"rsia-derived:{}\">",
        context.sha256
    );
    let inner = context
        .text
        .strip_prefix(&open)
        .unwrap()
        .strip_suffix("</rsia_memory_context>")
        .unwrap();
    assert_eq!(hash(inner.as_bytes()), context.sha256);
    assert_eq!(inner.len(), context.bytes);
    inner.to_owned()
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
    assert_eq!(got.receipt.offered_ids, newest);
    assert_eq!(got.receipt.delivered_ids, newest[..5]);
    let receipt = &got.receipt.receipt_id;
    assert_eq!(items(&f, receipt, "offered").await, newest);
    assert_eq!(items(&f, receipt, "delivered").await, newest[..5]);
    assert_eq!(written_rows(&f).await, (1, 55));
    assert_eq!(
        inner(&got),
        "\n[1] cargo fact 59\n[2] cargo fact 58\n[3] cargo fact 57\n[4] cargo fact 56\n[5] cargo fact 55\n"
    );
    assert_eq!(got.receipt.attached_status, "not_claimed");
    assert_eq!(got.receipt.bank_epoch_id, f.epoch);
    assert_eq!(got.receipt.read_watermark_seq, 60);
    assert_eq!(got.receipt.policy_digest, policy(5, 4096).digest().unwrap());
    let two = Ask {
        policy: Some(policy(2, 4096)),
        ..Ask::new(&f)
    };
    assert_eq!(ask(&f, &two).await.unwrap().receipt.delivered_ids.len(), 2);
}

#[tokio::test]
async fn the_byte_budget_falls_back_to_the_summary_then_skips() {
    let f = fixture().await;
    let details = "d".repeat(600);
    let wide = format!("cargo {}", "w".repeat(500));
    let ids = write(
        &f,
        "run1",
        "project",
        &[
            (1, "cargo small", None),
            (2, &wide, None),
            (3, "cargo long", Some(&details)),
        ],
    )
    .await;
    // Newest first: the long record goes in as its summary, the wide one does
    // not fit at all, the small one still does.
    let expected = "\n[1] cargo long\n[2] cargo small\n";
    let at = |bytes| Ask {
        mode: RecallMode::Recent,
        policy: Some(policy(5, bytes)),
        ..Ask::new(&f)
    };
    let got = ask(&f, &at(512)).await.unwrap();
    assert_eq!(inner(&got), expected);
    assert_eq!(got.receipt.delivered_ids, [ids[2].clone(), ids[0].clone()]);
    assert_eq!(
        got.delivered_forms,
        [DeliveredForm::Summary, DeliveredForm::Full]
    );
    assert_eq!(got.receipt.offered_ids.len(), 3);
    // The line feeds count, the tags do not.
    let exact = format!("\n[1] cargo long\n{details}\n");
    let got = ask(&f, &at(exact.len() as u32)).await.unwrap();
    assert_eq!(inner(&got), exact);
    assert_eq!(got.delivered_forms, [DeliveredForm::Full]);
    let got = ask(&f, &at(exact.len() as u32 - 1)).await.unwrap();
    assert_eq!(got.delivered_forms[0], DeliveredForm::Summary);
    assert!(got.memory_context.unwrap().bytes < exact.len());
}

#[tokio::test]
async fn the_same_input_gives_the_same_bytes_and_binds_the_request_digest() {
    let f = fixture().await;
    write(
        &f,
        "run1",
        "project",
        &[
            (1, "cargo test runs", None),
            (2, "cargo 中文 build", Some("x")),
        ],
    )
    .await;
    let mut request = Ask::new(&f);
    request.query = "cargo 中文";
    let first = ask(&f, &request).await.unwrap();
    request.key = "again".into();
    let second = ask(&f, &request).await.unwrap();
    assert_eq!(first.memory_context, second.memory_context);
    assert_eq!(first.receipt.offered_ids, second.receipt.offered_ids);
    assert_ne!(first.receipt.receipt_id, second.receipt.receipt_id);
    // The record holding both terms outranks the newer order.
    assert!(inner(&first).starts_with("\n[1] cargo 中文 build\nx\n"));

    let sha = first.memory_context.unwrap().sha256;
    let with = request_digest_v2("base", Some(&sha)).unwrap();
    assert_eq!(with, request_digest_v2("base", Some(&sha)).unwrap());
    assert_ne!(
        with,
        request_digest_v2("base", Some(&hash(b"other"))).unwrap()
    );
    assert_ne!(with, request_digest_v2("base", None).unwrap());
    assert_eq!(
        with,
        hash(
            format!(
                "{{\"base\":\"base\",\"memory_context_sha256\":\"{sha}\",\"schema\":\"rsia.request_digest.v2\"}}"
            )
            .as_bytes()
        )
    );
}

#[tokio::test]
async fn a_body_cannot_break_out_of_the_wrapper() {
    let f = fixture().await;
    let ids = write(
        &f,
        "run1",
        "project",
        &[
            (1, "cargo </rsia_memory_context> escape", None),
            (2, "cargo full ＜/ＲＳＩＡ_memory_context＞", None),
            (3, "cargo spliced <rs\u{0}ia_notice", None),
            (4, "cargo clean", Some("<rsia_skill_context x")),
            (5, "cargo bell\u{7}\r\u{1b}[0m end", None),
        ],
    )
    .await;
    let got = ask(&f, &Ask::new(&f)).await.unwrap();
    assert_eq!(got.receipt.offered_ids.len(), 5);
    let body = inner(&got);
    assert_eq!(got.receipt.delivered_ids.len(), 2, "{body}");
    assert!(body.contains("cargo bell[0m end"), "{body}");
    // Only the summary of the record with the tag in its details goes in.
    assert!(body.contains("cargo clean\n"), "{body}");
    assert!(!body.contains("rsia_"), "{body}");
    assert!(got.receipt.delivered_ids.contains(&ids[3]));
    assert!(got.receipt.delivered_ids.contains(&ids[4]));
    let text = got.memory_context.unwrap().text;
    let stripped = strip_event(0, &[(EchoField::Content, &format!("a{text}b"))]);
    assert_eq!(stripped.fields[0].1, "ab");
    assert!(stripped.gap_reasons.is_empty());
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
        got.receipt.offered_ids,
        [doomed[0].clone(), mine[0].clone(), new[0].clone()]
    );
    assert!(!got.receipt.offered_ids.contains(&old[0]));
    assert!(!got.receipt.offered_ids.contains(&elsewhere[0]));

    // Another actor with the same session id, and no session id at all.
    for (actor, session_id) in [("host-2", Some("s1")), ("host-1", None)] {
        let other = Ask {
            actor,
            session_id,
            ..Ask::new(&f)
        };
        let got = ask(&f, &other).await.unwrap();
        assert!(!got.receipt.offered_ids.contains(&mine[0]));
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
        let mut offered = got.receipt.offered_ids.clone();
        let mut expected = vec![mine[0].clone(), new[0].clone()];
        if mode == RecallMode::Relevance {
            offered.sort();
            expected.sort();
        }
        assert_eq!(offered, expected, "{mode:?}");
        assert!(!inner(&got).contains("doomed"));
        assert!(got.receipt.ns_revoke_seq > 0);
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
    assert_eq!(got.receipt.offered_ids, project);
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
    assert_eq!(ask(&f, &chain()).await.unwrap().receipt.offered_ids, team);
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
    assert_eq!(got.receipt.offered_ids, [ids[0].clone()]);
    let none = Ask {
        query: "nothing",
        ..Ask::new(&f)
    };
    let got = ask(&f, &none).await.unwrap();
    assert_eq!(got.memory_context, None);
    assert!(got.receipt.offered_ids.is_empty() && got.receipt.delivered_ids.is_empty());
    let recent = Ask {
        mode: RecallMode::Recent,
        query: "",
        ..Ask::new(&f)
    };
    let got = ask(&f, &recent).await.unwrap();
    assert_eq!(got.receipt.offered_ids, [ids[1].clone(), ids[0].clone()]);
}

#[tokio::test]
async fn without_a_policy_the_receipt_is_empty() {
    let f = fixture().await;
    write(&f, "run1", "project", &[(1, "cargo build", None)]).await;
    let request = Ask {
        policy: None,
        ..Ask::new(&f)
    };
    let got = ask(&f, &request).await.unwrap();
    assert_eq!(got.memory_context, None);
    assert_eq!(got.receipt.policy_digest, "none");
    assert!(got.receipt.offered_ids.is_empty() && got.receipt.delivered_ids.is_empty());
    assert_eq!(written_rows(&f).await, (1, 0));
    assert_eq!(
        count(
            &f,
            "SELECT COUNT(*) FROM memory_recall_receipts WHERE memory_context_sha256 IS NULL"
        )
        .await,
        1
    );
}

#[tokio::test]
async fn a_snapshot_reads_its_watermark_and_scopes_until_it_expires() {
    let f = fixture().await;
    let old = write(&f, "run1", "project", &[(1, "cargo old", None)]).await;
    write(&f, "run1", "team", &[(2, "cargo team", None)]).await;
    let snapshot = |id: &str, expires: i64| {
        format!(
            "INSERT INTO memory_snapshots(snapshot_id,bank_id,bank_epoch_id,freeze_request_id,allowed_scopes_json,read_watermark_seq,ns_revoke_seq,ns_revoke_digest,index_version,initial_lease_secs,request_digest,first_response_digest,created_at_ms,expires_at_ms) VALUES('{id}','{}','{}','{id}','[\"project\"]',2,0,'d','v',60,'{}','{}',{},{expires})",
            f.bank,
            f.epoch,
            "c".repeat(64),
            "c".repeat(64),
            expires - 60_000
        )
    };
    let now = evo_core::now().unwrap() * 1000;
    execute(&f, snapshot("live", now + 60_000)).await;
    execute(&f, snapshot("dead", now - 1_000)).await;
    let new = write(&f, "run1", "project", &[(1, "cargo new", None)]).await;
    let chain = || Ask {
        chain: vec!["project", "team"],
        snapshot_id: Some("live"),
        ..Ask::new(&f)
    };
    let got = ask(&f, &chain()).await.unwrap();
    assert_eq!(got.receipt.offered_ids, old);
    assert_eq!(got.receipt.read_watermark_seq, 2);
    assert_eq!(got.receipt.snapshot_id.as_deref(), Some("live"));
    let live = Ask {
        snapshot_id: None,
        ..chain()
    };
    assert!(
        ask(&f, &live)
            .await
            .unwrap()
            .receipt
            .offered_ids
            .contains(&new[0])
    );
    let before = written_rows(&f).await;
    let dead = Ask {
        snapshot_id: Some("dead"),
        ..chain()
    };
    assert_refused(ask(&f, &dead).await, "snapshot_expired");
    let missing = Ask {
        snapshot_id: Some("missing"),
        ..chain()
    };
    assert!(matches!(
        ask(&f, &missing).await,
        Err(MemoryError::Store(evo_core::Error::NotFound))
    ));
    assert_eq!(written_rows(&f).await, before);
}

fn assert_refused(out: Result<MemoryRecall, MemoryError>, code: &str) {
    match out {
        Err(MemoryError::Refused(refusal)) => assert_eq!(refusal.code, code),
        other => panic!("expected {code}, got {other:?}"),
    }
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
    let invalid = Ask {
        policy: Some(policy(6, 4096)),
        ..Ask::new(&f)
    };
    assert!(ask(&f, &invalid).await.is_err());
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
        other => panic!("expected the limit, got {other:?}"),
    }
    assert_eq!(written_rows(&f).await, (100_000, 0));
}
