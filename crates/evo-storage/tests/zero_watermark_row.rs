//! Level-0 revoke watermark invariant, write-point initialization, missing-row
//! write refusal, and pre-migration zero-write gate (plan2:D-119, plan2:A1-21).

use evo_core::{Context, Error, Role, hash};
use evo_storage::budget::{
    BudgetArtifact, BudgetCallReservation, BudgetStage, RootBudgetAuthorization,
};
use evo_storage::lifecycle::TypedObjectRef;
use evo_storage::memory::banks::{CreateBankRequest, DataUse, InstanceKind};
use evo_storage::typed_budget::{E16_BUDGET_REQUEST_SCHEMA, E16BudgetRequest};
use evo_storage::{
    Store, ZERO_WATERMARK_DIGEST, ensure_level0_revoke_watermark_for_write,
    insert_level0_revoke_watermark,
};
use serde_json::json;
use sqlx::{Connection, Row, SqliteConnection, migrate::Migrator, sqlite::SqliteConnectOptions};
use std::collections::BTreeMap;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

fn ctx(namespace: &str, actor: &str, role: Role) -> Context {
    Context::new(namespace, actor, role).unwrap()
}

fn dir_snapshot(root: &Path) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for entry in std::fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if path.is_file() {
            out.insert(name, hash(&std::fs::read(&path).unwrap()));
        } else {
            out.insert(name, "dir".into());
        }
    }
    out
}

fn phase1_migrator() -> Migrator {
    let mut migrations = sqlx::migrate!("./migrations");
    migrations.migrations.to_mut().retain(|m| m.version <= 8);
    assert_eq!(
        migrations.iter().map(|m| m.version).collect::<Vec<_>>(),
        vec![1, 2, 4, 5, 6, 7, 8]
    );
    migrations
}

async fn open_raw(path: &Path, create: bool) -> SqliteConnection {
    if create && !path.try_exists().unwrap() {
        let mut opts = std::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        opts.mode(0o600);
        drop(opts.open(path).unwrap());
    }
    SqliteConnection::connect_with(
        &SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(false)
            .foreign_keys(true),
    )
    .await
    .unwrap()
}

async fn delete_watermark(path: &Path, namespace: &str) {
    let mut conn = open_raw(path, false).await;
    sqlx::query("DELETE FROM revoke_watermark WHERE namespace=?")
        .bind(namespace)
        .execute(&mut conn)
        .await
        .unwrap();
    conn.close().await.unwrap();
}

async fn watermark_of(store: &Store, namespace: &str) -> Option<(i64, String)> {
    let mut session = store.session().await.unwrap();
    let mark = session
        .watermark(&ctx(namespace, "admin", Role::Admin))
        .await
        .unwrap();
    session.commit().await.unwrap();
    mark
}

#[tokio::test]
async fn first_real_write_creates_level_zero_row_across_write_points() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rsia.sqlite3");
    let store = Store::open(&path).await.unwrap();

    // 1. Fresh DB has no watermark rows; reads never create rows.
    assert_eq!(watermark_of(&store, "ns-obj").await, None);
    {
        let mut session = store.session().await.unwrap();
        let unread = ctx("ns-unread", "admin", Role::Admin);
        assert_eq!(
            session
                .get::<serde_json::Value>(&unread, "run", "missing")
                .await
                .unwrap(),
            None
        );
        assert!(
            session
                .list::<serde_json::Value>(&unread, "run")
                .await
                .unwrap()
                .is_empty()
        );
        session.commit().await.unwrap();
    }
    assert_eq!(watermark_of(&store, "ns-unread").await, None);

    // 2. Write point 1: `objects` (`Session::put`).
    {
        let mut session = store.session().await.unwrap();
        let c = ctx("ns-obj", "host", Role::Host);
        session
            .put(&c, "run", "r1", c.actor(), &json!({"id": "r1"}))
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    assert_eq!(
        watermark_of(&store, "ns-obj").await,
        Some((0, ZERO_WATERMARK_DIGEST.to_owned()))
    );

    // 3. Write point 2: `audit` (`Session::audit`).
    {
        let mut session = store.session().await.unwrap();
        let c = ctx("ns-audit", "admin", Role::Admin);
        session.audit(&c, "test.op", "entity-1").await.unwrap();
        session.commit().await.unwrap();
    }
    assert_eq!(
        watermark_of(&store, "ns-audit").await,
        Some((0, ZERO_WATERMARK_DIGEST.to_owned()))
    );

    // 4. Write point 3: `root_budget_namespaces` (`authorize_root_budget`).
    let auth_ctx = ctx("ns-budget-a", "admin", Role::Admin);
    store
        .authorize_root_budget(
            &auth_ctx,
            &RootBudgetAuthorization {
                root_budget_id: "rb-1".into(),
                billing_scope: "scope-1".into(),
                allowed_namespaces: vec!["ns-budget-a".into(), "ns-budget-b".into()],
                currency: "USD".into(),
                pricing_version: "pv1".into(),
                payment_subject: "owner".into(),
                authorization_receipt_digest: hash(b"auth-1"),
                per_call_cap_micros: 100,
                total_limit_micros: 1000,
                created_at: store.now().unwrap(),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        watermark_of(&store, "ns-budget-a").await,
        Some((0, ZERO_WATERMARK_DIGEST.to_owned()))
    );
    assert_eq!(
        watermark_of(&store, "ns-budget-b").await,
        Some((0, ZERO_WATERMARK_DIGEST.to_owned()))
    );

    // 5. Bumping the watermark advances 0 -> 1, and later writes preserve seq=1.
    let bumped_digest = hash(b"rev-1");
    {
        let mut session = store.session().await.unwrap();
        let c = ctx("ns-obj", "admin", Role::Admin);
        assert_eq!(session.bump_watermark(&c, &bumped_digest).await.unwrap(), 1);
        session
            .put(&c, "run", "r2", c.actor(), &json!({"id": "r2"}))
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    assert_eq!(
        watermark_of(&store, "ns-obj").await,
        Some((1, bumped_digest))
    );

    // 6. Direct helper idempotence (`insert_level0_revoke_watermark`).
    store.close().await;
    let mut conn = open_raw(&path, false).await;
    assert!(
        insert_level0_revoke_watermark(&mut conn, "ns-backfill")
            .await
            .unwrap()
    );
    assert!(
        !insert_level0_revoke_watermark(&mut conn, "ns-backfill")
            .await
            .unwrap()
    );
    conn.close().await.unwrap();

    // 7. Reopening a Phase-2 DB (including unread namespaces) succeeds cleanly.
    let reopened = Store::open(&path).await.unwrap();
    assert_eq!(watermark_of(&reopened, "ns-unread").await, None);
    assert_eq!(
        watermark_of(&reopened, "ns-backfill").await,
        Some((0, ZERO_WATERMARK_DIGEST.to_owned()))
    );
    reopened.close().await;
}

#[tokio::test]
async fn deleting_watermark_row_with_existing_state_refuses_write_without_auto_backfill() {
    for state_kind in ["objects", "audit", "root_budget_namespaces"] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rsia.sqlite3");
        let store = Store::open(&path).await.unwrap();
        let ns = format!("ns-{state_kind}");
        let c = ctx(&ns, "admin", Role::Admin);

        match state_kind {
            "objects" => {
                let mut session = store.session().await.unwrap();
                session
                    .put(&c, "run", "r1", c.actor(), &json!({"id": "r1"}))
                    .await
                    .unwrap();
                session.commit().await.unwrap();
            }
            "audit" => {
                let mut session = store.session().await.unwrap();
                session.audit(&c, "test.op", "e1").await.unwrap();
                session.commit().await.unwrap();
            }
            "root_budget_namespaces" => {
                store
                    .authorize_root_budget(
                        &c,
                        &RootBudgetAuthorization {
                            root_budget_id: "rb-del".into(),
                            billing_scope: "scope-del".into(),
                            allowed_namespaces: vec![ns.clone()],
                            currency: "USD".into(),
                            pricing_version: "pv1".into(),
                            payment_subject: "owner".into(),
                            authorization_receipt_digest: hash(b"auth-del"),
                            per_call_cap_micros: 100,
                            total_limit_micros: 1000,
                            created_at: store.now().unwrap(),
                        },
                    )
                    .await
                    .unwrap();
            }
            _ => unreachable!(),
        }
        assert_eq!(
            watermark_of(&store, &ns).await,
            Some((0, ZERO_WATERMARK_DIGEST.to_owned()))
        );

        // Remove the watermark row while state remains in `state_kind`.
        delete_watermark(&path, &ns).await;
        assert_eq!(watermark_of(&store, &ns).await, None);

        // Subsequent `put` MUST fail with missing source revoke watermark and NOT auto-create.
        {
            let mut session = store.session().await.unwrap();
            let err = session
                .put(&c, "run", "r2", c.actor(), &json!({"id": "r2"}))
                .await
                .unwrap_err();
            assert!(
                matches!(err, Error::Conflict(ref msg) if msg.contains("missing source revoke watermark")),
                "{state_kind}: {err:?}"
            );
        }
        assert_eq!(
            watermark_of(&store, &ns).await,
            None,
            "{state_kind}: put must not auto-backfill"
        );

        // Subsequent `audit` MUST also fail without auto-backfill.
        {
            let mut session = store.session().await.unwrap();
            let err = session.audit(&c, "test.op", "e2").await.unwrap_err();
            assert!(
                matches!(err, Error::Conflict(ref msg) if msg.contains("missing source revoke watermark")),
                "{state_kind}: {err:?}"
            );
        }
        assert_eq!(
            watermark_of(&store, &ns).await,
            None,
            "{state_kind}: audit must not auto-backfill"
        );

        // Direct `ensure_level0_revoke_watermark_for_write` inside a write
        // transaction MUST also fail without inserting.
        store.close().await;
        let mut conn = open_raw(&path, false).await;
        {
            let mut tx = conn.begin().await.unwrap();
            let err = ensure_level0_revoke_watermark_for_write(&mut tx, &ns)
                .await
                .unwrap_err();
            assert!(
                matches!(err, Error::Conflict(ref msg) if msg.contains("missing source revoke watermark")),
                "{state_kind}: {err:?}"
            );
            tx.rollback().await.unwrap();
        }
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM revoke_watermark WHERE namespace=?")
                .bind(&ns)
                .fetch_one(&mut conn)
                .await
                .unwrap();
        assert_eq!(count, 0, "{state_kind}");
        conn.close().await.unwrap();
    }
}

#[tokio::test]
async fn pre_migration_missing_watermark_refuses_with_zero_writes_and_unchanged_bytes() {
    for (state_kind, journal_mode) in [
        ("objects", "DELETE"),
        ("audit", "WAL"),
        ("root_budget_namespaces", "DELETE"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rsia.sqlite3");
        let mut conn = open_raw(&path, true).await;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "PRAGMA journal_mode = {journal_mode}"
        )))
        .execute(&mut conn)
        .await
        .unwrap();
        phase1_migrator().run(&mut conn).await.unwrap();
        match state_kind {
            "objects" => {
                sqlx::query("INSERT INTO objects(namespace,kind,id,owner,body) VALUES('legacy','run','r1','host','{\"id\":\"r1\"}')")
                    .execute(&mut conn)
                    .await
                    .unwrap();
            }
            "audit" => {
                sqlx::query("INSERT INTO audit(namespace,payload,previous_hash,digest) VALUES('legacy','{\"actor\":\"a\",\"role\":\"admin\",\"operation\":\"op\",\"entity\":\"e\",\"timestamp\":1}','',?)")
                    .bind(hash(b"audit-1"))
                    .execute(&mut conn)
                    .await
                    .unwrap();
            }
            "root_budget_namespaces" => {
                sqlx::query("INSERT INTO root_budgets(billing_scope,root_budget_id,authorizing_namespace,currency,pricing_version,payment_subject,authorization_receipt_digest,per_call_cap_micros,total_limit_micros,created_at) VALUES('s1','rb1','legacy','USD','pv1','owner',?,10,100,1)")
                    .bind(hash(b"auth"))
                    .execute(&mut conn)
                    .await
                    .unwrap();
                sqlx::query("INSERT INTO root_budget_namespaces(billing_scope,namespace) VALUES('s1','legacy')")
                    .execute(&mut conn)
                    .await
                    .unwrap();
            }
            _ => unreachable!(),
        }
        if journal_mode == "WAL" {
            sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
                .execute(&mut conn)
                .await
                .unwrap();
        }
        conn.close().await.unwrap();
        // Clean closed WAL leaves only rsia.sqlite3; ensure snapshot captures exact initial files.
        let _ = std::fs::remove_file(dir.path().join("rsia.sqlite3-wal"));
        let _ = std::fs::remove_file(dir.path().join("rsia.sqlite3-shm"));
        let before = dir_snapshot(dir.path());
        assert_eq!(
            before.keys().map(String::as_str).collect::<Vec<_>>(),
            vec!["rsia.sqlite3"],
            "{state_kind}/{journal_mode}"
        );

        let err = match Store::open(&path).await {
            Ok(_) => panic!("{state_kind}/{journal_mode}: Store::open unexpectedly succeeded"),
            Err(err) => err,
        };
        assert!(
            matches!(err, Error::Conflict(ref msg) if msg.contains("missing source revoke watermark") && msg.contains("rsia upgrade-snapshot")),
            "{state_kind}/{journal_mode}: {err:?}"
        );
        // Zero writes: database bytes unchanged and no -wal/-shm side files created.
        assert_eq!(
            dir_snapshot(dir.path()),
            before,
            "{state_kind}/{journal_mode}: Store::open mutated files on pre-migration refusal"
        );

        // Verify migrations stayed strictly at Phase-1 (0001..0008, no 0009).
        let mut check_conn = SqliteConnection::connect_with(
            &SqliteConnectOptions::new()
                .filename(&path)
                .read_only(true)
                .immutable(journal_mode == "WAL"),
        )
        .await
        .unwrap();
        let versions: Vec<i64> =
            sqlx::query_scalar("SELECT version FROM _sqlx_migrations ORDER BY version")
                .fetch_all(&mut check_conn)
                .await
                .unwrap();
        assert_eq!(versions, vec![1, 2, 4, 5, 6, 7, 8]);
        check_conn.close().await.unwrap();

        // After backfilling the level-0 row via the shared helper, Store::open upgrades cleanly.
        let mut backfill = open_raw(&path, false).await;
        assert!(
            insert_level0_revoke_watermark(&mut backfill, "legacy")
                .await
                .unwrap()
        );
        backfill.close().await.unwrap();

        let opened = Store::open(&path).await.unwrap();
        assert_eq!(
            watermark_of(&opened, "legacy").await,
            Some((0, ZERO_WATERMARK_DIGEST.to_owned()))
        );
        opened.close().await;
        let mut after_conn = open_raw(&path, false).await;
        let upgraded_versions: Vec<i64> =
            sqlx::query_scalar("SELECT version FROM _sqlx_migrations ORDER BY version")
                .fetch_all(&mut after_conn)
                .await
                .unwrap();
        assert!(upgraded_versions.contains(&9), "{upgraded_versions:?}");
        after_conn.close().await.unwrap();
    }
}

#[tokio::test]
async fn fresh_phase2_database_with_empty_or_read_only_namespaces_is_not_falsely_refused() {
    // 1. Fresh database opened, closed with zero writes, and reopened.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fresh.sqlite3");
    let store = Store::open(&path).await.unwrap();
    store.close().await;
    let reopened = Store::open(&path).await.unwrap();
    reopened.close().await;

    // 2. Phase-1 empty database (no state in objects/audit/root_budget_namespaces) upgrades cleanly.
    let dir2 = tempfile::tempdir().unwrap();
    let path2 = dir2.path().join("empty-p1.sqlite3");
    let mut conn = open_raw(&path2, true).await;
    phase1_migrator().run(&mut conn).await.unwrap();
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM revoke_watermark")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    assert_eq!(count, 0);
    conn.close().await.unwrap();
    let upgraded = Store::open(&path2).await.unwrap();
    upgraded.close().await;

    // 3. Reopening a DB with both an unread namespace and a written namespace succeeds.
    let dir3 = tempfile::tempdir().unwrap();
    let path3 = dir3.path().join("mixed.sqlite3");
    let store3 = Store::open(&path3).await.unwrap();
    {
        let mut session = store3.session().await.unwrap();
        let _ = session
            .get::<serde_json::Value>(&ctx("only-read", "admin", Role::Admin), "run", "x")
            .await
            .unwrap();
        let written = ctx("written", "host", Role::Host);
        session
            .put(&written, "run", "r1", written.actor(), &json!({"id": "r1"}))
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    store3.close().await;
    let reopened3 = Store::open(&path3).await.unwrap();
    assert_eq!(watermark_of(&reopened3, "only-read").await, None);
    assert_eq!(
        watermark_of(&reopened3, "written").await,
        Some((0, ZERO_WATERMARK_DIGEST.to_owned()))
    );
    let rows: Vec<(String, i64, String)> = {
        let mut raw = open_raw(&path3, false).await;
        let fetched = sqlx::query("SELECT namespace, seq, digest FROM revoke_watermark")
            .fetch_all(&mut raw)
            .await
            .unwrap()
            .into_iter()
            .map(|r| (r.get(0), r.get(1), r.get(2)))
            .collect();
        raw.close().await.unwrap();
        fetched
    };
    assert_eq!(
        rows,
        vec![("written".to_owned(), 0, ZERO_WATERMARK_DIGEST.to_owned())]
    );
    reopened3.close().await;
}

/// plan2:D-119 / plan2:A1-21: creating a memory bank alone (with no prior
/// writes in the namespace) atomically initializes the level-0 revoke watermark
/// row via `Session::audit` in the same transaction; deleting the watermark
/// afterward refuses subsequent bank creation with zero bank rows added.
#[tokio::test]
async fn creating_a_memory_bank_alone_initializes_level_zero_watermark() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rsia.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let admin = ctx("ns-bank", "admin", Role::Admin);
    assert_eq!(watermark_of(&store, "ns-bank").await, None);

    {
        let mut session = store.session().await.unwrap();
        let created = session
            .create_memory_bank(
                &admin,
                InstanceKind::PersistentDev,
                &CreateBankRequest {
                    request_key: "bank-create-1".into(),
                    repo_id: "repo-1".into(),
                    bank_label: "main".into(),
                    data_use: DataUse::Development,
                },
            )
            .await
            .unwrap();
        assert!(!created.replayed);
        session.commit().await.unwrap();
    }
    assert_eq!(
        watermark_of(&store, "ns-bank").await,
        Some((0, ZERO_WATERMARK_DIGEST.to_owned()))
    );

    // Deleting the watermark while the bank/audit state exists refuses a second
    // bank creation and rolls back cleanly without inserting a bank or watermark.
    delete_watermark(&path, "ns-bank").await;
    {
        let mut session = store.session().await.unwrap();
        let err = session
            .create_memory_bank(
                &admin,
                InstanceKind::PersistentDev,
                &CreateBankRequest {
                    request_key: "bank-create-2".into(),
                    repo_id: "repo-2".into(),
                    bank_label: "second".into(),
                    data_use: DataUse::Development,
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, evo_storage::memory::error::MemoryError::Store(Error::Conflict(ref msg)) if msg.contains("missing source revoke watermark")),
            "{err:?}"
        );
        // Drop rolls back the transaction (including the INSERT INTO memory_banks).
    }
    assert_eq!(watermark_of(&store, "ns-bank").await, None);
    store.close().await;
    let mut raw = open_raw(&path, false).await;
    let bank_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM memory_banks WHERE namespace='ns-bank'")
            .fetch_one(&mut raw)
            .await
            .unwrap();
    assert_eq!(bank_count, 1);
    raw.close().await.unwrap();
}

/// plan2:D-119: `ensure_level0_revoke_watermark_for_write` must refuse loudly
/// (never silently succeeding or auto-committing) whenever `conn` is not inside
/// an active writable transaction: outside any transaction, inside a
/// `PRAGMA query_only = ON` transaction, or on a `read_only(true)` connection —
/// even when the namespace already holds a watermark row.
#[tokio::test]
async fn ensure_level0_revoke_watermark_for_write_refuses_outside_write_transaction() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rsia.sqlite3");
    let store = Store::open(&path).await.unwrap();
    {
        let mut session = store.session().await.unwrap();
        let existing = ctx("ns-existing", "host", Role::Host);
        session
            .put(
                &existing,
                "run",
                "r1",
                existing.actor(),
                &json!({"id":"r1"}),
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    store.close().await;

    // 1. Autocommit connection (no active transaction): refuses for BOTH a
    //    fresh namespace (without inserting) and an already-watermarked one.
    let mut conn = open_raw(&path, false).await;
    for ns in ["ns-fresh", "ns-existing"] {
        let err = ensure_level0_revoke_watermark_for_write(&mut conn, ns)
            .await
            .unwrap_err();
        assert!(
            matches!(err, Error::Conflict(ref msg) if msg.contains("active write transaction")),
            "autocommit {ns}: {err:?}"
        );
    }
    let fresh_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM revoke_watermark WHERE namespace='ns-fresh'")
            .fetch_one(&mut conn)
            .await
            .unwrap();
    assert_eq!(fresh_count, 0, "autocommit must not insert a watermark row");

    // 2. Active transaction with `PRAGMA query_only = ON`: refuses both fresh
    //    and already-watermarked namespaces.
    sqlx::query("PRAGMA query_only = ON")
        .execute(&mut conn)
        .await
        .unwrap();
    {
        let mut tx = conn.begin().await.unwrap();
        for ns in ["ns-fresh", "ns-existing"] {
            let err = ensure_level0_revoke_watermark_for_write(&mut tx, ns)
                .await
                .unwrap_err();
            assert!(
                matches!(err, Error::Conflict(ref msg) if msg.contains("writable transaction")),
                "query_only {ns}: {err:?}"
            );
        }
        tx.rollback().await.unwrap();
    }
    sqlx::query("PRAGMA query_only = OFF")
        .execute(&mut conn)
        .await
        .unwrap();

    // 3. Raw SQL `BEGIN IMMEDIATE` write transaction succeeds and participates
    //    in rollback atomically.
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut conn)
        .await
        .unwrap();
    ensure_level0_revoke_watermark_for_write(&mut conn, "ns-raw-tx")
        .await
        .unwrap();
    sqlx::query("ROLLBACK").execute(&mut conn).await.unwrap();
    let rolled_back: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM revoke_watermark WHERE namespace='ns-raw-tx'")
            .fetch_one(&mut conn)
            .await
            .unwrap();
    assert_eq!(rolled_back, 0);
    conn.close().await.unwrap();

    // 4. `read_only(true)` connection inside `conn.begin()` refuses even when
    //    the namespace already has a watermark row.
    let mut ro = SqliteConnection::connect_with(
        &SqliteConnectOptions::new()
            .filename(&path)
            .read_only(true)
            .foreign_keys(true),
    )
    .await
    .unwrap();
    let mut ro_tx = ro.begin().await.unwrap();
    assert!(
        ensure_level0_revoke_watermark_for_write(&mut ro_tx, "ns-existing")
            .await
            .is_err(),
        "read-only connection must fail even if watermark row exists"
    );
    ro_tx.rollback().await.unwrap();
    ro.close().await.unwrap();
}

/// plan2:D-119: direct object-inserting budget call reference writers
/// (`budget.rs` legacy `rsia.budget_call_ref.v1` and `typed_budget.rs` E16
/// `rsia.budget_call_e16_ref.v1`) must enforce `ensure_level0_revoke_watermark_for_write`
/// inside their transaction so deleting the namespace watermark refuses both
/// reservations atomically with zero objects or calls persisted.
#[tokio::test]
async fn budget_call_ref_and_e16_ref_writes_enforce_level_zero_watermark() {
    // 1. Legacy `rsia.budget_call_ref.v1` writer (`budget.rs`).
    {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("legacy-ref.sqlite3");
        let store = Store::open(&path).await.unwrap();
        let admin = ctx("n", "admin", Role::Admin);
        let host = ctx("n", "host", Role::Host);
        store
            .authorize_root_budget(
                &admin,
                &RootBudgetAuthorization {
                    root_budget_id: "root-legacy".into(),
                    billing_scope: "scope-legacy".into(),
                    allowed_namespaces: vec!["n".into()],
                    currency: "USD".into(),
                    pricing_version: "pv1".into(),
                    payment_subject: "owner".into(),
                    authorization_receipt_digest: hash(b"auth-legacy"),
                    per_call_cap_micros: 100,
                    total_limit_micros: 1000,
                    created_at: 1,
                },
            )
            .await
            .unwrap();
        {
            let mut s = store.session().await.unwrap();
            s.put(
                &admin,
                "run",
                "R",
                admin.actor(),
                &json!({"id": "R", "schema_version": "test.root_run.v1"}),
            )
            .await
            .unwrap();
            s.commit().await.unwrap();
        }
        delete_watermark(&path, "n").await;
        let input = BudgetArtifact::from_serializable(
            "rsia.model_request.artifact.v1",
            &json!({"request_id": "call-legacy", "source_closure": ["R"], "input": []}),
        )
        .unwrap();
        let err = store
            .reserve_budget_call_with_sources(
                &host,
                &BudgetCallReservation {
                    billing_scope: "scope-legacy".into(),
                    call_id: "call-legacy".into(),
                    dispatch_group_id: "group-legacy".into(),
                    stage: BudgetStage::Reflection,
                    actual_input_digest: input.digest.clone(),
                    request_artifact: Some(input),
                    max_cost_micros: 20,
                    lease_token: "lease-legacy".into(),
                    lease_until: 1000,
                    now: 2,
                },
                &["R".into()],
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, Error::Conflict(ref msg) if msg.contains("missing source revoke watermark")),
            "legacy budget_call_ref must refuse missing watermark: {err:?}"
        );
        store.close().await;
        let mut raw = open_raw(&path, false).await;
        let calls: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM root_budget_calls")
            .fetch_one(&mut raw)
            .await
            .unwrap();
        let refs: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM objects WHERE namespace='n' AND kind='artifact' AND id LIKE 'budget-ref-%'",
        )
        .fetch_one(&mut raw)
        .await
        .unwrap();
        assert_eq!((calls, refs), (0, 0));
        raw.close().await.unwrap();
    }

    // 2. E16 `rsia.budget_call_e16_ref.v1` writer (`typed_budget.rs`).
    {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("e16-ref.sqlite3");
        let store = Store::open(&path).await.unwrap();
        let admin = ctx("n", "import-admin", Role::Admin);
        let host = ctx("n", "host", Role::Host);
        store
            .authorize_root_budget(
                &admin,
                &RootBudgetAuthorization {
                    root_budget_id: "root-e16".into(),
                    billing_scope: "scope-e16".into(),
                    allowed_namespaces: vec!["n".into()],
                    currency: "USD".into(),
                    pricing_version: "pv1".into(),
                    payment_subject: "owner".into(),
                    authorization_receipt_digest: hash(b"auth-e16"),
                    per_call_cap_micros: 100,
                    total_limit_micros: 1000,
                    created_at: 1,
                },
            )
            .await
            .unwrap();
        let source_body = json!({
            "schema_version": "rsia.e16.import_source.v1",
            "id": "S",
            "namespace": "n",
            "owner_actor": "import-admin",
            "request_key": "request-S",
            "input_digest": hash(b"S"),
            "created_at": 1,
            "updated_at": 1,
            "source_refs": [],
            "revoke_watermark": 0,
            "payload": {"status": "prepared", "raw_blob_digest": null}
        });
        {
            let mut s = store.session().await.unwrap();
            s.put(&admin, "artifact", "S", admin.actor(), &source_body)
                .await
                .unwrap();
            s.commit().await.unwrap();
        }
        let refs = store
            .snapshot_e16_budget_sources(
                &host,
                &[TypedObjectRef {
                    kind: "artifact".into(),
                    id: "S".into(),
                }],
            )
            .await
            .unwrap();
        let input =
            BudgetArtifact::from_serializable("test.input.v1", &json!({"content": "e16-request"}))
                .unwrap();
        let request = E16BudgetRequest {
            schema_version: E16_BUDGET_REQUEST_SCHEMA.into(),
            namespace: "n".into(),
            billing_scope: "scope-e16".into(),
            call_id: "call-e16".into(),
            object_refs: refs,
            input_artifact: input.clone(),
        }
        .artifact()
        .unwrap();

        delete_watermark(&path, "n").await;
        let err = store
            .reserve_e16_budget_call(
                &host,
                &BudgetCallReservation {
                    billing_scope: "scope-e16".into(),
                    call_id: "call-e16".into(),
                    dispatch_group_id: "group-e16".into(),
                    stage: BudgetStage::Reflection,
                    actual_input_digest: input.digest,
                    request_artifact: Some(request),
                    max_cost_micros: 20,
                    lease_token: "lease-e16".into(),
                    lease_until: 1000,
                    now: 2,
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, Error::Conflict(ref msg) if msg.contains("missing source revoke watermark")),
            "E16 budget_call_ref must refuse missing watermark: {err:?}"
        );
        store.close().await;
        let mut raw = open_raw(&path, false).await;
        let calls: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM root_budget_calls")
            .fetch_one(&mut raw)
            .await
            .unwrap();
        let refs: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM objects WHERE namespace='n' AND kind='artifact' AND id LIKE 'e16-budget-ref-%'",
        )
        .fetch_one(&mut raw)
        .await
        .unwrap();
        assert_eq!((calls, refs), (0, 0));
        raw.close().await.unwrap();
    }
}
