//! Read-only storage handle for view queries (`plan2:H1-04`, `plan2:H1-09`).
//!
//! A [`ReadOnlyStore`] only opens a read-only transaction ([`ReadOnlyTx`])
//! scoped to one validated namespace. It exposes no write methods, no
//! `commit`, no internal pool/transaction/connection accessors, and no
//! `Deref`/`AsRef`/`Into` escapes to [`Store`] or [`Session`].
//!
//! Compile-time boundary checks (each `compile_fail` example is paired with a
//! `no_run` twin that differs by only the forbidden line; full `trybuild` UI
//! tests are added when `plan2:H1-09` completes):
//!
//! Positive twin (opens a read transaction):
//! ```no_run
//! # async fn check(store: &evo_storage::Store) -> evo_core::Result<()> {
//! let ro = evo_storage::views::ReadOnlyStore::from_store(store);
//! let _tx = ro.begin_read("ns_a").await?;
//! # Ok(()) }
//! ```
//!
//! Forbidden: calling `session()` on [`ReadOnlyStore`]:
//! ```compile_fail
//! # async fn check(store: &evo_storage::Store) -> evo_core::Result<()> {
//! let ro = evo_storage::views::ReadOnlyStore::from_store(store);
//! let _tx = ro.session().await?;
//! # Ok(()) }
//! ```
//!
//! Positive twin (reads one row through [`ReadOnlyTx`]):
//! ```no_run
//! # async fn check(store: &evo_storage::Store, ctx: &evo_core::Context) -> evo_core::Result<()> {
//! let ro = evo_storage::views::ReadOnlyStore::from_store(store);
//! let mut tx = ro.begin_read(ctx.namespace()).await?;
//! let _row = tx.object_row("artifact", "a1").await?;
//! # Ok(()) }
//! ```
//!
//! Forbidden: calling `put()` on [`ReadOnlyTx`]:
//! ```compile_fail
//! # async fn check(store: &evo_storage::Store, ctx: &evo_core::Context) -> evo_core::Result<()> {
//! let ro = evo_storage::views::ReadOnlyStore::from_store(store);
//! let mut tx = ro.begin_read(ctx.namespace()).await?;
//! let _row = tx.put(ctx, "artifact", "a1", "admin", &serde_json::json!({"id": "a1"})).await?;
//! # Ok(()) }
//! ```
//!
//! Positive twin (closes [`ReadOnlyTx`] via rollback):
//! ```no_run
//! # async fn check(store: &evo_storage::Store) -> evo_core::Result<()> {
//! let ro = evo_storage::views::ReadOnlyStore::from_store(store);
//! let tx = ro.begin_read("ns_a").await?;
//! tx.close().await?;
//! # Ok(()) }
//! ```
//!
//! Forbidden: calling `commit()` on [`ReadOnlyTx`]:
//! ```compile_fail
//! # async fn check(store: &evo_storage::Store) -> evo_core::Result<()> {
//! let ro = evo_storage::views::ReadOnlyStore::from_store(store);
//! let tx = ro.begin_read("ns_a").await?;
//! tx.commit().await?;
//! # Ok(()) }
//! ```
//!
//! Positive twin (clones [`ReadOnlyStore`]):
//! ```no_run
//! # fn check(store: &evo_storage::Store) {
//! let ro = evo_storage::views::ReadOnlyStore::from_store(store);
//! let _same = ro.clone();
//! # }
//! ```
//!
//! Forbidden: accessing private `pool` field on [`ReadOnlyStore`]:
//! ```compile_fail
//! # fn check(store: &evo_storage::Store) {
//! let ro = evo_storage::views::ReadOnlyStore::from_store(store);
//! let _same = &ro.pool;
//! # }
//! ```
//!
//! Forbidden: calling `pool()` on [`ReadOnlyStore`]:
//! ```compile_fail
//! # fn check(store: &evo_storage::Store) {
//! let mut ro = evo_storage::views::ReadOnlyStore::from_store(store);
//! let _same = ro.pool();
//! # }
//! ```
//!
//! Forbidden: calling `into_pool()` on [`ReadOnlyStore`]:
//! ```compile_fail
//! # fn check(store: &evo_storage::Store) {
//! let mut ro = evo_storage::views::ReadOnlyStore::from_store(store);
//! let _same = ro.into_pool();
//! # }
//! ```
//!
//! Positive twin (reads namespace from [`ReadOnlyTx`]):
//! ```no_run
//! # fn check(tx: &mut evo_storage::views::ReadOnlyTx) {
//! let _value = tx.namespace();
//! # }
//! ```
//!
//! Forbidden: accessing private `tx` field on [`ReadOnlyTx`]:
//! ```compile_fail
//! # fn check(tx: &mut evo_storage::views::ReadOnlyTx) {
//! let _value = &tx.tx;
//! # }
//! ```
//!
//! Forbidden: calling `transaction()` on [`ReadOnlyTx`]:
//! ```compile_fail
//! # fn check(tx: &mut evo_storage::views::ReadOnlyTx) {
//! let _value = tx.transaction();
//! # }
//! ```
//!
//! Forbidden: calling `connection()` on [`ReadOnlyTx`]:
//! ```compile_fail
//! # fn check(tx: &mut evo_storage::views::ReadOnlyTx) {
//! let _value = tx.connection();
//! # }
//! ```
//!
//! Positive twin (borrowing [`ReadOnlyStore`]):
//! ```no_run
//! # fn check(store: &evo_storage::Store) {
//! let ro = evo_storage::views::ReadOnlyStore::from_store(store);
//! let _borrowed: &evo_storage::views::ReadOnlyStore = &ro;
//! # }
//! ```
//!
//! Forbidden: dereferencing [`ReadOnlyStore`] into [`Store`]:
//! ```compile_fail
//! # fn check(store: &evo_storage::Store) {
//! let ro = evo_storage::views::ReadOnlyStore::from_store(store);
//! let _borrowed: &evo_storage::Store = &*ro;
//! # }
//! ```
//!
//! Positive twin (identity `Into` on [`ReadOnlyStore`]):
//! ```no_run
//! # fn check(store: &evo_storage::Store) {
//! let ro = evo_storage::views::ReadOnlyStore::from_store(store);
//! let _converted: evo_storage::views::ReadOnlyStore = ro.into();
//! # }
//! ```
//!
//! Forbidden: converting [`ReadOnlyStore`] into [`Store`]:
//! ```compile_fail
//! # fn check(store: &evo_storage::Store) {
//! let ro = evo_storage::views::ReadOnlyStore::from_store(store);
//! let _converted: evo_storage::Store = ro.into();
//! # }
//! ```
//!
//! Forbidden: borrowing `SqlitePool` via `AsRef` from [`ReadOnlyStore`]:
//! ```compile_fail
//! # fn check(store: &evo_storage::Store) {
//! let ro = evo_storage::views::ReadOnlyStore::from_store(store);
//! let _converted: &evo_storage::sqlx::SqlitePool = ro.as_ref();
//! # }
//! ```
//!
//! Forbidden: dereferencing [`ReadOnlyStore`] into `SqlitePool`:
//! ```compile_fail
//! # fn check(store: &evo_storage::Store) {
//! let ro = evo_storage::views::ReadOnlyStore::from_store(store);
//! let _borrowed: &evo_storage::sqlx::SqlitePool = &*ro;
//! # }
//! ```
//!
//! Positive twin (identity `Into` on [`ReadOnlyTx`]):
//! ```no_run
//! # fn check(tx: evo_storage::views::ReadOnlyTx) {
//! let _converted: evo_storage::views::ReadOnlyTx = tx.into();
//! # }
//! ```
//!
//! Forbidden: converting [`ReadOnlyTx`] into [`Session`]:
//! ```compile_fail
//! # fn check(tx: evo_storage::views::ReadOnlyTx) {
//! let _converted: evo_storage::Session = tx.into();
//! # }
//! ```
//!
//! Positive twin (borrowing [`ReadOnlyTx`]):
//! ```no_run
//! # fn check(tx: &evo_storage::views::ReadOnlyTx) {
//! let _borrowed: &evo_storage::views::ReadOnlyTx = tx;
//! # }
//! ```
//!
//! Forbidden: dereferencing [`ReadOnlyTx`] into [`Session`]:
//! ```compile_fail
//! # fn check(tx: &evo_storage::views::ReadOnlyTx) {
//! let _borrowed: &evo_storage::Session = &*tx;
//! # }
//! ```
//!
//! Positive twin (mutably borrowing [`ReadOnlyTx`]):
//! ```no_run
//! # fn check(tx: &mut evo_storage::views::ReadOnlyTx) {
//! let _borrowed: &mut evo_storage::views::ReadOnlyTx = tx;
//! # }
//! ```
//!
//! Forbidden: borrowing `SqliteConnection` via `AsMut` from [`ReadOnlyTx`]:
//! ```compile_fail
//! # fn check(tx: &mut evo_storage::views::ReadOnlyTx) {
//! let _borrowed: &mut evo_storage::sqlx::SqliteConnection = tx.as_mut();
//! # }
//! ```
//!
//! Positive twin (`evo_core::Role::Admin` exists):
//! ```no_run
//! # fn check() {
//! let _role = evo_core::Role::Admin;
//! # }
//! ```
//!
//! Forbidden: `evo_core::Role` does not carry an `Observer` variant (`plan2:H1-09`):
//! ```compile_fail
//! # fn check() {
//! let _role = evo_core::Role::Observer;
//! # }
//! ```

use crate::{ObjectRowSnapshot, Store, internal};
use evo_core::{Result, identifier};
use sqlx::{Row, Sqlite, SqlitePool, Transaction};
use std::fmt;

/// Read-only view handle derived from a [`Store`].
///
/// # Concurrency and lifetime discipline
///
/// [`Store`] owns a single pooled SQLite connection (`max_connections(1)`).
/// While a [`ReadOnlyTx`] opened from this handle is alive, any
/// [`Store::session`] or nested [`ReadOnlyStore::begin_read`] on the **same**
/// [`Store`] waits for that single connection and fails with
/// [`evo_core::Error::Internal`] once the pool acquire timeout (~30 s) elapses.
///
/// Callers must finish all database reads, call [`ReadOnlyTx::close`] (or drop
/// the transaction), and **only then** run CPU-intensive work such as diff
/// computation. Never nest [`ReadOnlyStore::begin_read`] on the same [`Store`],
/// and never hold a [`ReadOnlyTx`] across long-running computation.
#[derive(Clone)]
pub struct ReadOnlyStore {
    pool: SqlitePool,
}

impl fmt::Debug for ReadOnlyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReadOnlyStore { .. }")
    }
}

impl ReadOnlyStore {
    /// Wrap a [`Store`] in a read-only handle that can only open read
    /// transactions. Never exposes the underlying pool, [`Store`], or write
    /// [`crate::Session`].
    pub fn from_store(store: &Store) -> Self {
        Self {
            pool: store.pool.clone(),
        }
    }

    /// Begin a namespace-scoped read-only transaction pinned immediately to
    /// the current SQLite WAL snapshot.
    ///
    /// Because [`Store`] uses a single connection (`max_connections(1)`),
    /// callers must not nest `begin_read` calls on the same [`Store`] and must
    /// [`ReadOnlyTx::close`] (or drop) the transaction before starting any
    /// write session or CPU-heavy computation (such as unified diffing).
    pub async fn begin_read(&self, namespace: &str) -> Result<ReadOnlyTx> {
        identifier(namespace)?;
        let mut tx = self
            .pool
            .begin_with("BEGIN DEFERRED")
            .await
            .map_err(internal)?;
        // Acquire the WAL read mark immediately so concurrent writes committed
        // after `begin_read` (even before the caller's first query) never leak
        // into this snapshot.
        let _: Option<i64> = sqlx::query_scalar("SELECT 1 FROM sqlite_master LIMIT 1")
            .fetch_optional(&mut *tx)
            .await
            .map_err(internal)?;
        Ok(ReadOnlyTx {
            tx,
            namespace: namespace.to_owned(),
        })
    }
}

/// One namespace-scoped read-only transaction pinned to a single SQLite WAL snapshot.
///
/// Holds the single pooled connection of its parent [`Store`] until
/// [`ReadOnlyTx::close`] is awaited or the handle is dropped. Read the needed
/// rows, close the transaction, and only then run CPU-heavy work such as diff
/// formatting; never nest read transactions or perform long computation while
/// holding this handle.
pub struct ReadOnlyTx {
    tx: Transaction<'static, Sqlite>,
    namespace: String,
}

impl fmt::Debug for ReadOnlyTx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadOnlyTx")
            .field("namespace", &self.namespace)
            .finish_non_exhaustive()
    }
}

impl ReadOnlyTx {
    /// The validated namespace this read transaction is bound to.
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// Fetch one object row in the bound namespace by primary key `(namespace, kind, id)`.
    pub async fn object_row(&mut self, kind: &str, id: &str) -> Result<Option<ObjectRowSnapshot>> {
        identifier(kind)?;
        identifier(id)?;
        let row = sqlx::query(
            "SELECT rowid, id, owner, body FROM objects WHERE namespace = ?1 AND kind = ?2 AND id = ?3",
        )
        .bind(&self.namespace)
        .bind(kind)
        .bind(id)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(internal)?;
        row.map(|row| {
            Ok(ObjectRowSnapshot {
                rowid: row.try_get("rowid").map_err(internal)?,
                id: row.try_get("id").map_err(internal)?,
                owner: row.try_get("owner").map_err(internal)?,
                body: row.try_get("body").map_err(internal)?,
            })
        })
        .transpose()
    }

    /// Count object rows of `kind` in the bound namespace using the primary key prefix.
    pub async fn count_objects(&mut self, kind: &str) -> Result<i64> {
        identifier(kind)?;
        sqlx::query_scalar("SELECT COUNT(*) FROM objects WHERE namespace = ?1 AND kind = ?2")
            .bind(&self.namespace)
            .bind(kind)
            .fetch_one(&mut *self.tx)
            .await
            .map_err(internal)
    }

    /// Explicitly roll back and close the read-only transaction without ever committing.
    pub async fn close(self) -> Result<()> {
        self.tx.rollback().await.map_err(internal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use evo_core::{Context, Error, Role, hash};
    use serde_json::json;

    async fn persistent_state_digest(store: &Store) -> String {
        let mut conn = store.pool.acquire().await.unwrap();
        let tables: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master
             WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE 'skill_fts%'
             ORDER BY name",
        )
        .fetch_all(&mut *conn)
        .await
        .unwrap();
        let mut summary = String::new();
        for table in tables {
            let pragma = format!("PRAGMA table_info(\"{table}\")");
            let cols: Vec<String> = sqlx::query(sqlx::AssertSqlSafe(pragma))
                .fetch_all(&mut *conn)
                .await
                .unwrap()
                .into_iter()
                .map(|r| r.try_get::<String, _>("name").unwrap())
                .collect();
            let select_cols = cols
                .iter()
                .map(|c| format!("quote(\"{c}\")"))
                .collect::<Vec<_>>()
                .join(" || ',' || ");
            let order_cols = cols
                .iter()
                .map(|c| format!("\"{c}\""))
                .collect::<Vec<_>>()
                .join(", ");
            let sql = format!("SELECT {select_cols} FROM \"{table}\" ORDER BY {order_cols}");
            let rows: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
                .fetch_all(&mut *conn)
                .await
                .unwrap();
            summary.push_str(&format!("{table}:{}:", rows.len()));
            for row in rows {
                summary.push_str(&row);
                summary.push('\n');
            }
        }
        hash(summary.as_bytes())
    }

    async fn seed_artifact(store: &Store, ns: &str, id: &str, payload: &str) {
        let ctx = Context::new(ns, "admin_1", Role::Admin).unwrap();
        let mut session = store.session().await.unwrap();
        session
            .put(
                &ctx,
                "artifact",
                id,
                "admin_1",
                &json!({"id": id, "payload": payload}),
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }

    #[tokio::test]
    async fn two_reads_on_one_handle_see_same_snapshot_across_concurrent_writes() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("state.sqlite3");
        let reader_store = Store::open(&db).await.unwrap();
        let writer_store = Store::open(&db).await.unwrap();

        seed_artifact(&writer_store, "ns_a", "art_1", "v1").await;
        seed_artifact(&writer_store, "ns_b", "art_other", "secret_b").await;

        let ro = ReadOnlyStore::from_store(&reader_store);
        let mut tx = ro.begin_read("ns_a").await.unwrap();

        let first = tx.object_row("artifact", "art_1").await.unwrap().unwrap();
        assert!(first.body.contains("\"v1\""));
        assert_eq!(tx.count_objects("artifact").await.unwrap(), 1);
        assert!(tx.object_row("artifact", "art_2").await.unwrap().is_none());

        // Commit both an update and a new insert from a second connection while tx is open.
        seed_artifact(&writer_store, "ns_a", "art_1", "v2_updated").await;
        seed_artifact(&writer_store, "ns_a", "art_2", "new_row").await;

        // Second read on the same transaction must still observe the original snapshot.
        let second = tx.object_row("artifact", "art_1").await.unwrap().unwrap();
        assert_eq!(second.body, first.body);
        assert_eq!(tx.count_objects("artifact").await.unwrap(), 1);
        assert!(tx.object_row("artifact", "art_2").await.unwrap().is_none());
        tx.close().await.unwrap();

        // A fresh read transaction sees the committed writes.
        let mut tx2 = ro.begin_read("ns_a").await.unwrap();
        let updated = tx2.object_row("artifact", "art_1").await.unwrap().unwrap();
        assert!(updated.body.contains("\"v2_updated\""));
        assert_eq!(tx2.count_objects("artifact").await.unwrap(), 2);
        assert!(tx2.object_row("artifact", "art_2").await.unwrap().is_some());
        tx2.close().await.unwrap();

        writer_store.close().await;
        reader_store.close().await;
    }

    #[tokio::test]
    async fn snapshot_is_pinned_at_begin_read_before_first_query() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("state.sqlite3");
        let reader_store = Store::open(&db).await.unwrap();
        let writer_store = Store::open(&db).await.unwrap();

        seed_artifact(&writer_store, "ns_a", "art_1", "before").await;

        let ro = ReadOnlyStore::from_store(&reader_store);
        let mut tx = ro.begin_read("ns_a").await.unwrap();

        // Write after begin_read but BEFORE the first caller query on tx.
        seed_artifact(&writer_store, "ns_a", "art_late", "after").await;

        assert!(tx.object_row("artifact", "art_1").await.unwrap().is_some());
        assert!(
            tx.object_row("artifact", "art_late")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(tx.count_objects("artifact").await.unwrap(), 1);
        tx.close().await.unwrap();

        writer_store.close().await;
        reader_store.close().await;
    }

    #[tokio::test]
    async fn other_namespace_rows_are_invisible_and_invalid_inputs_refused() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("state.sqlite3");
        let store = Store::open(&db).await.unwrap();

        seed_artifact(&store, "ns_a", "shared_id", "from_a").await;
        seed_artifact(&store, "ns_b", "shared_id", "from_b").await;
        seed_artifact(&store, "ns_b", "only_in_b", "secret_b").await;

        let ro = ReadOnlyStore::from_store(&store);
        assert!(matches!(ro.begin_read("").await, Err(Error::Invalid(_))));
        assert!(matches!(
            ro.begin_read("ns/bad").await,
            Err(Error::Invalid(_))
        ));
        assert!(matches!(
            ro.begin_read("ns\0a").await,
            Err(Error::Invalid(_))
        ));

        let before = persistent_state_digest(&store).await;
        let mut tx = ro.begin_read("ns_a").await.unwrap();
        assert_eq!(tx.namespace(), "ns_a");
        let row = tx
            .object_row("artifact", "shared_id")
            .await
            .unwrap()
            .unwrap();
        assert!(row.body.contains("\"from_a\""));
        assert!(!row.body.contains("\"from_b\""));
        assert!(
            tx.object_row("artifact", "only_in_b")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(tx.count_objects("artifact").await.unwrap(), 1);
        assert!(matches!(
            tx.object_row("artifact", "bad/id").await,
            Err(Error::Invalid(_))
        ));
        assert!(matches!(
            tx.object_row("bad/kind", "shared_id").await,
            Err(Error::Invalid(_))
        ));
        assert!(matches!(
            tx.count_objects("bad/kind").await,
            Err(Error::Invalid(_))
        ));
        tx.close().await.unwrap();
        let after = persistent_state_digest(&store).await;
        assert_eq!(
            before, after,
            "read-only transaction must perform zero writes"
        );

        store.close().await;
    }

    #[tokio::test]
    async fn queries_use_primary_key_without_table_scan_or_temp_btree() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("state.sqlite3");
        let store = Store::open(&db).await.unwrap();
        seed_artifact(&store, "ns_a", "art_1", "v1").await;

        let mut conn = store.pool.acquire().await.unwrap();
        for sql in [
            "EXPLAIN QUERY PLAN SELECT rowid, id, owner, body FROM objects WHERE namespace = ?1 AND kind = ?2 AND id = ?3",
            "EXPLAIN QUERY PLAN SELECT COUNT(*) FROM objects WHERE namespace = ?1 AND kind = ?2",
        ] {
            let details: Vec<String> = sqlx::query(sql)
                .bind("ns_a")
                .bind("artifact")
                .bind("art_1")
                .fetch_all(&mut *conn)
                .await
                .unwrap()
                .into_iter()
                .map(|r| r.try_get::<String, _>("detail").unwrap())
                .collect();
            let joined = details.join(" | ");
            assert!(
                !joined.contains("SCAN objects")
                    && !joined.contains("USE TEMP B-TREE")
                    && !joined.contains("AUTOMATIC"),
                "unexpected query plan: {joined}"
            );
        }
        drop(conn);
        store.close().await;
    }

    #[tokio::test]
    async fn same_store_blocks_write_and_nested_read_until_close_or_drop() {
        use std::time::Duration;

        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("state.sqlite3");
        let store = Store::open(&db).await.unwrap();
        seed_artifact(&store, "ns_a", "art_0", "initial").await;

        let ro = ReadOnlyStore::from_store(&store);
        let mut tx = ro.begin_read("ns_a").await.unwrap();
        assert!(tx.object_row("artifact", "art_0").await.unwrap().is_some());

        // Single-connection Store: both a write session and a nested read wait while tx is open.
        assert!(
            tokio::time::timeout(Duration::from_millis(120), store.session())
                .await
                .is_err(),
            "Store::session() must wait while ReadOnlyTx holds the single connection"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(120), ro.begin_read("ns_a"))
                .await
                .is_err(),
            "nested begin_read() on the same Store must wait while ReadOnlyTx is open"
        );

        // Closing the read transaction releases the connection immediately for writes.
        tx.close().await.unwrap();
        let ctx = Context::new("ns_a", "admin_1", Role::Admin).unwrap();
        let mut session = tokio::time::timeout(Duration::from_secs(2), store.session())
            .await
            .expect("Store::session() must succeed after ReadOnlyTx::close()")
            .unwrap();
        session
            .put(
                &ctx,
                "artifact",
                "art_after_close",
                "admin_1",
                &json!({"id": "art_after_close", "v": 1}),
            )
            .await
            .unwrap();
        session.commit().await.unwrap();

        // Dropping a ReadOnlyTx without calling close() also releases the connection for writes.
        let tx2 = ro.begin_read("ns_a").await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(120), store.session())
                .await
                .is_err(),
            "Store::session() must wait while second ReadOnlyTx is open"
        );
        drop(tx2);

        let mut session2 = tokio::time::timeout(Duration::from_secs(2), store.session())
            .await
            .expect("Store::session() must succeed after ReadOnlyTx is dropped")
            .unwrap();
        session2
            .put(
                &ctx,
                "artifact",
                "art_after_drop",
                "admin_1",
                &json!({"id": "art_after_drop", "v": 2}),
            )
            .await
            .unwrap();
        session2.commit().await.unwrap();

        let mut verify = ro.begin_read("ns_a").await.unwrap();
        assert!(
            verify
                .object_row("artifact", "art_after_close")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            verify
                .object_row("artifact", "art_after_drop")
                .await
                .unwrap()
                .is_some()
        );
        verify.close().await.unwrap();
        store.close().await;
    }

    #[tokio::test]
    async fn debug_formatting_hides_pool_and_transaction_internals() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("state.sqlite3");
        let store = Store::open(&db).await.unwrap();
        let ro = ReadOnlyStore::from_store(&store);

        let ro_debug = format!("{ro:?}");
        assert_eq!(ro_debug, "ReadOnlyStore { .. }");
        assert!(!ro_debug.contains("Pool"));
        assert!(!ro_debug.contains("Sqlite"));

        let tx = ro.begin_read("ns_a").await.unwrap();
        let tx_debug = format!("{tx:?}");
        assert_eq!(tx_debug, "ReadOnlyTx { namespace: \"ns_a\", .. }");
        assert!(!tx_debug.contains("Transaction"));
        assert!(!tx_debug.contains("Sqlite"));
        tx.close().await.unwrap();

        store.close().await;
    }
}
