//! Read-only storage handle for view queries (`plan2:H1-04`, `plan2:H1-09`).
//!
//! A [`ReadOnlyStore`] only opens a read-only transaction ([`ReadOnlyTx`])
//! scoped to one validated namespace. It exposes no write methods, no
//! `commit`, no internal pool/transaction/connection accessors, and no
//! `Deref`/`AsRef`/`Into` escapes to [`Store`] or [`Session`].
//!
//! Compile-time boundary checks (`plan2:H1-09`): each `compile_fail` doctest is
//! paired with a `no_run` positive twin that differs only by the forbidden
//! operation and is executed by `cargo test --doc`:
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
//! Forbidden: calling `put_edge()` on [`ReadOnlyTx`]:
//! ```compile_fail
//! # async fn check(store: &evo_storage::Store, ctx: &evo_core::Context) -> evo_core::Result<()> {
//! let ro = evo_storage::views::ReadOnlyStore::from_store(store);
//! let mut tx = ro.begin_read(ctx.namespace()).await?;
//! tx.put_edge(ctx, "artifact", "a1", "run", "r1").await?;
//! # Ok(()) }
//! ```
//!
//! Forbidden: calling `audit()` on [`ReadOnlyTx`]:
//! ```compile_fail
//! # async fn check(store: &evo_storage::Store, ctx: &evo_core::Context) -> evo_core::Result<()> {
//! let ro = evo_storage::views::ReadOnlyStore::from_store(store);
//! let mut tx = ro.begin_read(ctx.namespace()).await?;
//! tx.audit(ctx, "op", "e1").await?;
//! # Ok(()) }
//! ```
//!
//! Forbidden: calling `bump_watermark()` on [`ReadOnlyTx`]:
//! ```compile_fail
//! # async fn check(store: &evo_storage::Store, ctx: &evo_core::Context) -> evo_core::Result<()> {
//! let ro = evo_storage::views::ReadOnlyStore::from_store(store);
//! let mut tx = ro.begin_read(ctx.namespace()).await?;
//! let _seq = tx.bump_watermark(ctx, "0000000000000000000000000000000000000000000000000000000000000000").await?;
//! # Ok(()) }
//! ```
//!
//! Forbidden: calling `delete_stale_finding_acks_in_namespace()` on [`ReadOnlyTx`]:
//! ```compile_fail
//! # async fn check(store: &evo_storage::Store, ctx: &evo_core::Context) -> evo_core::Result<()> {
//! let ro = evo_storage::views::ReadOnlyStore::from_store(store);
//! let mut tx = ro.begin_read(ctx.namespace()).await?;
//! let _deleted = tx.delete_stale_finding_acks_in_namespace(ctx.namespace(), &std::collections::BTreeSet::new()).await?;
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

use crate::budget::BudgetStage;
use crate::capacity::{
    events as capacity_events_in_tx, instance_capacity_explain_sqls, runs as capacity_runs_in_tx,
    skills as capacity_skills_in_tx,
};
use crate::lifecycle::parse_strict_json;
use crate::revocation::{
    RevocationFinding, revocation_dependency as revocation_dependency_in_tx,
    revocation_upstream_in_tx,
};
use crate::routing::check_registration;
use crate::{
    AuditChainCache, ManagementJobState, ObjectRowSnapshot, Session, Store, VersionedManagementJob,
    has_role_audit_witness_in_tx, internal, management_job_from_value,
};
use evo_core::capacity::{CapacityLimits, MAX_EVENTS, MAX_MEMORY_RECORDS, MAX_SKILLS};
use evo_core::evaluation::{OptimizationStage, RootStageBudgetPlanV1, money_micros};
use evo_core::routing::{RoutingPolicy, RoutingStage, ServicePrice, StageRoute, price_set_version};
use evo_core::{Context, Error, Result, identifier};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{Row, Sqlite, SqlitePool, Transaction};
use std::collections::{BTreeMap, BTreeSet};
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
    audit_chain: AuditChainCache,
    limits: CapacityLimits,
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
            audit_chain: store.audit_chain.clone(),
            limits: store.limits(),
        }
    }

    /// The store's configured capacity bounds.
    pub fn limits(&self) -> CapacityLimits {
        self.limits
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
            audit_chain: self.audit_chain.clone(),
            limits: self.limits,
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
    audit_chain: AuditChainCache,
    limits: CapacityLimits,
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

    /// The store's configured capacity bounds.
    pub fn limits(&self) -> CapacityLimits {
        self.limits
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

    /// Fetch and strictly parse one object's JSON body (rejecting duplicate
    /// keys or trailing tokens) by primary key `(namespace, kind, id)`.
    pub async fn strict_object_json(&mut self, kind: &str, id: &str) -> Result<Option<Value>> {
        let Some(row) = self.object_row(kind, id).await? else {
            return Ok(None);
        };
        let value = parse_strict_json(&row.body)
            .map_err(|_| Error::Conflict("stored object body is not strict JSON".into()))?;
        Ok(Some(value))
    }

    /// Verify a role-scoped audit content witness inside this read-only
    /// snapshot (`plan2:H1-10`).
    pub async fn has_role_audit_witness(
        &mut self,
        role: evo_core::Role,
        operation: &str,
        entity: &str,
    ) -> Result<bool> {
        has_role_audit_witness_in_tx(
            &mut self.tx,
            &self.audit_chain,
            &self.namespace,
            role,
            operation,
            entity,
        )
        .await
    }

    /// First-stage revocation check on `(kind, id)` itself (`plan2:H1-05`, `plan2:H1-10`).
    pub async fn revocation_dependency(
        &mut self,
        kind: &str,
        id: &str,
    ) -> Result<Option<RevocationFinding>> {
        revocation_dependency_in_tx(&mut self.tx, &self.namespace, kind, id).await
    }

    /// Second-stage revocation check across the upstream dependency closure
    /// (`plan2:H1-05`, `plan2:H1-10`).
    pub async fn revocation_upstream(
        &mut self,
        roots: &[(String, String)],
        limit: usize,
    ) -> Result<Option<RevocationFinding>> {
        revocation_upstream_in_tx(&mut self.tx, &self.namespace, roots, limit).await
    }

    /// Read the namespace's current source-revocation watermark (`plan2:H1-10`).
    pub async fn watermark(&mut self) -> Result<Option<(i64, String)>> {
        let row = sqlx::query("SELECT seq, digest FROM revoke_watermark WHERE namespace = ?1")
            .bind(&self.namespace)
            .fetch_optional(&mut *self.tx)
            .await
            .map_err(internal)?;
        match row {
            Some(r) => Ok(Some((
                r.try_get("seq").map_err(internal)?,
                r.try_get("digest").map_err(internal)?,
            ))),
            None => Ok(None),
        }
    }

    /// Page management jobs (`rsia.management_job.v1` / `.v2`) in descending
    /// `(created_at, job_id)` order using two-step keyset range queries (`Q1`
    /// same `created_at` + `Q2` strictly earlier `created_at`) against the
    /// `objects_view_job*` partial indexes (`plan2:H1-04`, `plan2:H1-06`).
    pub async fn list_management_jobs(
        &mut self,
        state: Option<&str>,
        operation: Option<&str>,
        after: Option<(i64, &str)>,
        limit: usize,
    ) -> Result<Vec<ViewJobRow>> {
        if let Some(state) = state {
            validate_job_state_filter(state)?;
        }
        if let Some(operation) = operation {
            validate_bounded_filter_text(operation)?;
        }
        if limit == 0 {
            return Ok(Vec::new());
        }
        if limit > 101 {
            return Err(Error::Invalid("view_bound_exceeded".into()));
        }
        let raw_rows: Vec<(String, String)> = match after {
            None => {
                fetch_jobs_first_page(&mut self.tx, &self.namespace, state, operation, limit)
                    .await?
            }
            Some((last_created_at, last_id)) => {
                let mut rows = fetch_jobs_q1(
                    &mut self.tx,
                    &self.namespace,
                    state,
                    operation,
                    last_created_at,
                    last_id,
                    limit,
                )
                .await?;
                if rows.len() < limit {
                    let remaining = limit - rows.len();
                    let q2 = fetch_jobs_q2(
                        &mut self.tx,
                        &self.namespace,
                        state,
                        operation,
                        last_created_at,
                        remaining,
                    )
                    .await?;
                    rows.extend(q2);
                }
                rows
            }
        };

        let mut out = Vec::with_capacity(raw_rows.len());
        for (row_id, body) in raw_rows {
            let value: Value = serde_json::from_str(&body)
                .map_err(|_| Error::Conflict("management_job_invalid_shape".into()))?;
            let versioned = management_job_from_value(value)?;
            let row = view_job_row_from_versioned(versioned, &row_id)?;
            out.push(row);
        }
        Ok(out)
    }

    /// Inspect `EXPLAIN QUERY PLAN` for every SQL variant used by
    /// [`Self::list_management_jobs`] (`plan2:H1-06`).
    pub async fn explain_management_jobs_plans(&mut self) -> Result<Vec<(&'static str, String)>> {
        let mut plans = Vec::with_capacity(12);
        let cases: [(&'static str, Option<&str>, Option<&str>); 4] = [
            ("all", None, None),
            ("state", Some("failed"), None),
            ("operation", None, Some("backup.create")),
            ("state+operation", Some("failed"), Some("backup.create")),
        ];
        for (tag, state, operation) in cases {
            let p1 = explain_jobs_query(
                &mut self.tx,
                &self.namespace,
                state,
                operation,
                JobsStep::First,
            )
            .await?;
            plans.push((
                match tag {
                    "all" => "jobs_all_p1",
                    "state" => "jobs_state_p1",
                    "operation" => "jobs_op_p1",
                    _ => "jobs_state_op_p1",
                },
                p1,
            ));
            let q1 = explain_jobs_query(
                &mut self.tx,
                &self.namespace,
                state,
                operation,
                JobsStep::Q1,
            )
            .await?;
            plans.push((
                match tag {
                    "all" => "jobs_all_q1",
                    "state" => "jobs_state_q1",
                    "operation" => "jobs_op_q1",
                    _ => "jobs_state_op_q1",
                },
                q1,
            ));
            let q2 = explain_jobs_query(
                &mut self.tx,
                &self.namespace,
                state,
                operation,
                JobsStep::Q2,
            )
            .await?;
            plans.push((
                match tag {
                    "all" => "jobs_all_q2",
                    "state" => "jobs_state_q2",
                    "operation" => "jobs_op_q2",
                    _ => "jobs_state_op_q2",
                },
                q2,
            ));
        }
        Ok(plans)
    }

    /// Page root budget summaries for the bound namespace in ascending
    /// `billing_scope` order using the `root_budget_namespaces_ns` covering
    /// index, together with the namespace's active routing binding read in the
    /// same transaction (`plan2:H1-04`, `plan2:H1-06`, `plan2:D-121`).
    pub async fn list_budget_summaries(
        &mut self,
        billing_scope: Option<&str>,
        after_scope: Option<&str>,
        limit: usize,
    ) -> Result<ViewBudgetSummaryPage> {
        if let Some(scope) = billing_scope {
            validate_bounded_filter_text(scope)?;
        }
        if limit > 101 {
            return Err(Error::Invalid("view_bound_exceeded".into()));
        }

        let routing_binding = read_routing_binding_in_tx(&mut self.tx, &self.namespace).await?;
        if limit == 0 {
            return Ok(ViewBudgetSummaryPage {
                rows: Vec::new(),
                routing_binding,
            });
        }

        let scopes: Vec<String> = match (billing_scope, after_scope) {
            (Some(scope), Some(after)) if scope <= after => Vec::new(),
            (Some(scope), _) => sqlx::query_scalar(BUDGET_SCOPES_EXACT_SQL)
                .bind(&self.namespace)
                .bind(scope)
                .fetch_all(&mut *self.tx)
                .await
                .map_err(internal)?,
            (None, None) => sqlx::query_scalar(BUDGET_SCOPES_FIRST_SQL)
                .bind(&self.namespace)
                .bind(limit as i64)
                .fetch_all(&mut *self.tx)
                .await
                .map_err(internal)?,
            (None, Some(after)) => sqlx::query_scalar(BUDGET_SCOPES_AFTER_SQL)
                .bind(&self.namespace)
                .bind(after)
                .bind(limit as i64)
                .fetch_all(&mut *self.tx)
                .await
                .map_err(internal)?,
        };

        let mut rows = Vec::with_capacity(scopes.len());
        for scope in scopes {
            let row = read_budget_summary_row_in_tx(&mut self.tx, &scope).await?;
            rows.push(row);
        }

        Ok(ViewBudgetSummaryPage {
            rows,
            routing_binding,
        })
    }

    /// Inspect `EXPLAIN QUERY PLAN` for every SQL statement used by
    /// [`Self::list_budget_summaries`] (`plan2:H1-06`).
    pub async fn explain_budget_summary_plans(&mut self) -> Result<Vec<(&'static str, String)>> {
        let mut plans = Vec::with_capacity(9);
        plans.push((
            "budget_scopes_first",
            explain_sql(
                &mut self.tx,
                BUDGET_SCOPES_FIRST_SQL,
                &[BindVal::Text(&self.namespace), BindVal::Int(26)],
            )
            .await?,
        ));
        plans.push((
            "budget_scopes_after",
            explain_sql(
                &mut self.tx,
                BUDGET_SCOPES_AFTER_SQL,
                &[
                    BindVal::Text(&self.namespace),
                    BindVal::Text("scope-000"),
                    BindVal::Int(26),
                ],
            )
            .await?,
        ));
        plans.push((
            "budget_scopes_exact",
            explain_sql(
                &mut self.tx,
                BUDGET_SCOPES_EXACT_SQL,
                &[BindVal::Text(&self.namespace), BindVal::Text("scope-000")],
            )
            .await?,
        ));
        plans.push((
            "budget_root_pk",
            explain_sql(
                &mut self.tx,
                BUDGET_ROOT_PK_SQL,
                &[BindVal::Text("scope-000")],
            )
            .await?,
        ));
        plans.push((
            "budget_limit_amend_count",
            explain_sql(
                &mut self.tx,
                BUDGET_LIMIT_AMEND_COUNT_SQL,
                &[BindVal::Text("scope-000")],
            )
            .await?,
        ));
        plans.push((
            "budget_stage_plan_latest",
            explain_sql(
                &mut self.tx,
                BUDGET_STAGE_PLAN_LATEST_SQL,
                &[BindVal::Text("scope-000")],
            )
            .await?,
        ));
        plans.push((
            "budget_stage_calls_scan_pk",
            explain_sql(
                &mut self.tx,
                BUDGET_STAGE_CALLS_SQL,
                &[BindVal::Text("scope-000"), BindVal::Text("")],
            )
            .await?,
        ));
        if let Some(plan) = explain_sql_optional_table(
            &mut self.tx,
            ROUTING_BINDING_LATEST_SQL,
            &[BindVal::Text(&self.namespace)],
        )
        .await?
        {
            plans.push(("routing_binding_latest", plan));
            plans.push((
                "routing_policy_pk",
                explain_sql(
                    &mut self.tx,
                    ROUTING_POLICY_PK_SQL,
                    &[
                        BindVal::Text(&self.namespace),
                        BindVal::Text(
                            "0000000000000000000000000000000000000000000000000000000000000000",
                        ),
                    ],
                )
                .await?,
            ));
            plans.push((
                "routing_service_pk",
                explain_sql(
                    &mut self.tx,
                    ROUTING_SERVICE_PK_SQL,
                    &[BindVal::Text(&self.namespace), BindVal::Text("svc-1")],
                )
                .await?,
            ));
        }
        Ok(plans)
    }

    /// Collect all bounded read-only inputs for `view.findings.list` in this
    /// single snapshot (`plan2:AM-54`, `plan2:D-95`, `plan2:D-111`,
    /// `plan2:H3-01`, `plan2:H3-02`, `plan2:H3-03`).
    pub async fn collect_findings_inputs(
        &mut self,
        as_of_ms: i64,
        operations: &[&str],
    ) -> Result<FindingsInputs> {
        collect_findings_inputs_in_tx(
            &mut self.tx,
            &self.namespace,
            self.limits,
            as_of_ms,
            operations,
        )
        .await
    }

    /// Read and strictly validate one `rsia.finding_ack.v1` record by primary
    /// key `("artifact", "fack-<finding_key>")` inside this read-only snapshot
    /// (`plan2:H3-01`, `plan2:H3-04`, `plan2:D-121`).
    pub async fn read_finding_ack(
        &mut self,
        finding_key: &str,
        expected_kind: &str,
    ) -> Result<Option<FindingAckRecord>> {
        read_finding_ack_in_tx(
            &mut self.tx,
            &self.namespace,
            finding_key,
            Some(expected_kind),
        )
        .await
    }

    /// Inspect `EXPLAIN QUERY PLAN` for every SQL statement executed by
    /// `view.findings.list` (`plan2:H3-03`).
    pub async fn explain_findings_plans(&mut self) -> Result<Vec<(&'static str, String)>> {
        let mut plans = Vec::with_capacity(16);
        plans.push((
            "findings_budget_scopes",
            explain_sql(
                &mut self.tx,
                FINDING_BUDGET_SCOPES_SQL,
                &[BindVal::Text(&self.namespace)],
            )
            .await?,
        ));
        plans.push((
            "findings_budget_root_pk",
            explain_sql(
                &mut self.tx,
                FINDING_BUDGET_ROOT_PK_SQL,
                &[BindVal::Text("scope-000")],
            )
            .await?,
        ));
        plans.push((
            "findings_budget_unreconciled",
            explain_sql(
                &mut self.tx,
                FINDING_BUDGET_UNCERTAIN_SQL,
                &[BindVal::Text("scope-000"), BindVal::Text(&self.namespace)],
            )
            .await?,
        ));
        plans.push((
            "findings_candidate_pending_stale",
            explain_sql(
                &mut self.tx,
                FINDING_CANDIDATE_STALE_SQL,
                &[
                    BindVal::Text(&self.namespace),
                    BindVal::Int(1_700_000_000_000),
                ],
            )
            .await?,
        ));
        plans.push((
            "findings_rollback_releases_page",
            explain_sql(
                &mut self.tx,
                FINDING_RELEASES_PAGE_SQL,
                &[BindVal::Text(&self.namespace)],
            )
            .await?,
        ));
        plans.push((
            "findings_rollback_releases_has_more",
            explain_sql(
                &mut self.tx,
                FINDING_RELEASES_HAS_MORE_SQL,
                &[BindVal::Text(&self.namespace), BindVal::Text("rel-1000")],
            )
            .await?,
        ));
        plans.push((
            "findings_job_blocked_latest",
            explain_sql(
                &mut self.tx,
                FINDING_JOB_LATEST_BY_OP_SQL,
                &[
                    BindVal::Text(&self.namespace),
                    BindVal::Text("backup.create"),
                ],
            )
            .await?,
        ));
        for (tag, sql) in instance_capacity_explain_sqls() {
            plans.push((tag, explain_sql(&mut self.tx, &sql, &[]).await?));
        }
        plans.push((
            "findings_capacity_memory_banks",
            explain_sql(
                &mut self.tx,
                FINDING_MEMORY_BANKS_SQL,
                &[BindVal::Text(&self.namespace)],
            )
            .await?,
        ));
        plans.push((
            "findings_revoke_cleanup_pending",
            explain_sql(
                &mut self.tx,
                FINDING_REVOKE_CLEANUP_OPEN_SQL,
                &[BindVal::Text(&self.namespace), BindVal::Int(1_700_000_000)],
            )
            .await?,
        ));
        plans.push((
            "findings_backup_stale_recent",
            explain_sql(
                &mut self.tx,
                FINDING_BACKUP_RECENT_SQL,
                &[BindVal::Text(&self.namespace)],
            )
            .await?,
        ));
        plans.push((
            "findings_ack_pk",
            explain_sql(
                &mut self.tx,
                FINDING_ACK_PK_SQL,
                &[
                    BindVal::Text(&self.namespace),
                    BindVal::Text("fack-00000000000000000000000000000000"),
                ],
            )
            .await?,
        ));
        Ok(plans)
    }

    /// Page candidate projection rows from `view_candidate_index` in descending
    /// `(created_at_ms, seq)` order using row-value keyset pagination
    /// (`plan2:AM-27`, `plan2:D-69`, `plan2:D-75`, `plan2:H1-04`, `plan2:H1-06`).
    pub async fn list_candidates(
        &mut self,
        state: Option<&str>,
        after: Option<(i64, i64)>,
        limit: usize,
    ) -> Result<Vec<ViewCandidateRow>> {
        if let Some(state_val) = state {
            validate_candidate_state_filter(state_val)?;
        }
        if limit > 101 {
            return Err(Error::Invalid("view_bound_exceeded".into()));
        }
        if limit == 0 {
            return Ok(Vec::new());
        }
        let rows = match (state, after) {
            (None, None) => sqlx::query(CANDIDATES_FIRST_SQL)
                .bind(&self.namespace)
                .bind(limit as i64)
                .fetch_all(&mut *self.tx)
                .await
                .map_err(internal)?,
            (None, Some((after_ms, after_seq))) => sqlx::query(CANDIDATES_AFTER_SQL)
                .bind(&self.namespace)
                .bind(after_ms)
                .bind(after_seq)
                .bind(limit as i64)
                .fetch_all(&mut *self.tx)
                .await
                .map_err(internal)?,
            (Some(state_val), None) => sqlx::query(CANDIDATES_STATE_FIRST_SQL)
                .bind(&self.namespace)
                .bind(state_val)
                .bind(limit as i64)
                .fetch_all(&mut *self.tx)
                .await
                .map_err(internal)?,
            (Some(state_val), Some((after_ms, after_seq))) => {
                sqlx::query(CANDIDATES_STATE_AFTER_SQL)
                    .bind(&self.namespace)
                    .bind(state_val)
                    .bind(after_ms)
                    .bind(after_seq)
                    .bind(limit as i64)
                    .fetch_all(&mut *self.tx)
                    .await
                    .map_err(internal)?
            }
        };
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(ViewCandidateRow {
                seq: row.try_get("seq").map_err(internal)?,
                candidate_id: row.try_get("candidate_id").map_err(internal)?,
                parent_digest: row.try_get("parent_digest").map_err(internal)?,
                bundle_digest: row.try_get("bundle_digest").map_err(internal)?,
                edit_manifest_digest: row.try_get("edit_manifest_digest").map_err(internal)?,
                report_id: row.try_get("report_id").map_err(internal)?,
                report_digest: row.try_get("report_digest").map_err(internal)?,
                profile_id: row.try_get("profile_id").map_err(internal)?,
                proposer_actor: row.try_get("proposer_actor").map_err(internal)?,
                state: row.try_get("state").map_err(internal)?,
                created_at_ms: row.try_get("created_at_ms").map_err(internal)?,
            });
        }
        Ok(out)
    }

    /// Returns whether this namespace holds at least one revocation tombstone,
    /// using the primary key index on `objects(namespace, kind, id)` (`plan2:H1-05`).
    pub async fn has_any_tombstone(&mut self) -> Result<bool> {
        let hit: Option<i64> = sqlx::query_scalar(CANDIDATES_HAS_TOMBSTONE_SQL)
            .bind(&self.namespace)
            .fetch_optional(&mut *self.tx)
            .await
            .map_err(internal)?;
        Ok(hit.is_some())
    }

    /// Inspect `EXPLAIN QUERY PLAN` for every SQL statement used by
    /// `view.candidates.list` and `view.candidates.pending` (`plan2:H1-06`).
    pub async fn explain_candidates_plans(&mut self) -> Result<Vec<(&'static str, String)>> {
        let mut plans = Vec::with_capacity(5);
        plans.push((
            "candidates_first",
            explain_sql(
                &mut self.tx,
                CANDIDATES_FIRST_SQL,
                &[BindVal::Text(&self.namespace), BindVal::Int(26)],
            )
            .await?,
        ));
        plans.push((
            "candidates_after",
            explain_sql(
                &mut self.tx,
                CANDIDATES_AFTER_SQL,
                &[
                    BindVal::Text(&self.namespace),
                    BindVal::Int(1_700_000_000_000),
                    BindVal::Int(500),
                    BindVal::Int(26),
                ],
            )
            .await?,
        ));
        plans.push((
            "candidates_state_first",
            explain_sql(
                &mut self.tx,
                CANDIDATES_STATE_FIRST_SQL,
                &[
                    BindVal::Text(&self.namespace),
                    BindVal::Text("pending"),
                    BindVal::Int(26),
                ],
            )
            .await?,
        ));
        plans.push((
            "candidates_state_after",
            explain_sql(
                &mut self.tx,
                CANDIDATES_STATE_AFTER_SQL,
                &[
                    BindVal::Text(&self.namespace),
                    BindVal::Text("pending"),
                    BindVal::Int(1_700_000_000_000),
                    BindVal::Int(500),
                    BindVal::Int(26),
                ],
            )
            .await?,
        ));
        plans.push((
            "candidates_has_tombstone",
            explain_sql(
                &mut self.tx,
                CANDIDATES_HAS_TOMBSTONE_SQL,
                &[BindVal::Text(&self.namespace)],
            )
            .await?,
        ));
        Ok(plans)
    }

    /// Read up to `limit` (at most 1,001) `kind = 'release'` rows from
    /// `objects` in primary-key `(namespace, kind, id)` ascending order,
    /// parsing each body with strict JSON validation (`plan2:H1-04`,
    /// `plan2:H1-06`, `plan2:H1-11`).
    pub async fn list_release_objects(
        &mut self,
        limit: usize,
    ) -> Result<Vec<(String, Option<Value>)>> {
        if limit > 1_001 {
            return Err(Error::Invalid("view_bound_exceeded".into()));
        }
        if limit == 0 {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(RELEASES_CHAIN_SCAN_SQL)
            .bind(&self.namespace)
            .bind(limit as i64)
            .fetch_all(&mut *self.tx)
            .await
            .map_err(internal)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let id: String = row.try_get("id").map_err(internal)?;
            let body: String = row.try_get("body").map_err(internal)?;
            let parsed = parse_strict_json(&body).ok();
            out.push((id, parsed));
        }
        Ok(out)
    }

    /// Inspect `EXPLAIN QUERY PLAN` for every SQL statement used by
    /// `view.releases.chain` (`plan2:H1-06`).
    pub async fn explain_releases_chain_plans(&mut self) -> Result<Vec<(&'static str, String)>> {
        let mut plans = Vec::with_capacity(2);
        plans.push((
            "releases_chain_scan",
            explain_sql(
                &mut self.tx,
                RELEASES_CHAIN_SCAN_SQL,
                &[BindVal::Text(&self.namespace), BindVal::Int(1_001)],
            )
            .await?,
        ));
        plans.push((
            "releases_chain_pk",
            explain_sql(
                &mut self.tx,
                "SELECT id, owner, body, revision FROM objects WHERE namespace = ?1 AND kind = ?2 AND id = ?3",
                &[
                    BindVal::Text(&self.namespace),
                    BindVal::Text("release"),
                    BindVal::Text("rel-0001"),
                ],
            )
            .await?,
        ));
        Ok(plans)
    }

    /// Page report projection rows from `view_report_index` in descending
    /// `(created_at_ms, seq)` order using row-value keyset pagination
    /// (`plan2:AM-27`, `plan2:D-69`, `plan2:D-75`, `plan2:H1-03`, `plan2:H1-04`,
    /// `plan2:H1-06`).
    pub async fn list_reports(
        &mut self,
        kind: Option<&str>,
        after: Option<(i64, i64)>,
        limit: usize,
    ) -> Result<Vec<ViewReportRow>> {
        if let Some(kind_val) = kind {
            validate_report_kind_filter(kind_val)?;
        }
        if limit > 101 {
            return Err(Error::Invalid("view_bound_exceeded".into()));
        }
        if limit == 0 {
            return Ok(Vec::new());
        }
        let rows = match (kind, after) {
            (None, None) => sqlx::query(REPORTS_FIRST_SQL)
                .bind(&self.namespace)
                .bind(limit as i64)
                .fetch_all(&mut *self.tx)
                .await
                .map_err(internal)?,
            (None, Some((after_ms, after_seq))) => sqlx::query(REPORTS_AFTER_SQL)
                .bind(&self.namespace)
                .bind(after_ms)
                .bind(after_seq)
                .bind(limit as i64)
                .fetch_all(&mut *self.tx)
                .await
                .map_err(internal)?,
            (Some(kind_val), None) => sqlx::query(REPORTS_KIND_FIRST_SQL)
                .bind(&self.namespace)
                .bind(kind_val)
                .bind(limit as i64)
                .fetch_all(&mut *self.tx)
                .await
                .map_err(internal)?,
            (Some(kind_val), Some((after_ms, after_seq))) => sqlx::query(REPORTS_KIND_AFTER_SQL)
                .bind(&self.namespace)
                .bind(kind_val)
                .bind(after_ms)
                .bind(after_seq)
                .bind(limit as i64)
                .fetch_all(&mut *self.tx)
                .await
                .map_err(internal)?,
        };
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let model_unverified_int: i64 = row.try_get("model_unverified").map_err(internal)?;
            let model_unverified = match model_unverified_int {
                0 => false,
                1 => true,
                _ => return Err(Error::Internal),
            };
            out.push(ViewReportRow {
                seq: row.try_get("seq").map_err(internal)?,
                report_id: row.try_get("report_id").map_err(internal)?,
                report_digest: row.try_get("report_digest").map_err(internal)?,
                record_kind: row.try_get("record_kind").map_err(internal)?,
                report_kind: row.try_get("report_kind").map_err(internal)?,
                verdict: row.try_get("verdict").map_err(internal)?,
                grader_isolation: row.try_get("grader_isolation").map_err(internal)?,
                applicable_config_json: row.try_get("applicable_config_json").map_err(internal)?,
                model_unverified,
                state: row.try_get("state").map_err(internal)?,
                created_at_ms: row.try_get("created_at_ms").map_err(internal)?,
            });
        }
        Ok(out)
    }

    /// Inspect `EXPLAIN QUERY PLAN` for every SQL statement used by
    /// `view.reports.list` (`plan2:H1-06`).
    pub async fn explain_reports_plans(&mut self) -> Result<Vec<(&'static str, String)>> {
        let mut plans = Vec::with_capacity(5);
        plans.push((
            "reports_first",
            explain_sql(
                &mut self.tx,
                REPORTS_FIRST_SQL,
                &[BindVal::Text(&self.namespace), BindVal::Int(26)],
            )
            .await?,
        ));
        plans.push((
            "reports_after",
            explain_sql(
                &mut self.tx,
                REPORTS_AFTER_SQL,
                &[
                    BindVal::Text(&self.namespace),
                    BindVal::Int(1_700_000_000_000),
                    BindVal::Int(500),
                    BindVal::Int(26),
                ],
            )
            .await?,
        ));
        plans.push((
            "reports_kind_first",
            explain_sql(
                &mut self.tx,
                REPORTS_KIND_FIRST_SQL,
                &[
                    BindVal::Text(&self.namespace),
                    BindVal::Text("formal"),
                    BindVal::Int(26),
                ],
            )
            .await?,
        ));
        plans.push((
            "reports_kind_after",
            explain_sql(
                &mut self.tx,
                REPORTS_KIND_AFTER_SQL,
                &[
                    BindVal::Text(&self.namespace),
                    BindVal::Text("formal"),
                    BindVal::Int(1_700_000_000_000),
                    BindVal::Int(500),
                    BindVal::Int(26),
                ],
            )
            .await?,
        ));
        plans.push((
            "reports_has_tombstone",
            explain_sql(
                &mut self.tx,
                CANDIDATES_HAS_TOMBSTONE_SQL,
                &[BindVal::Text(&self.namespace)],
            )
            .await?,
        ));
        Ok(plans)
    }

    /// Index-only count of rows carrying the `rsia.redacted.v1` marker in the
    /// run, event, and skill capacity partial indexes (plan2:D-104, plan2:A1-20).
    ///
    /// Performs covering index scans only (zero table lookups, zero writes).
    pub async fn marked_capacity_rows(&mut self) -> Result<crate::capacity::MarkedCapacityRows> {
        crate::capacity::marked_rows(&mut self.tx).await
    }

    /// `EXPLAIN QUERY PLAN` lines for the three index-only cleared-row health
    /// count queries (plan2:D-104, plan2:A1-20).
    pub async fn explain_marked_capacity_queries(&mut self) -> Result<Vec<(&'static str, String)>> {
        let mut plans = Vec::with_capacity(3);
        for (name, sql) in crate::capacity::marked_rows_explain_sqls() {
            plans.push((name, explain_sql(&mut self.tx, &sql, &[]).await?));
        }
        Ok(plans)
    }

    /// Explicitly roll back and close the read-only transaction without ever committing.
    pub async fn close(self) -> Result<()> {
        self.tx.rollback().await.map_err(internal)
    }
}

/// One candidate projection row from `view_candidate_index` (`plan2:AM-27`,
/// `plan2:D-69`, `plan2:H1-04`, `plan2:H1-06`, `plan2:H1-11`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewCandidateRow {
    pub seq: i64,
    pub candidate_id: String,
    pub parent_digest: String,
    pub bundle_digest: String,
    pub edit_manifest_digest: String,
    pub report_id: Option<String>,
    pub report_digest: Option<String>,
    pub profile_id: String,
    pub proposer_actor: String,
    pub state: String,
    pub created_at_ms: i64,
}

const CANDIDATES_FIRST_SQL: &str = concat!(
    "SELECT seq, candidate_id, parent_digest, bundle_digest, edit_manifest_digest, ",
    "report_id, report_digest, profile_id, proposer_actor, state, created_at_ms ",
    "FROM view_candidate_index ",
    "WHERE namespace = ?1 ",
    "ORDER BY created_at_ms DESC, seq DESC ",
    "LIMIT ?2"
);
const CANDIDATES_AFTER_SQL: &str = concat!(
    "SELECT seq, candidate_id, parent_digest, bundle_digest, edit_manifest_digest, ",
    "report_id, report_digest, profile_id, proposer_actor, state, created_at_ms ",
    "FROM view_candidate_index ",
    "WHERE namespace = ?1 AND (created_at_ms, seq) < (?2, ?3) ",
    "ORDER BY created_at_ms DESC, seq DESC ",
    "LIMIT ?4"
);
const CANDIDATES_STATE_FIRST_SQL: &str = concat!(
    "SELECT seq, candidate_id, parent_digest, bundle_digest, edit_manifest_digest, ",
    "report_id, report_digest, profile_id, proposer_actor, state, created_at_ms ",
    "FROM view_candidate_index ",
    "WHERE namespace = ?1 AND state = ?2 ",
    "ORDER BY created_at_ms DESC, seq DESC ",
    "LIMIT ?3"
);
const CANDIDATES_STATE_AFTER_SQL: &str = concat!(
    "SELECT seq, candidate_id, parent_digest, bundle_digest, edit_manifest_digest, ",
    "report_id, report_digest, profile_id, proposer_actor, state, created_at_ms ",
    "FROM view_candidate_index ",
    "WHERE namespace = ?1 AND state = ?2 AND (created_at_ms, seq) < (?3, ?4) ",
    "ORDER BY created_at_ms DESC, seq DESC ",
    "LIMIT ?5"
);
const CANDIDATES_HAS_TOMBSTONE_SQL: &str =
    "SELECT 1 FROM objects WHERE namespace = ?1 AND kind = 'tombstone' LIMIT 1";
const RELEASES_CHAIN_SCAN_SQL: &str = "SELECT id, body FROM objects WHERE namespace = ?1 AND kind = 'release' ORDER BY id ASC LIMIT ?2";

fn validate_candidate_state_filter(state: &str) -> Result<()> {
    match state {
        "pending" | "approved" | "rejected" | "superseded" | "revoked" => Ok(()),
        _ => Err(Error::Invalid("invalid_input".into())),
    }
}

/// One report projection row from `view_report_index` (`plan2:AM-27`,
/// `plan2:D-69`, `plan2:H1-03`, `plan2:H1-04`, `plan2:H1-06`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewReportRow {
    pub seq: i64,
    pub report_id: String,
    pub report_digest: String,
    pub record_kind: String,
    pub report_kind: String,
    pub verdict: String,
    pub grader_isolation: Option<String>,
    pub applicable_config_json: String,
    pub model_unverified: bool,
    pub state: String,
    pub created_at_ms: i64,
}

const REPORTS_FIRST_SQL: &str = concat!(
    "SELECT seq, report_id, report_digest, record_kind, report_kind, verdict, ",
    "grader_isolation, applicable_config_json, model_unverified, state, created_at_ms ",
    "FROM view_report_index ",
    "WHERE namespace = ?1 ",
    "ORDER BY created_at_ms DESC, seq DESC ",
    "LIMIT ?2"
);
const REPORTS_AFTER_SQL: &str = concat!(
    "SELECT seq, report_id, report_digest, record_kind, report_kind, verdict, ",
    "grader_isolation, applicable_config_json, model_unverified, state, created_at_ms ",
    "FROM view_report_index ",
    "WHERE namespace = ?1 AND (created_at_ms, seq) < (?2, ?3) ",
    "ORDER BY created_at_ms DESC, seq DESC ",
    "LIMIT ?4"
);
const REPORTS_KIND_FIRST_SQL: &str = concat!(
    "SELECT seq, report_id, report_digest, record_kind, report_kind, verdict, ",
    "grader_isolation, applicable_config_json, model_unverified, state, created_at_ms ",
    "FROM view_report_index ",
    "WHERE namespace = ?1 AND report_kind = ?2 ",
    "ORDER BY created_at_ms DESC, seq DESC ",
    "LIMIT ?3"
);
const REPORTS_KIND_AFTER_SQL: &str = concat!(
    "SELECT seq, report_id, report_digest, record_kind, report_kind, verdict, ",
    "grader_isolation, applicable_config_json, model_unverified, state, created_at_ms ",
    "FROM view_report_index ",
    "WHERE namespace = ?1 AND report_kind = ?2 AND (created_at_ms, seq) < (?3, ?4) ",
    "ORDER BY created_at_ms DESC, seq DESC ",
    "LIMIT ?5"
);

fn validate_report_kind_filter(kind: &str) -> Result<()> {
    match kind {
        "formal" | "descriptive" => Ok(()),
        _ => Err(Error::Invalid("invalid_input".into())),
    }
}

/// One management job row projected for `view.jobs.list` (`plan2:H1-04`, `plan2:RV-55`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewJobRow {
    pub job_id: String,
    pub operation: String,
    pub actor: String,
    pub state: ManagementJobState,
    pub error_code: Option<String>,
    pub created_at: i64,
    pub finished_at: Option<i64>,
}

/// One allocated stage inside `view.budget.summary`'s `stage_plan.stages`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewBudgetStageRow {
    pub stage: String,
    pub per_call_limit_micros: i64,
    pub allocated_micros: i64,
    pub occupied_micros: i64,
}

/// Active stage budget plan projection for `view.budget.summary`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewBudgetStagePlan {
    pub seq: i64,
    pub plan_digest: String,
    pub stages: Vec<ViewBudgetStageRow>,
}

/// One root budget item projected for `view.budget.summary` (`plan2:H1-04`, `plan2:D-121`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewBudgetSummaryRow {
    pub billing_scope: String,
    pub root_budget_id: String,
    pub currency: String,
    pub pricing_version: String,
    pub total_limit_micros: i64,
    pub per_call_cap_micros: i64,
    pub spent_micros: i64,
    pub reserved_micros: i64,
    pub stopped: bool,
    pub limit_amend_count: u32,
    pub stage_plan: Option<ViewBudgetStagePlan>,
}

/// Active namespace routing binding projected alongside `view.budget.summary` (`plan2:D-121`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewRoutingBindingSummary {
    pub binding_seq: i64,
    pub policy_digest: String,
    pub pricing_version: String,
    pub ranking_routed: bool,
}

/// One read-consistent page from [`ReadOnlyTx::list_budget_summaries`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewBudgetSummaryPage {
    pub rows: Vec<ViewBudgetSummaryRow>,
    pub routing_binding: Option<ViewRoutingBindingSummary>,
}

const JOBS_PREDICATE: &str = "kind = 'job' AND json_extract(body,'$.schema_version') IN ('rsia.management_job.v1','rsia.management_job.v2')";

const BUDGET_SCOPES_FIRST_SQL: &str = "SELECT billing_scope FROM root_budget_namespaces WHERE namespace = ?1 ORDER BY billing_scope ASC LIMIT ?2";
const BUDGET_SCOPES_AFTER_SQL: &str = "SELECT billing_scope FROM root_budget_namespaces WHERE namespace = ?1 AND billing_scope > ?2 ORDER BY billing_scope ASC LIMIT ?3";
const BUDGET_SCOPES_EXACT_SQL: &str = "SELECT billing_scope FROM root_budget_namespaces WHERE namespace = ?1 AND billing_scope = ?2 LIMIT 1";
const BUDGET_ROOT_PK_SQL: &str = "SELECT billing_scope, root_budget_id, currency, pricing_version, total_limit_micros, per_call_cap_micros, spent_micros, reserved_micros, stopped FROM root_budgets WHERE billing_scope = ?1";
const BUDGET_LIMIT_AMEND_COUNT_SQL: &str = "SELECT COUNT(*) FROM root_budget_events WHERE billing_scope = ?1 AND event_kind = 'limit_amend'";
const BUDGET_STAGE_PLAN_LATEST_SQL: &str = "SELECT seq, plan_schema, plan_digest, plan_body, payer_id, root_total_micros, currency, pricing_version, authorization_receipt_digest FROM root_budget_stage_plan_bindings WHERE billing_scope = ?1 ORDER BY seq DESC LIMIT 1";
const BUDGET_STAGE_CALLS_SQL: &str = "SELECT call_id, stage, state, reserved_micros, actual_cost_micros, actual_currency, actual_pricing_version FROM root_budget_calls WHERE billing_scope = ?1 AND call_id > ?2 ORDER BY call_id LIMIT 1000";
const ROUTING_BINDING_LATEST_SQL: &str = "SELECT binding_seq, policy_digest FROM model_routing_bindings WHERE namespace = ?1 ORDER BY binding_seq DESC LIMIT 1";
const ROUTING_POLICY_PK_SQL: &str =
    "SELECT policy_json FROM model_routing_policies WHERE namespace = ?1 AND policy_digest = ?2";
const ROUTING_SERVICE_PK_SQL: &str = "SELECT a.registration_json, a.registration_digest, r.registration_json AS retired_json, r.registration_digest AS retired_digest FROM model_service_registrations AS a LEFT JOIN model_service_registrations AS r ON r.namespace = a.namespace AND r.service_id = a.service_id AND r.revision = 2 WHERE a.namespace = ?1 AND a.service_id = ?2 AND a.revision = 1";

fn validate_job_state_filter(state: &str) -> Result<()> {
    match state {
        "queued" | "running" | "draining" | "succeeded" | "failed" | "cancelled" | "blocked" => {
            Ok(())
        }
        _ => Err(Error::Invalid("invalid_input".into())),
    }
}

fn validate_bounded_filter_text(text: &str) -> Result<()> {
    if text.is_empty() || text.len() > 128 || text.chars().any(char::is_control) {
        return Err(Error::Invalid("invalid_input".into()));
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum JobsStep {
    First,
    Q1,
    Q2,
}

fn jobs_sql(state: Option<&str>, operation: Option<&str>, step: JobsStep) -> &'static str {
    match (state.is_some(), operation.is_some(), step) {
        (false, false, JobsStep::First) => concat!(
            "SELECT id, body FROM objects WHERE namespace = ?1 AND ",
            "kind = 'job' AND json_extract(body,'$.schema_version') IN ('rsia.management_job.v1','rsia.management_job.v2') ",
            "ORDER BY json_extract(body,'$.created_at') DESC, id DESC LIMIT ?2"
        ),
        (false, false, JobsStep::Q1) => concat!(
            "SELECT id, body FROM objects WHERE namespace = ?1 AND ",
            "kind = 'job' AND json_extract(body,'$.schema_version') IN ('rsia.management_job.v1','rsia.management_job.v2') ",
            "AND json_extract(body,'$.created_at') = ?2 AND id < ?3 ORDER BY id DESC LIMIT ?4"
        ),
        (false, false, JobsStep::Q2) => concat!(
            "SELECT id, body FROM objects WHERE namespace = ?1 AND ",
            "kind = 'job' AND json_extract(body,'$.schema_version') IN ('rsia.management_job.v1','rsia.management_job.v2') ",
            "AND json_extract(body,'$.created_at') < ?2 ORDER BY json_extract(body,'$.created_at') DESC, id DESC LIMIT ?3"
        ),
        (true, false, JobsStep::First) => concat!(
            "SELECT id, body FROM objects WHERE namespace = ?1 AND ",
            "kind = 'job' AND json_extract(body,'$.schema_version') IN ('rsia.management_job.v1','rsia.management_job.v2') ",
            "AND json_extract(body,'$.state') = ?2 ",
            "ORDER BY json_extract(body,'$.created_at') DESC, id DESC LIMIT ?3"
        ),
        (true, false, JobsStep::Q1) => concat!(
            "SELECT id, body FROM objects WHERE namespace = ?1 AND ",
            "kind = 'job' AND json_extract(body,'$.schema_version') IN ('rsia.management_job.v1','rsia.management_job.v2') ",
            "AND json_extract(body,'$.state') = ?2 ",
            "AND json_extract(body,'$.created_at') = ?3 AND id < ?4 ORDER BY id DESC LIMIT ?5"
        ),
        (true, false, JobsStep::Q2) => concat!(
            "SELECT id, body FROM objects WHERE namespace = ?1 AND ",
            "kind = 'job' AND json_extract(body,'$.schema_version') IN ('rsia.management_job.v1','rsia.management_job.v2') ",
            "AND json_extract(body,'$.state') = ?2 ",
            "AND json_extract(body,'$.created_at') < ?3 ORDER BY json_extract(body,'$.created_at') DESC, id DESC LIMIT ?4"
        ),
        (false, true, JobsStep::First) => concat!(
            "SELECT id, body FROM objects WHERE namespace = ?1 AND ",
            "kind = 'job' AND json_extract(body,'$.schema_version') IN ('rsia.management_job.v1','rsia.management_job.v2') ",
            "AND json_extract(body,'$.operation') = ?2 ",
            "ORDER BY json_extract(body,'$.created_at') DESC, id DESC LIMIT ?3"
        ),
        (false, true, JobsStep::Q1) => concat!(
            "SELECT id, body FROM objects WHERE namespace = ?1 AND ",
            "kind = 'job' AND json_extract(body,'$.schema_version') IN ('rsia.management_job.v1','rsia.management_job.v2') ",
            "AND json_extract(body,'$.operation') = ?2 ",
            "AND json_extract(body,'$.created_at') = ?3 AND id < ?4 ORDER BY id DESC LIMIT ?5"
        ),
        (false, true, JobsStep::Q2) => concat!(
            "SELECT id, body FROM objects WHERE namespace = ?1 AND ",
            "kind = 'job' AND json_extract(body,'$.schema_version') IN ('rsia.management_job.v1','rsia.management_job.v2') ",
            "AND json_extract(body,'$.operation') = ?2 ",
            "AND json_extract(body,'$.created_at') < ?3 ORDER BY json_extract(body,'$.created_at') DESC, id DESC LIMIT ?4"
        ),
        (true, true, JobsStep::First) => concat!(
            "SELECT id, body FROM objects WHERE namespace = ?1 AND ",
            "kind = 'job' AND json_extract(body,'$.schema_version') IN ('rsia.management_job.v1','rsia.management_job.v2') ",
            "AND json_extract(body,'$.state') = ?2 AND json_extract(body,'$.operation') = ?3 ",
            "ORDER BY json_extract(body,'$.created_at') DESC, id DESC LIMIT ?4"
        ),
        (true, true, JobsStep::Q1) => concat!(
            "SELECT id, body FROM objects WHERE namespace = ?1 AND ",
            "kind = 'job' AND json_extract(body,'$.schema_version') IN ('rsia.management_job.v1','rsia.management_job.v2') ",
            "AND json_extract(body,'$.state') = ?2 AND json_extract(body,'$.operation') = ?3 ",
            "AND json_extract(body,'$.created_at') = ?4 AND id < ?5 ORDER BY id DESC LIMIT ?6"
        ),
        (true, true, JobsStep::Q2) => concat!(
            "SELECT id, body FROM objects WHERE namespace = ?1 AND ",
            "kind = 'job' AND json_extract(body,'$.schema_version') IN ('rsia.management_job.v1','rsia.management_job.v2') ",
            "AND json_extract(body,'$.state') = ?2 AND json_extract(body,'$.operation') = ?3 ",
            "AND json_extract(body,'$.created_at') < ?4 ORDER BY json_extract(body,'$.created_at') DESC, id DESC LIMIT ?5"
        ),
    }
}

async fn fetch_jobs_first_page(
    tx: &mut Transaction<'static, Sqlite>,
    namespace: &str,
    state: Option<&str>,
    operation: Option<&str>,
    limit: usize,
) -> Result<Vec<(String, String)>> {
    let sql = jobs_sql(state, operation, JobsStep::First);
    let mut query = sqlx::query(sql).bind(namespace);
    if let Some(s) = state {
        query = query.bind(s);
    }
    if let Some(op) = operation {
        query = query.bind(op);
    }
    let rows = query
        .bind(limit as i64)
        .fetch_all(&mut **tx)
        .await
        .map_err(internal)?;
    extract_id_body(rows)
}

async fn fetch_jobs_q1(
    tx: &mut Transaction<'static, Sqlite>,
    namespace: &str,
    state: Option<&str>,
    operation: Option<&str>,
    last_created_at: i64,
    last_id: &str,
    limit: usize,
) -> Result<Vec<(String, String)>> {
    let sql = jobs_sql(state, operation, JobsStep::Q1);
    let mut query = sqlx::query(sql).bind(namespace);
    if let Some(s) = state {
        query = query.bind(s);
    }
    if let Some(op) = operation {
        query = query.bind(op);
    }
    let rows = query
        .bind(last_created_at)
        .bind(last_id)
        .bind(limit as i64)
        .fetch_all(&mut **tx)
        .await
        .map_err(internal)?;
    extract_id_body(rows)
}

async fn fetch_jobs_q2(
    tx: &mut Transaction<'static, Sqlite>,
    namespace: &str,
    state: Option<&str>,
    operation: Option<&str>,
    last_created_at: i64,
    limit: usize,
) -> Result<Vec<(String, String)>> {
    let sql = jobs_sql(state, operation, JobsStep::Q2);
    let mut query = sqlx::query(sql).bind(namespace);
    if let Some(s) = state {
        query = query.bind(s);
    }
    if let Some(op) = operation {
        query = query.bind(op);
    }
    let rows = query
        .bind(last_created_at)
        .bind(limit as i64)
        .fetch_all(&mut **tx)
        .await
        .map_err(internal)?;
    extract_id_body(rows)
}

fn extract_id_body(rows: Vec<sqlx::sqlite::SqliteRow>) -> Result<Vec<(String, String)>> {
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let id: String = row.try_get("id").map_err(internal)?;
        let body: String = row.try_get("body").map_err(internal)?;
        out.push((id, body));
    }
    Ok(out)
}

fn view_job_row_from_versioned(
    versioned: VersionedManagementJob,
    expected_id: &str,
) -> Result<ViewJobRow> {
    let _ = JOBS_PREDICATE;
    let row = match versioned {
        VersionedManagementJob::V1(job) => ViewJobRow {
            job_id: job.id,
            operation: job.operation,
            actor: job.owner_actor,
            state: job.state,
            error_code: job.error_code,
            created_at: job.created_at,
            finished_at: None,
        },
        VersionedManagementJob::V2(job) => ViewJobRow {
            job_id: job.id,
            operation: job.operation,
            actor: job.owner_actor,
            state: job.state,
            error_code: job.error_code,
            created_at: job.created_at,
            finished_at: job.finished_at,
        },
    };
    if row.job_id != expected_id {
        return Err(Error::Conflict("management_job_invalid_shape".into()));
    }
    Ok(row)
}

enum BindVal<'a> {
    Text(&'a str),
    Int(i64),
}

async fn explain_sql(
    tx: &mut Transaction<'static, Sqlite>,
    sql: &str,
    binds: &[BindVal<'_>],
) -> Result<String> {
    let explain = format!("EXPLAIN QUERY PLAN {sql}");
    let mut query = sqlx::query(sqlx::AssertSqlSafe(explain));
    for val in binds {
        query = match val {
            BindVal::Text(s) => query.bind(*s),
            BindVal::Int(n) => query.bind(*n),
        };
    }
    let rows = query.fetch_all(&mut **tx).await.map_err(internal)?;
    let mut details = Vec::with_capacity(rows.len());
    for row in rows {
        details.push(row.try_get::<String, _>("detail").map_err(internal)?);
    }
    Ok(details.join(" | "))
}

async fn explain_sql_optional_table(
    tx: &mut Transaction<'static, Sqlite>,
    sql: &str,
    binds: &[BindVal<'_>],
) -> Result<Option<String>> {
    let explain = format!("EXPLAIN QUERY PLAN {sql}");
    let mut query = sqlx::query(sqlx::AssertSqlSafe(explain));
    for val in binds {
        query = match val {
            BindVal::Text(s) => query.bind(*s),
            BindVal::Int(n) => query.bind(*n),
        };
    }
    match query.fetch_all(&mut **tx).await {
        Ok(rows) => {
            let mut details = Vec::with_capacity(rows.len());
            for row in rows {
                details.push(row.try_get::<String, _>("detail").map_err(internal)?);
            }
            Ok(Some(details.join(" | ")))
        }
        Err(err) if is_no_such_table_error(&err) => Ok(None),
        Err(err) => Err(internal(err)),
    }
}

async fn explain_jobs_query(
    tx: &mut Transaction<'static, Sqlite>,
    namespace: &str,
    state: Option<&str>,
    operation: Option<&str>,
    step: JobsStep,
) -> Result<String> {
    let sql = jobs_sql(state, operation, step);
    let mut binds = vec![BindVal::Text(namespace)];
    if let Some(s) = state {
        binds.push(BindVal::Text(s));
    }
    if let Some(op) = operation {
        binds.push(BindVal::Text(op));
    }
    match step {
        JobsStep::First => binds.push(BindVal::Int(26)),
        JobsStep::Q1 => {
            binds.push(BindVal::Int(1_700_000_000));
            binds.push(BindVal::Text("mgmt-job-0500"));
            binds.push(BindVal::Int(26));
        }
        JobsStep::Q2 => {
            binds.push(BindVal::Int(1_700_000_000));
            binds.push(BindVal::Int(26));
        }
    }
    explain_sql(tx, sql, &binds).await
}

fn is_no_such_table_error(err: &sqlx::Error) -> bool {
    err.to_string().contains("no such table")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ViewServicePrice {
    currency: String,
    input_micros_per_mtok: u64,
    output_micros_per_mtok: u64,
}

async fn read_routing_binding_in_tx(
    tx: &mut Transaction<'static, Sqlite>,
    namespace: &str,
) -> Result<Option<ViewRoutingBindingSummary>> {
    let row = match sqlx::query(ROUTING_BINDING_LATEST_SQL)
        .bind(namespace)
        .fetch_optional(&mut **tx)
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => return Ok(None),
        Err(err) if is_no_such_table_error(&err) => return Ok(None),
        Err(err) => return Err(internal(err)),
    };
    let binding_seq: i64 = row.try_get("binding_seq").map_err(internal)?;
    let policy_digest: String = row.try_get("policy_digest").map_err(internal)?;
    let stored_policy: String = sqlx::query_scalar(ROUTING_POLICY_PK_SQL)
        .bind(namespace)
        .bind(&policy_digest)
        .fetch_optional(&mut **tx)
        .await
        .map_err(internal)?
        .ok_or(Error::Internal)?;
    let policy_value: Value = serde_json::from_str(&stored_policy).map_err(internal)?;
    let policy = RoutingPolicy::parse(&policy_value, namespace).map_err(internal)?;
    if policy.digest()? != policy_digest {
        return Err(Error::Internal);
    }

    let mut prices = BTreeMap::new();
    for service_id in policy.service_ids() {
        let srow = sqlx::query(ROUTING_SERVICE_PK_SQL)
            .bind(namespace)
            .bind(service_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(internal)?
            .ok_or(Error::Internal)?;
        let registration_json: String = srow.try_get("registration_json").map_err(internal)?;
        let registration_digest: String = srow.try_get("registration_digest").map_err(internal)?;
        let retired_json: Option<String> = srow.try_get("retired_json").map_err(internal)?;
        let retired_digest: Option<String> = srow.try_get("retired_digest").map_err(internal)?;
        if retired_json
            .as_ref()
            .is_some_and(|json| *json != registration_json)
            || retired_digest
                .as_ref()
                .is_some_and(|digest| *digest != registration_digest)
        {
            return Err(Error::Internal);
        }
        let stored = check_registration(namespace, &registration_json, &registration_digest)
            .filter(|stored| stored.service_id == service_id)
            .ok_or(Error::Internal)?;
        let price: ViewServicePrice = serde_json::from_value(stored.price).map_err(internal)?;
        if price.currency != "USD" {
            return Err(Error::Internal);
        }
        prices.insert(
            service_id.to_owned(),
            ServicePrice {
                input_micros_per_mtok: price.input_micros_per_mtok,
                output_micros_per_mtok: price.output_micros_per_mtok,
            },
        );
    }

    let pricing_version = price_set_version(&policy, &prices)?;
    let ranking_routed = matches!(
        policy.route(RoutingStage::Ranking),
        StageRoute::Service { .. }
    );
    Ok(Some(ViewRoutingBindingSummary {
        binding_seq,
        policy_digest,
        pricing_version,
        ranking_routed,
    }))
}

fn stage_plan_limits_micros(
    plan: &RootStageBudgetPlanV1,
    stage: BudgetStage,
) -> Result<Option<(i64, i64)>> {
    let caps = match stage {
        BudgetStage::Curriculum => plan.curriculum.as_ref(),
        BudgetStage::CandidateGeneration => plan.candidate_generation.as_ref(),
        BudgetStage::MetaEvaluation => plan.meta_evaluation.as_ref(),
        BudgetStage::GrayOperations => plan.gray_operations.as_ref(),
        BudgetStage::TaskExecution | BudgetStage::FormalEvaluation => return Ok(None),
        other => {
            let opt = match other {
                BudgetStage::HistoryCollection => OptimizationStage::HistoryCollection,
                BudgetStage::Reflection => OptimizationStage::Reflection,
                BudgetStage::Merge => OptimizationStage::Merge,
                BudgetStage::Ranking => OptimizationStage::Ranking,
                BudgetStage::DevelopmentExecution => OptimizationStage::DevelopmentExecution,
                BudgetStage::DevelopmentScoring => OptimizationStage::DevelopmentScoring,
                BudgetStage::Practice => OptimizationStage::Practice,
                BudgetStage::Consolidation => OptimizationStage::Consolidation,
                BudgetStage::Guidance => OptimizationStage::Guidance,
                BudgetStage::HumanReview => OptimizationStage::HumanReview,
                BudgetStage::StorageCpu => OptimizationStage::StorageCpu,
                _ => return Err(Error::Internal),
            };
            return plan
                .optimization_budget
                .stages
                .iter()
                .find(|entry| entry.stage == opt)
                .map(|entry| {
                    Ok((
                        money_micros(&entry.per_call_limit, "per_call_limit")?,
                        money_micros(&entry.experiment_total, "experiment_total")?,
                    ))
                })
                .transpose();
        }
    };
    caps.map(|caps| {
        Ok((
            money_micros(&caps.per_call_limit, "per_call_limit")?,
            money_micros(&caps.experiment_total, "experiment_total")?,
        ))
    })
    .transpose()
}

async fn read_stage_occupied_map_in_tx(
    tx: &mut Transaction<'static, Sqlite>,
    billing_scope: &str,
    root_currency: &str,
    root_pricing: &str,
) -> Result<BTreeMap<String, i64>> {
    let mut totals: BTreeMap<String, i128> = BTreeMap::new();
    let mut after = String::new();
    loop {
        let rows = sqlx::query(BUDGET_STAGE_CALLS_SQL)
            .bind(billing_scope)
            .bind(&after)
            .fetch_all(&mut **tx)
            .await
            .map_err(internal)?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            let call_id: String = row.try_get("call_id").map_err(internal)?;
            after = call_id;
            let stage: String = row.try_get("stage").map_err(internal)?;
            let state: String = row.try_get("state").map_err(internal)?;
            let reserved: i64 = row.try_get("reserved_micros").map_err(internal)?;
            let actual: Option<i64> = row.try_get("actual_cost_micros").map_err(internal)?;
            let currency: Option<String> = row.try_get("actual_currency").map_err(internal)?;
            let pricing: Option<String> =
                row.try_get("actual_pricing_version").map_err(internal)?;
            let charging = match state.as_str() {
                "reserved" | "dispatched" | "uncertain" => reserved,
                "finalized" => match actual {
                    Some(actual)
                        if currency.as_deref() == Some(root_currency)
                            && pricing.as_deref() == Some(root_pricing) =>
                    {
                        actual
                    }
                    _ => reserved,
                },
                "released" | "cancelled" => 0,
                _ => return Err(Error::Internal),
            };
            let entry = totals.entry(stage).or_insert(0);
            *entry = entry
                .checked_add(i128::from(charging))
                .ok_or(Error::Internal)?;
        }
    }
    let mut out = BTreeMap::new();
    for (stage, total) in totals {
        let micros = i64::try_from(total)
            .map_err(|_| Error::Conflict("stage_occupancy_exceeds_i64".into()))?;
        out.insert(stage, micros);
    }
    Ok(out)
}

async fn read_budget_summary_row_in_tx(
    tx: &mut Transaction<'static, Sqlite>,
    billing_scope: &str,
) -> Result<ViewBudgetSummaryRow> {
    let row = sqlx::query(BUDGET_ROOT_PK_SQL)
        .bind(billing_scope)
        .fetch_optional(&mut **tx)
        .await
        .map_err(internal)?
        .ok_or(Error::Internal)?;
    let root_budget_id: String = row.try_get("root_budget_id").map_err(internal)?;
    let currency: String = row.try_get("currency").map_err(internal)?;
    let pricing_version: String = row.try_get("pricing_version").map_err(internal)?;
    let total_limit_micros: i64 = row.try_get("total_limit_micros").map_err(internal)?;
    let per_call_cap_micros: i64 = row.try_get("per_call_cap_micros").map_err(internal)?;
    let spent_micros: i64 = row.try_get("spent_micros").map_err(internal)?;
    let reserved_micros: i64 = row.try_get("reserved_micros").map_err(internal)?;
    let stopped_int: i64 = row.try_get("stopped").map_err(internal)?;
    let stopped = match stopped_int {
        0 => false,
        1 => true,
        _ => return Err(Error::Internal),
    };

    let amend_count_i64: i64 = sqlx::query_scalar(BUDGET_LIMIT_AMEND_COUNT_SQL)
        .bind(billing_scope)
        .fetch_one(&mut **tx)
        .await
        .map_err(internal)?;
    let limit_amend_count = u32::try_from(amend_count_i64).map_err(internal)?;

    let stage_plan = match sqlx::query(BUDGET_STAGE_PLAN_LATEST_SQL)
        .bind(billing_scope)
        .fetch_optional(&mut **tx)
        .await
        .map_err(internal)?
    {
        None => None,
        Some(plan_row) => {
            let seq: i64 = plan_row.try_get("seq").map_err(internal)?;
            let plan_schema: String = plan_row.try_get("plan_schema").map_err(internal)?;
            let plan_digest: String = plan_row.try_get("plan_digest").map_err(internal)?;
            let plan_body: String = plan_row.try_get("plan_body").map_err(internal)?;
            let payer_id: String = plan_row.try_get("payer_id").map_err(internal)?;
            let root_total_micros: i64 = plan_row.try_get("root_total_micros").map_err(internal)?;
            let plan_currency: String = plan_row.try_get("currency").map_err(internal)?;
            let plan_pricing: String = plan_row.try_get("pricing_version").map_err(internal)?;
            let receipt_digest: String = plan_row
                .try_get("authorization_receipt_digest")
                .map_err(internal)?;

            let plan: RootStageBudgetPlanV1 = serde_json::from_str(&plan_body)
                .map_err(|_| Error::Conflict("root_stage_plan_body_invalid".into()))?;
            if plan_schema != plan.schema_version {
                return Err(Error::Conflict("root_stage_plan_schema_mismatch".into()));
            }
            plan.validate()
                .map_err(|_| Error::Conflict("active_root_stage_plan_unsupported".into()))?;
            let computed_digest = plan
                .digest()
                .map_err(|_| Error::Conflict("active_root_stage_plan_unsupported".into()))?;
            if computed_digest != plan_digest {
                return Err(Error::Conflict(
                    "active_root_stage_plan_digest_mismatch".into(),
                ));
            }
            let budget = &plan.optimization_budget;
            if budget.payer_id != payer_id
                || budget.root_total.currency != plan_currency
                || budget.root_total.pricing_version != plan_pricing
                || money_micros(&budget.root_total, "root_total")? != root_total_micros
                || budget.admin_authorization_receipt_digest.as_deref()
                    != Some(receipt_digest.as_str())
                || budget.root_budget_scope_id != billing_scope
            {
                return Err(Error::Conflict(
                    "active_root_stage_plan_metadata_mismatch".into(),
                ));
            }

            let occupied_by_stage =
                read_stage_occupied_map_in_tx(tx, billing_scope, &currency, &pricing_version)
                    .await?;
            let mut stages = Vec::new();
            for stage in BudgetStage::ALL {
                if matches!(
                    stage,
                    BudgetStage::TaskExecution | BudgetStage::FormalEvaluation
                ) {
                    continue;
                }
                if let Some((per_call_limit_micros, allocated_micros)) =
                    stage_plan_limits_micros(&plan, stage)?
                    && allocated_micros > 0
                {
                    let name = stage.as_str();
                    let occupied_micros = occupied_by_stage.get(name).copied().unwrap_or(0);
                    stages.push(ViewBudgetStageRow {
                        stage: name.to_owned(),
                        per_call_limit_micros,
                        allocated_micros,
                        occupied_micros,
                    });
                }
            }
            Some(ViewBudgetStagePlan {
                seq,
                plan_digest,
                stages,
            })
        }
    };

    Ok(ViewBudgetSummaryRow {
        billing_scope: billing_scope.to_owned(),
        root_budget_id,
        currency,
        pricing_version,
        total_limit_micros,
        per_call_cap_micros,
        spent_micros,
        reserved_micros,
        stopped,
        limit_amend_count,
        stage_plan,
    })
}

/// Schema version for watcher acknowledgement artifacts (`plan2:H3-04`, `plan2:D-121`).
pub const FINDING_ACK_SCHEMA: &str = "rsia.finding_ack.v1";

const FINDING_CANDIDATE_CAP: usize = 64;
const FINDING_MAX_OPERATIONS: usize = 109;
const DAY_MS: i128 = 86_400_000;
const WEEK_MS: i128 = 7 * DAY_MS;

const FINDING_BUDGET_SCOPES_SQL: &str = "SELECT billing_scope FROM root_budget_namespaces WHERE namespace = ?1 ORDER BY billing_scope ASC";
const FINDING_BUDGET_ROOT_PK_SQL: &str = "SELECT billing_scope, root_budget_id, total_limit_micros, spent_micros, reserved_micros, stopped, created_at FROM root_budgets WHERE billing_scope = ?1";
const FINDING_BUDGET_UNCERTAIN_SQL: &str = "SELECT call_id, dispatched_at FROM root_budget_calls INDEXED BY root_budget_calls_active WHERE billing_scope = ?1 AND state = 'uncertain' AND namespace = ?2 LIMIT 64";
const FINDING_CANDIDATE_STALE_SQL: &str = "SELECT candidate_id, created_at_ms FROM view_candidate_index WHERE namespace = ?1 AND state = 'pending' AND created_at_ms <= ?2 ORDER BY created_at_ms ASC, seq ASC LIMIT 64";
const FINDING_RELEASES_PAGE_SQL: &str = "SELECT id, body FROM objects WHERE namespace = ?1 AND kind = 'release' ORDER BY id ASC LIMIT 1000";
const FINDING_RELEASES_HAS_MORE_SQL: &str =
    "SELECT 1 FROM objects WHERE namespace = ?1 AND kind = 'release' AND id > ?2 LIMIT 1";
const FINDING_JOB_LATEST_BY_OP_SQL: &str = concat!(
    "SELECT id, body FROM objects WHERE namespace = ?1 AND ",
    "kind = 'job' AND json_extract(body,'$.schema_version') IN ('rsia.management_job.v1','rsia.management_job.v2') ",
    "AND json_extract(body,'$.operation') = ?2 ",
    "ORDER BY json_extract(body,'$.created_at') DESC, id DESC LIMIT 1"
);
const FINDING_MEMORY_BANKS_SQL: &str = "SELECT bank_id, record_count, active_count, session_active_count FROM memory_banks WHERE namespace = ?1 ORDER BY bank_id ASC LIMIT 100";
const FINDING_REVOKE_CLEANUP_OPEN_SQL: &str = "SELECT job_id, source_id, created_at FROM revoke_cleanup_jobs WHERE namespace = ?1 AND state <> 'complete' AND created_at <= ?2 ORDER BY created_at ASC LIMIT 64";
const FINDING_BACKUP_RECENT_SQL: &str = concat!(
    "SELECT id, body FROM objects WHERE namespace = ?1 AND ",
    "kind = 'job' AND json_extract(body,'$.schema_version') IN ('rsia.management_job.v1','rsia.management_job.v2') ",
    "AND json_extract(body,'$.operation') = 'backup.create' ",
    "ORDER BY json_extract(body,'$.created_at') DESC, id DESC LIMIT 20"
);
const FINDING_ACK_PK_SQL: &str =
    "SELECT body FROM objects WHERE namespace = ?1 AND kind = 'artifact' AND id = ?2";

/// Stored watcher acknowledgement artifact (`rsia.finding_ack.v1`, `plan2:H3-04`, `plan2:D-121`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FindingAckRecord {
    pub schema_version: String,
    pub id: String,
    pub finding_key: String,
    pub kind: String,
    pub actor: String,
    pub note_sha256: Option<String>,
    pub created_at_ms: i64,
}

/// Unstopped root budget at or above 80% utilization (`budget_low`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewFindingBudgetRow {
    pub billing_scope: String,
    pub root_budget_id: String,
    pub used_micros: u64,
    pub limit_micros: u64,
    pub created_at_s: i64,
}

/// Uncertain root budget call dispatched at least 24 hours ago (`budget_unreconciled`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewFindingUncertainCall {
    pub billing_scope: String,
    pub call_id: String,
    pub dispatched_at_s: i64,
}

/// Pending candidate created at least 7 days ago (`candidate_pending_stale`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewFindingStaleCandidate {
    pub candidate_id: String,
    pub created_at_ms: i64,
}

/// Release recorded in `rolled_back` state (`rollback_recorded`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewFindingRolledBackRelease {
    pub profile_id: String,
    pub release_id: String,
    pub expected_pointer_epoch: u64,
}

/// Management operation whose latest job ended in `blocked` (`job_blocked`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewFindingBlockedJob {
    pub operation: String,
    pub job_id: String,
    pub created_at_s: i64,
}

/// Instance-level capacity counts matching admission scope (`capacity_near_limit`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewFindingInstanceCapacity {
    pub runs_used: u64,
    pub runs_limit: u64,
    pub events_used: u64,
    pub events_limit: u64,
    pub skills_used: u64,
    pub skills_limit: u64,
}

/// Per-bank memory capacity counts (`capacity_near_limit`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewFindingBankCapacity {
    pub bank_id: String,
    pub records_total: u64,
    pub records_total_limit: u64,
    pub active_shared: u64,
    pub active_shared_limit: u64,
    pub active_session: u64,
    pub active_session_limit: u64,
}

/// Unfinished revocation cleanup job created at least 24 hours ago (`revoke_cleanup_pending`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewFindingOpenCleanupJob {
    pub source_id: String,
    pub job_id: String,
    pub created_at_s: i64,
}

/// Backup recency judgment over the latest 20 `backup.create` jobs (`backup_stale`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ViewFindingBackupStatus {
    Fresh,
    Stale { last_success: Option<(String, i64)> },
}

/// Complete single-transaction inputs read for `view.findings.list` (`plan2:H3-01`, `plan2:H3-02`, `plan2:H3-03`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingsInputs {
    pub budget_low: Vec<ViewFindingBudgetRow>,
    pub budget_unreconciled: Vec<ViewFindingUncertainCall>,
    pub candidate_pending_stale: Vec<ViewFindingStaleCandidate>,
    pub rollback_recorded: Vec<ViewFindingRolledBackRelease>,
    pub rollback_source_truncated: bool,
    pub job_blocked: Vec<ViewFindingBlockedJob>,
    pub instance_capacity: ViewFindingInstanceCapacity,
    pub bank_capacities: Vec<ViewFindingBankCapacity>,
    pub revoke_cleanup_pending: Vec<ViewFindingOpenCleanupJob>,
    pub backup_status: ViewFindingBackupStatus,
}

fn is_lower_hex_len(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_ackable_finding_kind(kind: &str) -> bool {
    matches!(
        kind,
        "host_cert_expiring"
            | "budget_low"
            | "budget_unreconciled"
            | "candidate_pending_stale"
            | "rollback_recorded"
            | "job_blocked"
            | "recall_silent"
            | "capture_silent"
            | "capacity_near_limit"
            | "revoke_cleanup_pending"
            | "backup_stale"
    )
}

pub(crate) async fn read_finding_ack_in_tx(
    tx: &mut Transaction<'_, Sqlite>,
    namespace: &str,
    finding_key: &str,
    expected_kind: Option<&str>,
) -> Result<Option<FindingAckRecord>> {
    if !is_lower_hex_len(finding_key, 32) {
        return Err(Error::Invalid("invalid_input".into()));
    }
    let expected_id = format!("fack-{finding_key}");
    let body: Option<String> = sqlx::query_scalar(FINDING_ACK_PK_SQL)
        .bind(namespace)
        .bind(&expected_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(internal)?;
    let Some(body) = body else {
        return Ok(None);
    };
    let parsed = parse_strict_json(&body)
        .map_err(|_| Error::Conflict("finding_ack_invalid_shape".into()))?;
    let record: FindingAckRecord = serde_json::from_value(parsed)
        .map_err(|_| Error::Conflict("finding_ack_invalid_shape".into()))?;
    let note_ok = record
        .note_sha256
        .as_deref()
        .is_none_or(|digest| is_lower_hex_len(digest, 64));
    if record.schema_version != FINDING_ACK_SCHEMA
        || record.id != expected_id
        || record.finding_key != finding_key
        || !is_ackable_finding_kind(&record.kind)
        || expected_kind.is_some_and(|kind| record.kind != kind)
        || record.actor.is_empty()
        || !note_ok
    {
        return Err(Error::Conflict("finding_ack_invalid_shape".into()));
    }
    Ok(Some(record))
}

pub(crate) async fn collect_findings_inputs_in_tx(
    tx: &mut Transaction<'_, Sqlite>,
    namespace: &str,
    limits: CapacityLimits,
    as_of_ms: i64,
    operations: &[&str],
) -> Result<FindingsInputs> {
    if operations.len() > FINDING_MAX_OPERATIONS {
        return Err(Error::Invalid("view_bound_exceeded".into()));
    }
    let as_of_i128 = i128::from(as_of_ms);

    // 1. budget_low + budget_unreconciled over all billing_scopes bound to this namespace.
    let scopes: Vec<String> = sqlx::query_scalar(FINDING_BUDGET_SCOPES_SQL)
        .bind(namespace)
        .fetch_all(&mut **tx)
        .await
        .map_err(internal)?;
    let mut budget_low = Vec::new();
    let mut budget_unreconciled = Vec::new();
    for scope in &scopes {
        if budget_low.len() < FINDING_CANDIDATE_CAP
            && let Some(row) = sqlx::query(FINDING_BUDGET_ROOT_PK_SQL)
                .bind(scope)
                .fetch_optional(&mut **tx)
                .await
                .map_err(internal)?
        {
            let stopped: i64 = row.try_get("stopped").map_err(internal)?;
            if stopped == 0 {
                let total_limit: i64 = row.try_get("total_limit_micros").map_err(internal)?;
                let spent: i64 = row.try_get("spent_micros").map_err(internal)?;
                let reserved: i64 = row.try_get("reserved_micros").map_err(internal)?;
                let created_at_s: i64 = row.try_get("created_at").map_err(internal)?;
                let limit_u64 = u64::try_from(total_limit).map_err(internal)?;
                let used_u64 = u64::try_from(spent)
                    .map_err(internal)?
                    .saturating_add(u64::try_from(reserved).map_err(internal)?);
                if limit_u64 > 0 && u128::from(used_u64) * 100 >= u128::from(limit_u64) * 80 {
                    budget_low.push(ViewFindingBudgetRow {
                        billing_scope: scope.clone(),
                        root_budget_id: row.try_get("root_budget_id").map_err(internal)?,
                        used_micros: used_u64,
                        limit_micros: limit_u64,
                        created_at_s,
                    });
                }
            }
        }
        if budget_unreconciled.len() < FINDING_CANDIDATE_CAP {
            let calls = sqlx::query(FINDING_BUDGET_UNCERTAIN_SQL)
                .bind(scope)
                .bind(namespace)
                .fetch_all(&mut **tx)
                .await
                .map_err(internal)?;
            for row in calls {
                if budget_unreconciled.len() >= FINDING_CANDIDATE_CAP {
                    break;
                }
                let dispatched_at: Option<i64> = row.try_get("dispatched_at").map_err(internal)?;
                if let Some(ts) = dispatched_at
                    && as_of_i128 - i128::from(ts) * 1_000 >= DAY_MS
                {
                    budget_unreconciled.push(ViewFindingUncertainCall {
                        billing_scope: scope.clone(),
                        call_id: row.try_get("call_id").map_err(internal)?,
                        dispatched_at_s: ts,
                    });
                }
            }
        }
    }

    // 2. candidate_pending_stale: pending candidates created >= 7 days before as_of_ms.
    let stale_cutoff_ms = i64::try_from(as_of_i128 - WEEK_MS).unwrap_or(i64::MIN);
    let stale_rows = sqlx::query(FINDING_CANDIDATE_STALE_SQL)
        .bind(namespace)
        .bind(stale_cutoff_ms)
        .fetch_all(&mut **tx)
        .await
        .map_err(internal)?;
    let mut candidate_pending_stale = Vec::with_capacity(stale_rows.len());
    for row in stale_rows {
        candidate_pending_stale.push(ViewFindingStaleCandidate {
            candidate_id: row.try_get("candidate_id").map_err(internal)?,
            created_at_ms: row.try_get("created_at_ms").map_err(internal)?,
        });
    }

    // 3. rollback_recorded: up to 1,000 release rows by PK, sorted by (epoch DESC, id ASC), top 64.
    let release_rows = sqlx::query(FINDING_RELEASES_PAGE_SQL)
        .bind(namespace)
        .fetch_all(&mut **tx)
        .await
        .map_err(internal)?;
    let mut last_release_id: Option<String> = None;
    let mut rollback_recorded = Vec::new();
    for row in &release_rows {
        let row_id: String = row.try_get("id").map_err(internal)?;
        let body: String = row.try_get("body").map_err(internal)?;
        last_release_id = Some(row_id.clone());
        let Ok(value) = serde_json::from_str::<Value>(&body) else {
            continue;
        };
        if value["schema_version"].as_str() != Some("rsia.persistent_release.v1")
            || value["state"].as_str() != Some("rolled_back")
            || value["id"].as_str() != Some(row_id.as_str())
        {
            continue;
        }
        let (Some(profile_id), Some(epoch)) = (
            value["profile_id"].as_str(),
            value["expected_pointer_epoch"].as_u64(),
        ) else {
            continue;
        };
        rollback_recorded.push(ViewFindingRolledBackRelease {
            profile_id: profile_id.to_owned(),
            release_id: row_id,
            expected_pointer_epoch: epoch,
        });
    }
    let rollback_source_truncated = if release_rows.len() == 1000 {
        if let Some(last_id) = last_release_id {
            sqlx::query_scalar::<_, i64>(FINDING_RELEASES_HAS_MORE_SQL)
                .bind(namespace)
                .bind(&last_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(internal)?
                .is_some()
        } else {
            false
        }
    } else {
        false
    };
    rollback_recorded.sort_by(|a, b| {
        (std::cmp::Reverse(a.expected_pointer_epoch), &a.release_id)
            .cmp(&(std::cmp::Reverse(b.expected_pointer_epoch), &b.release_id))
    });
    rollback_recorded.truncate(FINDING_CANDIDATE_CAP);

    // 4. job_blocked: latest management job per registered operation (<= 109 queries).
    let mut job_blocked = Vec::new();
    for &op in operations {
        if job_blocked.len() >= FINDING_CANDIDATE_CAP {
            break;
        }
        let Some(row) = sqlx::query(FINDING_JOB_LATEST_BY_OP_SQL)
            .bind(namespace)
            .bind(op)
            .fetch_optional(&mut **tx)
            .await
            .map_err(internal)?
        else {
            continue;
        };
        let row_id: String = row.try_get("id").map_err(internal)?;
        let body: String = row.try_get("body").map_err(internal)?;
        let value: Value = serde_json::from_str(&body)
            .map_err(|_| Error::Conflict("management_job_invalid_shape".into()))?;
        let job = view_job_row_from_versioned(management_job_from_value(value)?, &row_id)?;
        if job.state == ManagementJobState::Blocked {
            job_blocked.push(ViewFindingBlockedJob {
                operation: job.operation,
                job_id: job.job_id,
                created_at_s: job.created_at,
            });
        }
    }

    // 5. capacity_near_limit: instance admission counters first, then up to 100 memory banks.
    let instance_capacity = ViewFindingInstanceCapacity {
        runs_used: capacity_runs_in_tx(tx).await?,
        runs_limit: limits.runs,
        events_used: capacity_events_in_tx(tx).await?,
        events_limit: MAX_EVENTS,
        skills_used: capacity_skills_in_tx(tx).await?,
        skills_limit: MAX_SKILLS,
    };
    let bank_rows = sqlx::query(FINDING_MEMORY_BANKS_SQL)
        .bind(namespace)
        .fetch_all(&mut **tx)
        .await
        .map_err(internal)?;
    let mut bank_capacities = Vec::with_capacity(bank_rows.len());
    for row in bank_rows {
        let record_count = u64::try_from(row.try_get::<i64, _>("record_count").map_err(internal)?)
            .map_err(internal)?;
        let active_count = u64::try_from(row.try_get::<i64, _>("active_count").map_err(internal)?)
            .map_err(internal)?;
        let session_active_count = u64::try_from(
            row.try_get::<i64, _>("session_active_count")
                .map_err(internal)?,
        )
        .map_err(internal)?;
        bank_capacities.push(ViewFindingBankCapacity {
            bank_id: row.try_get("bank_id").map_err(internal)?,
            records_total: record_count,
            records_total_limit: MAX_MEMORY_RECORDS,
            active_shared: active_count.saturating_sub(session_active_count),
            active_shared_limit: limits.active_shared_records,
            active_session: session_active_count,
            active_session_limit: limits.active_session_records,
        });
    }

    // 6. revoke_cleanup_pending: open jobs (state <> 'complete') >= 24h old.
    let cleanup_cutoff_s =
        i64::try_from((as_of_i128 - DAY_MS).div_euclid(1_000)).unwrap_or(i64::MIN);
    let cleanup_rows = sqlx::query(FINDING_REVOKE_CLEANUP_OPEN_SQL)
        .bind(namespace)
        .bind(cleanup_cutoff_s)
        .fetch_all(&mut **tx)
        .await
        .map_err(internal)?;
    let mut revoke_cleanup_pending = Vec::with_capacity(cleanup_rows.len());
    for row in cleanup_rows {
        revoke_cleanup_pending.push(ViewFindingOpenCleanupJob {
            source_id: row.try_get("source_id").map_err(internal)?,
            job_id: row.try_get("job_id").map_err(internal)?,
            created_at_s: row.try_get("created_at").map_err(internal)?,
        });
    }

    // 7. backup_stale: most recent 20 backup.create jobs in (created_at DESC, id DESC) order.
    let backup_rows = sqlx::query(FINDING_BACKUP_RECENT_SQL)
        .bind(namespace)
        .fetch_all(&mut **tx)
        .await
        .map_err(internal)?;
    let mut latest_success: Option<(String, i64)> = None;
    for row in backup_rows {
        let row_id: String = row.try_get("id").map_err(internal)?;
        let body: String = row.try_get("body").map_err(internal)?;
        let value: Value = serde_json::from_str(&body)
            .map_err(|_| Error::Conflict("management_job_invalid_shape".into()))?;
        let job = view_job_row_from_versioned(management_job_from_value(value)?, &row_id)?;
        if job.state == ManagementJobState::Succeeded {
            latest_success = Some((job.job_id, job.created_at));
            break;
        }
    }
    let backup_status = match latest_success {
        None => ViewFindingBackupStatus::Stale { last_success: None },
        Some((job_id, created_at_s))
            if as_of_i128 - i128::from(created_at_s) * 1_000 >= WEEK_MS =>
        {
            ViewFindingBackupStatus::Stale {
                last_success: Some((job_id, created_at_s)),
            }
        }
        Some(_) => ViewFindingBackupStatus::Fresh,
    };

    Ok(FindingsInputs {
        budget_low,
        budget_unreconciled,
        candidate_pending_stale,
        rollback_recorded,
        rollback_source_truncated,
        job_blocked,
        instance_capacity,
        bank_capacities,
        revoke_cleanup_pending,
        backup_status,
    })
}

const FINDING_ACK_PREFIX_START: &str = "fack-";
/// ASCII '.' immediately follows '-' (45 -> 46), bounding the `fack-*` primary-key range.
const FINDING_ACK_PREFIX_END: &str = "fack.";

const FINDING_ACK_COUNT_INSTANCE_SQL: &str = concat!(
    "SELECT COUNT(*) FROM objects ",
    "WHERE kind = 'artifact' AND id >= ?1 AND id < ?2 ",
    "AND json_extract(body, '$.schema_version') = ?3"
);

const FINDING_ACK_NAMESPACES_SQL: &str = concat!(
    "SELECT DISTINCT namespace FROM objects ",
    "WHERE kind = 'artifact' AND id >= ?1 AND id < ?2 ",
    "AND json_extract(body, '$.schema_version') = ?3 ",
    "ORDER BY namespace ASC"
);

const FINDING_ACK_RANGE_NS_SQL: &str = concat!(
    "SELECT id, body FROM objects ",
    "WHERE namespace = ?1 AND kind = 'artifact' AND id >= ?2 AND id < ?3 ",
    "ORDER BY id ASC"
);

const FINDING_ACK_DELETE_PK_SQL: &str =
    "DELETE FROM objects WHERE namespace = ?1 AND kind = 'artifact' AND id = ?2";

impl Session {
    /// Read one stored `rsia.finding_ack.v1` record in this write transaction
    /// (`plan2:H3-04`).
    pub async fn read_finding_ack(
        &mut self,
        ctx: &Context,
        finding_key: &str,
    ) -> Result<Option<FindingAckRecord>> {
        read_finding_ack_in_tx(&mut self.tx, ctx.namespace(), finding_key, None).await
    }

    /// Collect watcher candidate inputs inside the caller's write transaction
    /// using the exact same single-snapshot queries as `view.findings.list`
    /// (`plan2:H3-04`).
    pub async fn collect_findings_inputs(
        &mut self,
        ctx: &Context,
        as_of_ms: i64,
        operations: &[&str],
    ) -> Result<FindingsInputs> {
        collect_findings_inputs_in_tx(
            &mut self.tx,
            ctx.namespace(),
            self.limits,
            as_of_ms,
            operations,
        )
        .await
    }

    /// Collect watcher candidate inputs for a named namespace inside the same
    /// write transaction (used only when instance-wide `finding_acks` capacity
    /// GC needs to inspect another namespace's active candidate keys).
    pub async fn collect_findings_inputs_for_namespace(
        &mut self,
        namespace: &str,
        as_of_ms: i64,
        operations: &[&str],
    ) -> Result<FindingsInputs> {
        identifier(namespace)?;
        collect_findings_inputs_in_tx(&mut self.tx, namespace, self.limits, as_of_ms, operations)
            .await
    }

    /// Count stored `rsia.finding_ack.v1` records across the entire instance
    /// (`plan2:AM-07`, `plan2:H3-04`).
    pub async fn count_finding_acks_instance(&mut self) -> Result<u64> {
        let count: i64 = sqlx::query_scalar(FINDING_ACK_COUNT_INSTANCE_SQL)
            .bind(FINDING_ACK_PREFIX_START)
            .bind(FINDING_ACK_PREFIX_END)
            .bind(FINDING_ACK_SCHEMA)
            .fetch_one(&mut *self.tx)
            .await
            .map_err(internal)?;
        u64::try_from(count).map_err(internal)
    }

    /// List distinct namespaces currently holding at least one `rsia.finding_ack.v1`
    /// record (`plan2:AM-07`, `plan2:H3-04`).
    pub async fn finding_ack_namespaces(&mut self) -> Result<Vec<String>> {
        sqlx::query_scalar(FINDING_ACK_NAMESPACES_SQL)
            .bind(FINDING_ACK_PREFIX_START)
            .bind(FINDING_ACK_PREFIX_END)
            .bind(FINDING_ACK_SCHEMA)
            .fetch_all(&mut *self.tx)
            .await
            .map_err(internal)
    }

    /// Delete stored `rsia.finding_ack.v1` records in `namespace` whose
    /// `finding_key` is not in `active_keys`, scanning the `objects` primary-key
    /// range `(namespace, kind='artifact', 'fack-'..'fack.')` (`plan2:H3-04`).
    pub async fn delete_stale_finding_acks_in_namespace(
        &mut self,
        namespace: &str,
        active_keys: &BTreeSet<String>,
    ) -> Result<u64> {
        identifier(namespace)?;
        let rows = sqlx::query(FINDING_ACK_RANGE_NS_SQL)
            .bind(namespace)
            .bind(FINDING_ACK_PREFIX_START)
            .bind(FINDING_ACK_PREFIX_END)
            .fetch_all(&mut *self.tx)
            .await
            .map_err(internal)?;
        let mut stale_ids = Vec::new();
        for row in rows {
            let id: String = row.try_get("id").map_err(internal)?;
            let body: String = row.try_get("body").map_err(internal)?;
            let Ok(parsed) = parse_strict_json(&body) else {
                continue;
            };
            let Ok(record) = serde_json::from_value::<FindingAckRecord>(parsed) else {
                continue;
            };
            if record.schema_version != FINDING_ACK_SCHEMA || record.id != id {
                continue;
            }
            if !active_keys.contains(&record.finding_key) {
                stale_ids.push(id);
            }
        }
        let mut deleted: u64 = 0;
        for id in stale_ids {
            let res = sqlx::query(FINDING_ACK_DELETE_PK_SQL)
                .bind(namespace)
                .bind(&id)
                .execute(&mut *self.tx)
                .await
                .map_err(internal)?;
            deleted = deleted.saturating_add(res.rows_affected());
        }
        Ok(deleted)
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
