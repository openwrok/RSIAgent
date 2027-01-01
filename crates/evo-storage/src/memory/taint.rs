//! Read-only forward closure of what a memory record, a run or an ingest
//! influenced (plan2:A2-08, plan2:RV-71, plan2:AM-32).
//!
//! Six kinds of edge, from four places: the dependency table (version,
//! promotion and other derivation), the recall receipt items, and the run and
//! the snapshot of a receipt. A snapshot is listed and not expanded. The walk
//! is breadth first, deduplicated and deterministic, and writes nothing.
use crate::revocation::{service_run_body, valid_service_run_source};
use crate::{Store, internal};
use evo_core::{Context, Error, Result, Role, canonical_fingerprint, identifier};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Row, Sqlite, Transaction};
use std::collections::{HashSet, VecDeque};

/// Items of one report page.
pub const TAINT_PAGE_ITEMS: usize = 10_000;
/// Serialized bytes of the items of one page, which leaves room for the rest of
/// the management job that stores them (4 MiB).
pub const TAINT_PAGE_BYTES: usize = 3 * 1024 * 1024;
/// Nodes one walk may visit, listed or only passed through.
pub const TAINT_WALK_NODES: usize = 200_000;

const REDACTED_SCHEMA: &str = "rsia.redacted.v1";
const RUN_ARCHIVE_SCHEMA: &str = "rsia.service_run_archive.v1";
const CURSOR_PREFIX: &str = "t1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaintSourceKind {
    Record,
    Run,
    Ingest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaintSource {
    pub kind: TaintSourceKind,
    pub id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaintKind {
    Record,
    Run,
    Ingest,
    Receipt,
    Snapshot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaintRole {
    Root,
    Offered,
    Delivered,
    Version,
    Promotion,
    Derived,
    ReceiptRun,
    ReceiptSnapshot,
}

/// Exactly five fields, none of them content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaintItem {
    pub kind: TaintKind,
    pub id: String,
    pub digest: Option<String>,
    pub state: Option<String>,
    pub role: TaintRole,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaintPage {
    pub items: Vec<TaintItem>,
    pub truncated: bool,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct TaintLimits {
    pub page_items: usize,
    pub page_bytes: usize,
    pub walk_nodes: usize,
}

impl Default for TaintLimits {
    fn default() -> Self {
        Self {
            page_items: TAINT_PAGE_ITEMS,
            page_bytes: TAINT_PAGE_BYTES,
            walk_nodes: TAINT_WALK_NODES,
        }
    }
}

/// A position in the walk: how many items were served and what they were.
struct Cursor {
    offset: usize,
    binding: String,
    prefix: String,
}

impl Cursor {
    fn parse(text: &str) -> Result<Self> {
        let refused = || Error::Invalid("invalid_input".into());
        let parts: Vec<&str> = text.split('.').collect();
        let [CURSOR_PREFIX, offset, binding, prefix] = parts[..] else {
            return Err(refused());
        };
        let hex = |value: &str| {
            value.len() == 64
                && value
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        };
        let number: usize = offset.parse().map_err(|_| refused())?;
        if number == 0 || number.to_string() != offset || !hex(binding) || !hex(prefix) {
            return Err(refused());
        }
        Ok(Self {
            offset: number,
            binding: binding.into(),
            prefix: prefix.into(),
        })
    }
}

fn binding(ctx: &Context, bank_id: &str, source: &TaintSource) -> Result<String> {
    canonical_fingerprint(&json!({"schema": "rsia.memory_taint_cursor.v1",
        "namespace": ctx.namespace(), "bank_id": bank_id, "source": source}))
}

/// Refuses a cursor that cannot belong to this request, before any read.
pub fn check_taint_cursor(
    ctx: &Context,
    bank_id: &str,
    source: &TaintSource,
    cursor: &str,
) -> Result<()> {
    if Cursor::parse(cursor)?.binding != binding(ctx, bank_id, source)? {
        return Err(Error::Invalid("invalid_input".into()));
    }
    Ok(())
}

/// The chain of digests over the identity of the items already served.
fn chain(previous: &str, item: &TaintItem) -> Result<String> {
    canonical_fingerprint(&json!([previous, item.kind, item.id, item.role]))
}

fn broken(what: &str) -> Error {
    Error::Conflict(format!("memory taint graph is broken: {what}"))
}

/// A node still to be expanded.
enum Node {
    Record {
        bank_id: String,
        id: String,
    },
    Run {
        id: String,
    },
    /// A dependency node the report has no kind for; only walked through.
    Other {
        kind: String,
        id: String,
    },
}

struct Walk<'a, 't> {
    tx: &'a mut Transaction<'t, Sqlite>,
    namespace: &'a str,
    now_ms: i64,
    limits: TaintLimits,
    queue: VecDeque<Node>,
    seen: HashSet<(String, String)>,
    items: Vec<TaintItem>,
}

impl Walk<'_, '_> {
    /// Marks a node; `false` when it was met before.
    fn visit(&mut self, kind: &str, id: &str) -> Result<bool> {
        if !self.seen.insert((kind.into(), id.into())) {
            return Ok(false);
        }
        if self.seen.len() > self.limits.walk_nodes {
            return Err(Error::Conflict(format!(
                "memory taint walk exceeds {} nodes; it is refused, not cut short",
                self.limits.walk_nodes
            )));
        }
        Ok(true)
    }

    fn list(
        &mut self,
        kind: TaintKind,
        id: &str,
        digest: Option<String>,
        state: Option<&str>,
        role: TaintRole,
    ) {
        self.items.push(TaintItem {
            kind,
            id: id.into(),
            digest,
            state: state.map(str::to_owned),
            role,
        });
    }

    /// Lists a record of this namespace. The parent and the promotion source
    /// decide the role of the edge that led here.
    async fn record(&mut self, id: &str, from: Option<&str>) -> Result<()> {
        if !self.visit("record", id)? {
            return Ok(());
        }
        let row = sqlx::query(
            "SELECT r.bank_id,r.content_sha256,r.state,r.parent_record_id,r.promoted_from
               FROM memory_records r JOIN memory_banks b ON b.bank_id=r.bank_id
              WHERE r.record_id=? AND b.namespace=?",
        )
        .bind(id)
        .bind(self.namespace)
        .fetch_optional(&mut **self.tx)
        .await
        .map_err(internal)?
        .ok_or_else(|| broken("a dependency names a record this namespace does not hold"))?;
        let parent: Option<String> = row.try_get("parent_record_id").map_err(internal)?;
        let promoted: Option<String> = row.try_get("promoted_from").map_err(internal)?;
        let role = match from {
            None => TaintRole::Root,
            Some(from) if parent.as_deref() == Some(from) => TaintRole::Version,
            Some(from) if promoted.as_deref() == Some(from) => TaintRole::Promotion,
            Some(_) => TaintRole::Derived,
        };
        let digest: String = row.try_get("content_sha256").map_err(internal)?;
        let state: String = row.try_get("state").map_err(internal)?;
        self.list(TaintKind::Record, id, Some(digest), Some(&state), role);
        self.queue.push_back(Node::Record {
            bank_id: row.try_get("bank_id").map_err(internal)?,
            id: id.into(),
        });
        Ok(())
    }

    async fn body(&mut self, kind: &str, id: &str) -> Result<Option<Value>> {
        let body: Option<String> =
            sqlx::query_scalar("SELECT body FROM objects WHERE namespace=? AND kind=? AND id=?")
                .bind(self.namespace)
                .bind(kind)
                .bind(id)
                .fetch_optional(&mut **self.tx)
                .await
                .map_err(internal)?;
        body.map(|body| serde_json::from_str(&body).map_err(|_| broken("an unreadable object")))
            .transpose()
    }

    /// Whether the memory tables name `id` as a run.
    async fn named_as_run(&mut self, id: &str) -> Result<bool> {
        sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM memory_banks b JOIN memory_recall_receipts c
                             ON c.bank_id=b.bank_id WHERE b.namespace=?1 AND c.run_id=?2)
                 OR EXISTS(SELECT 1 FROM memory_banks b JOIN memory_records r
                             ON r.bank_id=b.bank_id WHERE b.namespace=?1 AND r.run_id=?2)",
        )
        .bind(self.namespace)
        .bind(id)
        .fetch_one(&mut **self.tx)
        .await
        .map_err(internal)
    }

    /// The state of the run `id` stored as `kind`, `None` when the object is no
    /// run. A missing object is a break unless a tombstone accounts for it.
    async fn run_state(&mut self, kind: &str, id: &str) -> Result<Option<&'static str>> {
        let Some(value) = self.body(kind, id).await? else {
            if self.body("tombstone", id).await?.is_none() {
                return Err(broken("a dependency names an object that does not exist"));
            }
            let run = kind == "run" || self.named_as_run(id).await?;
            return Ok(run.then_some("redacted"));
        };
        let schema = value.get("schema_version").and_then(Value::as_str);
        if schema == Some(REDACTED_SCHEMA) {
            let run = kind == "run" || self.named_as_run(id).await?;
            return Ok(run.then_some("redacted"));
        }
        if kind == "run" {
            return Ok(Some("live"));
        }
        if schema == Some(RUN_ARCHIVE_SCHEMA) {
            return Ok(Some("archived"));
        }
        if service_run_body(&value).is_some() {
            if !valid_service_run_source(self.tx, self.namespace, id, &value).await? {
                return Err(broken("a service run without its own id or snapshot edge"));
            }
            return Ok(Some("live"));
        }
        Ok(None)
    }

    /// A node of the dependency table that is not a memory record.
    async fn object(&mut self, kind: &str, id: &str, role: TaintRole) -> Result<()> {
        if kind == "run" || kind == "artifact" {
            if self.seen.contains(&("run".into(), id.into())) {
                return Ok(());
            }
            if let Some(state) = self.run_state(kind, id).await? {
                self.visit("run", id)?;
                self.list(TaintKind::Run, id, None, Some(state), role);
                self.queue.push_back(Node::Run { id: id.into() });
                return Ok(());
            }
        }
        if self.visit(&format!("dependency:{kind}"), id)? {
            self.queue.push_back(Node::Other {
                kind: kind.into(),
                id: id.into(),
            });
        }
        Ok(())
    }

    /// Everything that depends on `dst`, in a fixed order.
    async fn dependents(
        &mut self,
        dst_kinds: [&str; 2],
        dst_id: &str,
        from_record: Option<&str>,
    ) -> Result<()> {
        let room = self.limits.walk_nodes.saturating_add(1);
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT src_kind,src_id FROM dependencies
              WHERE namespace=? AND dst_kind IN (?,?) AND dst_id=?
              ORDER BY src_kind,src_id,dst_kind LIMIT ?",
        )
        .bind(self.namespace)
        .bind(dst_kinds[0])
        .bind(dst_kinds[1])
        .bind(dst_id)
        .bind(i64::try_from(room).map_err(internal)?)
        .fetch_all(&mut **self.tx)
        .await
        .map_err(internal)?;
        if rows.len() >= room {
            return Err(Error::Conflict(
                "memory taint walk meets more edges than it may visit".into(),
            ));
        }
        for (kind, id) in rows {
            if identifier(&id).is_err() || identifier(&kind).is_err() {
                return Err(broken("a dependency with an invalid endpoint"));
            }
            if kind == "memory_record" {
                // Without a record on the other end the edge is only derivation.
                self.record(&id, Some(from_record.unwrap_or(""))).await?;
            } else {
                self.object(&kind, &id, TaintRole::Derived).await?;
            }
        }
        Ok(())
    }

    /// The receipts that offered or delivered a record, each with its run and
    /// its snapshot.
    async fn receipts(&mut self, bank_id: &str, record_id: &str) -> Result<()> {
        let rows = sqlx::query(
            "SELECT c.receipt_id AS receipt_id, c.run_id AS run_id, c.snapshot_id AS snapshot_id,
                    MAX(i.role='delivered') AS delivered
               FROM memory_recall_receipt_items i
               JOIN memory_recall_receipts c
                 ON c.receipt_id=i.receipt_id AND c.bank_id=i.bank_id
              WHERE i.bank_id=? AND i.record_id=?
              GROUP BY c.receipt_id ORDER BY c.receipt_id",
        )
        .bind(bank_id)
        .bind(record_id)
        .fetch_all(&mut **self.tx)
        .await
        .map_err(internal)?;
        for row in rows {
            let receipt: String = row.try_get("receipt_id").map_err(internal)?;
            if !self.visit("receipt", &receipt)? {
                continue;
            }
            let delivered: i64 = row.try_get("delivered").map_err(internal)?;
            let role = if delivered != 0 {
                TaintRole::Delivered
            } else {
                TaintRole::Offered
            };
            self.list(TaintKind::Receipt, &receipt, None, None, role);
            let run: String = row.try_get("run_id").map_err(internal)?;
            let kind = if self.body("artifact", &run).await?.is_none()
                && self.body("run", &run).await?.is_some()
            {
                "run"
            } else {
                "artifact"
            };
            self.object(kind, &run, TaintRole::ReceiptRun).await?;
            if !self.seen.contains(&("run".into(), run.clone())) {
                return Err(broken("a receipt names an object that is not a run"));
            }
            let snapshot: Option<String> = row.try_get("snapshot_id").map_err(internal)?;
            if let Some(snapshot) = snapshot {
                self.snapshot(bank_id, &snapshot).await?;
            }
        }
        Ok(())
    }

    /// An expired snapshot may already be deleted while its receipts remain
    /// (plan2:A1-13), and then there is nothing to list.
    async fn snapshot(&mut self, bank_id: &str, snapshot_id: &str) -> Result<()> {
        if !self.visit("snapshot", snapshot_id)? {
            return Ok(());
        }
        let row: Option<(String, i64)> = sqlx::query_as(
            "SELECT request_digest,expires_at_ms FROM memory_snapshots
              WHERE bank_id=? AND snapshot_id=?",
        )
        .bind(bank_id)
        .bind(snapshot_id)
        .fetch_optional(&mut **self.tx)
        .await
        .map_err(internal)?;
        if let Some((digest, expires_at_ms)) = row {
            let state = if expires_at_ms <= self.now_ms {
                "expired"
            } else {
                "live"
            };
            self.list(
                TaintKind::Snapshot,
                snapshot_id,
                Some(digest),
                Some(state),
                TaintRole::ReceiptSnapshot,
            );
        }
        Ok(())
    }

    async fn roots(&mut self, bank_id: &str, source: &TaintSource) -> Result<()> {
        match source.kind {
            TaintSourceKind::Record => {
                let held: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM memory_records WHERE bank_id=? AND record_id=?)",
                )
                .bind(bank_id)
                .bind(&source.id)
                .fetch_one(&mut **self.tx)
                .await
                .map_err(internal)?;
                if !held {
                    return Err(Error::NotFound);
                }
                self.record(&source.id, None).await
            }
            TaintSourceKind::Run => {
                let kind = if self.body("artifact", &source.id).await?.is_some() {
                    "artifact"
                } else if self.body("run", &source.id).await?.is_some()
                    || self.body("tombstone", &source.id).await?.is_some()
                {
                    "run"
                } else {
                    return Err(Error::NotFound);
                };
                let Some(state) = self.run_state(kind, &source.id).await? else {
                    return Err(Error::NotFound);
                };
                self.visit("run", &source.id)?;
                self.list(
                    TaintKind::Run,
                    &source.id,
                    None,
                    Some(state),
                    TaintRole::Root,
                );
                self.queue.push_back(Node::Run {
                    id: source.id.clone(),
                });
                Ok(())
            }
            TaintSourceKind::Ingest => {
                let row: Option<(String, String)> = sqlx::query_as(
                    "SELECT payload_sha256,status FROM memory_ingests
                      WHERE bank_id=? AND ingest_id=?
                      ORDER BY recorded_at_ms DESC,bank_epoch_id DESC LIMIT 1",
                )
                .bind(bank_id)
                .bind(&source.id)
                .fetch_optional(&mut **self.tx)
                .await
                .map_err(internal)?;
                let (digest, status) = row.ok_or(Error::NotFound)?;
                self.visit("ingest", &source.id)?;
                self.list(
                    TaintKind::Ingest,
                    &source.id,
                    Some(digest),
                    Some(&status),
                    TaintRole::Root,
                );
                let records: Vec<String> = sqlx::query_scalar(
                    "SELECT record_id FROM memory_records WHERE bank_id=? AND ingest_id=?
                      ORDER BY commit_seq",
                )
                .bind(bank_id)
                .bind(&source.id)
                .fetch_all(&mut **self.tx)
                .await
                .map_err(internal)?;
                for record in records {
                    self.record(&record, None).await?;
                }
                Ok(())
            }
        }
    }

    /// Walks until `wanted` items are listed or nothing is left.
    async fn run(&mut self, wanted: usize) -> Result<()> {
        while self.items.len() < wanted {
            let Some(node) = self.queue.pop_front() else {
                break;
            };
            match node {
                Node::Record { bank_id, id } => {
                    self.dependents(["memory_record", "memory_record"], &id, Some(&id))
                        .await?;
                    self.receipts(&bank_id, &id).await?;
                }
                Node::Run { id } => {
                    self.dependents(["artifact", "run"], &id, None).await?;
                }
                Node::Other { kind, id } => {
                    self.dependents([&kind, &kind], &id, None).await?;
                }
            }
        }
        Ok(())
    }
}

impl Store {
    /// One page of the influence report of `source`, read in one transaction
    /// that is rolled back. The source has to be in `bank_id`, except a run,
    /// which belongs to the namespace; what depends on it is followed wherever
    /// in the namespace it leads.
    pub async fn trace_memory_taint(
        &self,
        ctx: &Context,
        bank_id: &str,
        source: &TaintSource,
        cursor: Option<&str>,
        limits: TaintLimits,
    ) -> Result<TaintPage> {
        ctx.require(&[Role::Admin])?;
        identifier(bank_id)?;
        identifier(&source.id)?;
        if limits.page_items == 0 || limits.page_items > TAINT_PAGE_ITEMS {
            return Err(Error::Invalid("invalid_input".into()));
        }
        let bound = binding(ctx, bank_id, source)?;
        let cursor = cursor.map(Cursor::parse).transpose()?;
        if cursor.as_ref().is_some_and(|c| c.binding != bound) {
            return Err(Error::Invalid("invalid_input".into()));
        }
        let offset = cursor.as_ref().map_or(0, |c| c.offset);
        if offset > limits.walk_nodes {
            return Err(Error::Invalid("invalid_input".into()));
        }
        let now_ms = self.now_millis()?;
        let mut tx = self
            .pool
            .begin_with("BEGIN DEFERRED")
            .await
            .map_err(internal)?;
        let items = walk(
            &mut tx,
            ctx.namespace(),
            bank_id,
            source,
            now_ms,
            limits,
            offset + limits.page_items + 1,
        )
        .await;
        let _ = tx.rollback().await;
        page(items?, cursor, bound, limits)
    }
}

async fn walk(
    tx: &mut Transaction<'_, Sqlite>,
    namespace: &str,
    bank_id: &str,
    source: &TaintSource,
    now_ms: i64,
    limits: TaintLimits,
    wanted: usize,
) -> Result<Vec<TaintItem>> {
    let held: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM memory_banks WHERE bank_id=? AND namespace=?)",
    )
    .bind(bank_id)
    .bind(namespace)
    .fetch_one(&mut **tx)
    .await
    .map_err(internal)?;
    if !held {
        return Err(Error::NotFound);
    }
    let mut walk = Walk {
        tx,
        namespace,
        now_ms,
        limits,
        queue: VecDeque::new(),
        seen: HashSet::new(),
        items: Vec::new(),
    };
    walk.roots(bank_id, source).await?;
    walk.run(wanted).await?;
    Ok(walk.items)
}

/// Cuts the page after the cursor out of the walk. The items served before have
/// to be the ones the walk lists now, or the next page could skip some.
fn page(
    items: Vec<TaintItem>,
    cursor: Option<Cursor>,
    binding: String,
    limits: TaintLimits,
) -> Result<TaintPage> {
    let offset = cursor.as_ref().map_or(0, |c| c.offset);
    let changed = || Error::Conflict("memory taint graph changed since the cursor".into());
    if offset > items.len() {
        return Err(changed());
    }
    let mut prefix = binding.clone();
    for item in &items[..offset] {
        prefix = chain(&prefix, item)?;
    }
    if cursor.is_some_and(|c| c.prefix != prefix) {
        return Err(changed());
    }
    let mut served = Vec::new();
    let mut bytes = 0;
    let mut rest = items.into_iter().skip(offset).peekable();
    while let Some(item) = rest.peek() {
        let size = serde_json::to_vec(item).map_err(internal)?.len() + 1;
        if served.len() == limits.page_items || bytes + size > limits.page_bytes {
            break;
        }
        bytes += size;
        prefix = chain(&prefix, item)?;
        served.extend(rest.next());
    }
    let truncated = rest.peek().is_some();
    if truncated && served.is_empty() {
        return Err(Error::Conflict(
            "memory taint item exceeds the page byte limit".into(),
        ));
    }
    let next_cursor = truncated.then(|| {
        format!(
            "{CURSOR_PREFIX}.{}.{binding}.{prefix}",
            offset + served.len()
        )
    });
    Ok(TaintPage {
        items: served,
        truncated,
        next_cursor,
    })
}
