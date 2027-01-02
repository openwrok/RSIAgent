//! One raw, kind-exact revocation judgement for content consumers. No state is
//! written here: namespace isolation is derived from the conflicting source rows.

use crate::lifecycle::{
    REVOKE_TOMBSTONE_SCHEMA, RevokeTombstone, TypedObjectRef, parse_strict_json,
    registered_import_source, valid_native_trace_authority,
};
use crate::memory::ids::{content_sha256, is_record_id};
use crate::memory::run_archive::service_run_archive_body;
use crate::{REDACTED_SCHEMA, Session, internal, upstream_rows_in_tx};
use evo_core::evidence::RevocableSourceKind;
use evo_core::{Context, Error, Result, identifier, text};
use serde::{Deserialize, Serialize};
use sqlx::{Row, Sqlite, Transaction};

pub const MAX_UPSTREAM_CLOSURE_NODES: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationCause {
    Revoked,
    Unreadable,
    Redacted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationFinding {
    pub kind: String,
    pub id: String,
    pub cause: RevocationCause,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RevocationStatus {
    Live,
    Blocked,
    Unverifiable,
}

pub(crate) fn strict_tombstone(body: &str, id: &str) -> Option<RevokeTombstone> {
    let value = parse_strict_json(body).ok()?;
    let tombstone: RevokeTombstone = serde_json::from_value(value).ok()?;
    valid_tombstone(&tombstone, id).then_some(tombstone)
}

pub(crate) fn valid_tombstone(tombstone: &RevokeTombstone, id: &str) -> bool {
    tombstone.schema_version == REVOKE_TOMBSTONE_SCHEMA
        && tombstone.id == id
        && RevocableSourceKind::from_physical_kind(&tombstone.source_kind).is_some()
        && tombstone.watermark_seq > 0
        && valid_digest(&tombstone.watermark_digest)
        && tombstone.created_at >= 0
        && text(&tombstone.reason, "reason", 512).is_ok()
}

fn valid_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// A tombstone written for this node's own kind revokes it; a valid tombstone of
/// another kind belongs to another object; an invalid one fails closed.
fn judge(
    kind: String,
    id: String,
    tombstone: Option<String>,
    redacted: bool,
) -> Option<RevocationFinding> {
    let cause = match tombstone.map(|body| strict_tombstone(&body, &id)) {
        Some(Some(tombstone)) if tombstone.source_kind == kind => Some(RevocationCause::Revoked),
        Some(None) => Some(RevocationCause::Unreadable),
        _ => redacted.then_some(RevocationCause::Redacted),
    };
    cause.map(|cause| RevocationFinding { kind, id, cause })
}

const SERVICE_RUN_SOURCE: &str = "trusted_host_snapshot";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceRunIngress {
    Http,
    McpBridge,
}

impl ServiceRunIngress {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::McpBridge => "mcp_bridge",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostRegistration {
    Registered,
    Unregistered,
}

/// The stored service run, read strictly: the fields of `evo_core::Run`, which
/// itself stays lenient, plus the six optional host fields.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceRunStrict {
    pub id: String,
    pub owner: String,
    pub goal: String,
    pub snapshot_id: String,
    pub improver_version: String,
    pub capabilities: Vec<String>,
    pub status: String,
    pub source: String,
    pub created_at: i64,
    pub host_class: Option<String>,
    pub ingress: Option<ServiceRunIngress>,
    pub host_registration: Option<HostRegistration>,
    pub session_id: Option<String>,
    pub host_model: Option<String>,
    pub eval_arm_sha256: Option<String>,
}

/// The shape half of `valid_service_run_source`, which the cleanup also reads.
/// Only the present form is read here; the archived one is
/// `service_run_archive_body`.
pub fn service_run_body(value: &serde_json::Value) -> Option<ServiceRunStrict> {
    ServiceRunStrict::deserialize(value)
        .ok()
        .filter(|run| value.is_object() && run.source == SERVICE_RUN_SOURCE)
}

/// Whether the artifact `id` with body `value` is a service run, in its present
/// or archived form: the strict shape, its own id, and the edge to the snapshot
/// it names (plan2:D-104, plan2:AM-50).
pub(crate) async fn valid_service_run_source(
    tx: &mut Transaction<'_, Sqlite>,
    namespace: &str,
    id: &str,
    value: &serde_json::Value,
) -> Result<bool> {
    let named = service_run_body(value)
        .map(|run| (run.id, run.snapshot_id))
        .or_else(|| service_run_archive_body(value).map(|run| (run.id, run.snapshot_id)));
    let Some((_, snapshot_id)) = named.filter(|(named, _)| named == id) else {
        return Ok(false);
    };
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM dependencies WHERE namespace=?
           AND src_kind='artifact' AND src_id=? AND dst_kind='artifact' AND dst_id=?)",
    )
    .bind(namespace)
    .bind(id)
    .bind(snapshot_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(internal)
}

/// A memory record is registered when its id has the derived form and its bank
/// belongs to the namespace.
pub(crate) async fn registered_memory_record_in_tx(
    tx: &mut Transaction<'_, Sqlite>,
    namespace: &str,
    id: &str,
) -> Result<bool> {
    if !is_record_id(id) {
        return Ok(false);
    }
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM memory_records m JOIN memory_banks b ON b.bank_id=m.bank_id
           WHERE m.record_id=? AND b.namespace=?)",
    )
    .bind(id)
    .bind(namespace)
    .fetch_one(&mut **tx)
    .await
    .map_err(internal)
}

/// Digest input schema for formal dependency pinning of a `memory_records` row
/// (excludes mutable `state` and `ended_seq`, pins all 15 immutable identity
/// columns and the recomputed `content_sha256`).
pub const MEMORY_RECORD_FORMAL_IDENTITY_SCHEMA: &str = "rsia.memory_record_formal_identity.v1";

/// What pins a memory record where it is read as a dependency: it is a row of
/// `memory_records`, not an object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MemoryRecordWitness {
    pub record_id: String,
    pub bank_id: String,
    pub state: String,
    pub content_sha256: String,
}

/// Complete immutable formal identity of a live (`state != 'revoked'`) memory
/// record row, verified against `memory_banks` for namespace ownership and
/// against recomputed `content_sha256` from the three stored text columns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MemoryRecordFormalIdentity {
    pub schema_version: String,
    pub record_id: String,
    pub bank_id: String,
    pub state: String,
    pub content_sha256: String,
    pub content_digest: String,
    pub canonical_body: serde_json::Value,
}

impl Session {
    /// `None` when the namespace holds no such record. The stored text has to
    /// match its digest, except in a revoked record, whose text is gone.
    #[doc(hidden)]
    pub async fn memory_record_witness(
        &mut self,
        ctx: &Context,
        id: &str,
    ) -> Result<Option<MemoryRecordWitness>> {
        identifier(id)?;
        let Some(row) = sqlx::query(
            "SELECT m.bank_id,m.state,m.content_sha256,m.narrative_summary,m.own_details,m.inherited_details_block
               FROM memory_records m JOIN memory_banks b ON b.bank_id=m.bank_id
              WHERE m.record_id=? AND b.namespace=?",
        )
        .bind(id)
        .bind(ctx.namespace())
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(internal)?
        else {
            return Ok(None);
        };
        let text = |column: &str| row.try_get::<Option<String>, _>(column).map_err(internal);
        let witness = MemoryRecordWitness {
            record_id: id.into(),
            bank_id: row.try_get("bank_id").map_err(internal)?,
            state: row.try_get("state").map_err(internal)?,
            content_sha256: row.try_get("content_sha256").map_err(internal)?,
        };
        if witness.state != "revoked"
            && content_sha256(
                text("narrative_summary")?.as_deref(),
                text("own_details")?.as_deref(),
                text("inherited_details_block")?.as_deref(),
            )? != witness.content_sha256
        {
            return Err(Error::Conflict("memory record content differs".into()));
        }
        Ok(Some(witness))
    }

    /// Formal dependency identity of one `memory_records` row in `ctx.namespace()`.
    ///
    /// Pins all immutable columns (`record_id`, `bank_id`, `lineage_id`,
    /// `signal_sha256`, `parent_record_id`, `scope_id`, `kind`, `origin`,
    /// `content_sha256`, `run_id`, `ingest_id`, `promoted_from`,
    /// `promotion_intent_id`, `commit_seq`, `created_at_ms`), excluding only
    /// mutable `state` (`active` -> `superseded` -> `archived`) and `ended_seq`.
    /// Refuses `revoked` rows with `Error::Forbidden` and body/digest mismatches
    /// with `Error::Conflict`.
    #[doc(hidden)]
    pub async fn memory_record_formal_identity(
        &mut self,
        ctx: &Context,
        id: &str,
    ) -> Result<Option<MemoryRecordFormalIdentity>> {
        identifier(id)?;
        let Some(row) = sqlx::query(
            "SELECT m.bank_id,m.lineage_id,m.signal_sha256,m.parent_record_id,m.scope_id,\
                    m.kind,m.origin,m.state,m.narrative_summary,m.own_details,\
                    m.inherited_details_block,m.content_sha256,m.run_id,m.ingest_id,\
                    m.promoted_from,m.promotion_intent_id,m.commit_seq,m.created_at_ms
               FROM memory_records m JOIN memory_banks b ON b.bank_id=m.bank_id
              WHERE m.record_id=? AND b.namespace=?",
        )
        .bind(id)
        .bind(ctx.namespace())
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(internal)?
        else {
            return Ok(None);
        };
        let state: String = row.try_get("state").map_err(internal)?;
        if state == "revoked" {
            return Err(Error::Forbidden);
        }
        let narrative_summary: Option<String> =
            row.try_get("narrative_summary").map_err(internal)?;
        let own_details: Option<String> = row.try_get("own_details").map_err(internal)?;
        let inherited_details_block: Option<String> =
            row.try_get("inherited_details_block").map_err(internal)?;
        let stored_content_sha256: String = row.try_get("content_sha256").map_err(internal)?;
        if content_sha256(
            narrative_summary.as_deref(),
            own_details.as_deref(),
            inherited_details_block.as_deref(),
        )? != stored_content_sha256
        {
            return Err(Error::Conflict("memory record content differs".into()));
        }
        let bank_id: String = row.try_get("bank_id").map_err(internal)?;
        let lineage_id: String = row.try_get("lineage_id").map_err(internal)?;
        let signal_sha256: String = row.try_get("signal_sha256").map_err(internal)?;
        let parent_record_id: Option<String> = row.try_get("parent_record_id").map_err(internal)?;
        let scope_id: String = row.try_get("scope_id").map_err(internal)?;
        let kind: String = row.try_get("kind").map_err(internal)?;
        let origin: String = row.try_get("origin").map_err(internal)?;
        let run_id: Option<String> = row.try_get("run_id").map_err(internal)?;
        let ingest_id: Option<String> = row.try_get("ingest_id").map_err(internal)?;
        let promoted_from: Option<String> = row.try_get("promoted_from").map_err(internal)?;
        let promotion_intent_id: Option<String> =
            row.try_get("promotion_intent_id").map_err(internal)?;
        let commit_seq: i64 = row.try_get("commit_seq").map_err(internal)?;
        let created_at_ms: i64 = row.try_get("created_at_ms").map_err(internal)?;

        let canonical_body = serde_json::json!({
            "schema": MEMORY_RECORD_FORMAL_IDENTITY_SCHEMA,
            "record_id": id,
            "bank_id": bank_id,
            "lineage_id": lineage_id,
            "signal_sha256": signal_sha256,
            "parent_record_id": parent_record_id,
            "scope_id": scope_id,
            "kind": kind,
            "origin": origin,
            "content_sha256": stored_content_sha256,
            "run_id": run_id,
            "ingest_id": ingest_id,
            "promoted_from": promoted_from,
            "promotion_intent_id": promotion_intent_id,
            "commit_seq": commit_seq,
            "created_at_ms": created_at_ms,
        });
        let content_digest = evo_core::canonical_fingerprint(&canonical_body)?;
        Ok(Some(MemoryRecordFormalIdentity {
            schema_version: MEMORY_RECORD_FORMAL_IDENTITY_SCHEMA.into(),
            record_id: id.into(),
            bank_id,
            state,
            content_sha256: stored_content_sha256,
            content_digest,
            canonical_body,
        }))
    }

    /// Bank-scoped formal identity lookup: returns `None` if the record does
    /// not exist in `ctx.namespace()` or belongs to a different `bank_id`.
    #[doc(hidden)]
    pub async fn memory_record_formal_identity_in_bank(
        &mut self,
        ctx: &Context,
        bank_id: &str,
        id: &str,
    ) -> Result<Option<MemoryRecordFormalIdentity>> {
        identifier(bank_id)?;
        Ok(self
            .memory_record_formal_identity(ctx, id)
            .await?
            .filter(|identity| identity.bank_id == bank_id))
    }

    /// The owning `bank_id` of a `memory_records` row in `ctx.namespace()`, if any.
    #[doc(hidden)]
    pub async fn memory_record_bank_id(
        &mut self,
        ctx: &Context,
        id: &str,
    ) -> Result<Option<String>> {
        identifier(id)?;
        sqlx::query_scalar(
            "SELECT m.bank_id FROM memory_records m JOIN memory_banks b ON b.bank_id=m.bank_id
              WHERE m.record_id=? AND b.namespace=?",
        )
        .bind(id)
        .bind(ctx.namespace())
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(internal)
    }

    /// Whether the physical dependency edge `('artifact', run_id) -> ('artifact', snapshot_id)`
    /// exists in `ctx.namespace()`.
    #[doc(hidden)]
    pub async fn has_service_run_snapshot_edge(
        &mut self,
        ctx: &Context,
        run_id: &str,
        snapshot_id: &str,
    ) -> Result<bool> {
        identifier(run_id)?;
        identifier(snapshot_id)?;
        sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM dependencies WHERE namespace=?
               AND src_kind='artifact' AND src_id=? AND dst_kind='artifact' AND dst_id=?)",
        )
        .bind(ctx.namespace())
        .bind(run_id)
        .bind(snapshot_id)
        .fetch_one(&mut *self.tx)
        .await
        .map_err(internal)
    }

    /// Whether `('artifact', id)` in `ctx.namespace()` is a valid service run
    /// (present or archived form, with its physical edge to `snapshot_id`).
    #[doc(hidden)]
    pub async fn is_service_run_source(&mut self, ctx: &Context, id: &str) -> Result<bool> {
        identifier(id)?;
        let Some(body): Option<String> = sqlx::query_scalar(
            "SELECT body FROM objects WHERE namespace=? AND kind='artifact' AND id=?",
        )
        .bind(ctx.namespace())
        .bind(id)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(internal)?
        else {
            return Ok(false);
        };
        let Ok(value) = parse_strict_json(&body) else {
            return Ok(false);
        };
        valid_service_run_source(&mut self.tx, ctx.namespace(), id, &value).await
    }
}

/// One registered-source definition for every kind: a run carrying the complete
/// trusted-host trace authority, an artifact that is a strict E16 import_source
/// envelope or a service run, or a memory record of this namespace (plan2:D-63).
pub(crate) async fn registered_source_in_tx(
    tx: &mut Transaction<'_, Sqlite>,
    namespace: &str,
    kind: RevocableSourceKind,
    id: &str,
) -> Result<bool> {
    if kind == RevocableSourceKind::MemoryRecord {
        return registered_memory_record_in_tx(tx, namespace, id).await;
    }
    let body: Option<String> =
        sqlx::query_scalar("SELECT body FROM objects WHERE namespace=? AND kind=? AND id=?")
            .bind(namespace)
            .bind(kind.physical_kind())
            .bind(id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(internal)?;
    let Some(value) = body.and_then(|body| parse_strict_json(&body).ok()) else {
        return Ok(false);
    };
    let node = TypedObjectRef {
        kind: kind.physical_kind().into(),
        id: id.into(),
    };
    Ok(match kind {
        RevocableSourceKind::TrustedRun => valid_native_trace_authority(&node, &value),
        RevocableSourceKind::ImportSource => {
            registered_import_source(namespace, &node, &value)
                || valid_service_run_source(tx, namespace, id, &value).await?
        }
        RevocableSourceKind::MemoryRecord => unreachable!("judged above"),
    })
}

// The cross joins fix the outer side: the runs and artifacts of one namespace
// whose id starts like a record id ('`' is the character after '_'), a range of
// the primary key. `memory_records` can be large and is only looked up by its
// primary key.
const MEMORY_RECORD_ID_CANDIDATES: &str = "SELECT o.id FROM objects o
     CROSS JOIN memory_records m ON m.record_id=o.id
     WHERE o.namespace=? AND o.kind IN ('run','artifact')
       AND o.id>='rec_' AND o.id<'rec`' ORDER BY o.id";

/// The id of a stored pair of registered sources of two kinds (a trusted run, a
/// source artifact, a memory record) that share one tombstone key. Only such a
/// pair isolates the namespace; an ordinary artifact or an unqualified run never
/// does. The artifact side is read first, so a run body is read only for a source
/// artifact or a memory record.
pub(crate) async fn namespace_collision_in_tx(
    tx: &mut Transaction<'_, Sqlite>,
    namespace: &str,
) -> Result<Option<String>> {
    use RevocableSourceKind::{ImportSource, MemoryRecord, TrustedRun};
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT r.id FROM objects r JOIN objects a
           ON a.namespace=r.namespace AND a.kind='artifact' AND a.id=r.id
         WHERE r.namespace=? AND r.kind='run' ORDER BY r.id",
    )
    .bind(namespace)
    .fetch_all(&mut **tx)
    .await
    .map_err(internal)?;
    for id in ids {
        if registered_source_in_tx(tx, namespace, ImportSource, &id).await?
            && registered_source_in_tx(tx, namespace, TrustedRun, &id).await?
        {
            return Ok(Some(id));
        }
    }
    let ids: Vec<String> = sqlx::query_scalar(MEMORY_RECORD_ID_CANDIDATES)
        .bind(namespace)
        .fetch_all(&mut **tx)
        .await
        .map_err(internal)?;
    for id in ids {
        if registered_source_in_tx(tx, namespace, MemoryRecord, &id).await?
            && (registered_source_in_tx(tx, namespace, ImportSource, &id).await?
                || registered_source_in_tx(tx, namespace, TrustedRun, &id).await?)
        {
            return Ok(Some(id));
        }
    }
    Ok(None)
}

fn namespace_conflict(namespace: &str, id: &str) -> Error {
    Error::Conflict(format!(
        "revocation source id collision isolates namespace {namespace}: {id}"
    ))
}

/// Complete-closure status. `typed_e16` is the stricter E16 snapshot contract:
/// every node must exist and run-body redaction counts. Direct gates read only
/// artifact redaction, as `Session::upstream_closure` always has.
pub(crate) async fn status_in_tx(
    tx: &mut Transaction<'_, Sqlite>,
    namespace: &str,
    roots: &[(&str, &str)],
    typed_e16: bool,
) -> Result<RevocationStatus> {
    if namespace_collision_in_tx(tx, namespace).await?.is_some() {
        return Ok(RevocationStatus::Unverifiable);
    }
    let Some(nodes) =
        upstream_rows_in_tx(tx, namespace, roots, MAX_UPSTREAM_CLOSURE_NODES, typed_e16).await?
    else {
        return Ok(RevocationStatus::Unverifiable);
    };
    for node in nodes {
        if typed_e16 && !node.exists {
            return Ok(RevocationStatus::Unverifiable);
        }
        if judge(node.kind, node.id, node.tombstone, node.redacted).is_some() {
            return Ok(RevocationStatus::Blocked);
        }
    }
    Ok(RevocationStatus::Live)
}

impl Session {
    /// Revalidate an older seed-reset input in this transaction. Unlike a
    /// compensation decision, an absent run/artifact or a redacted run must
    /// never authorize a new derivation. Start at the actual stored artifact,
    /// not just the caller's list of direct sources.
    #[doc(hidden)]
    pub async fn seed_reset_artifact_live(&mut self, ctx: &Context, id: &str) -> Result<bool> {
        identifier(id)?;
        if !self
            .watermark(ctx)
            .await?
            .is_some_and(|(seq, digest)| seq > 0 && valid_digest(&digest))
        {
            return Ok(false);
        }
        self.seed_reset_closure_live(ctx, id).await
    }

    /// First admission checks a pre-existing stage's closure before writing
    /// anything. It confers no permission to reuse an older watermark.
    #[doc(hidden)]
    pub async fn seed_reset_closure_live(&mut self, ctx: &Context, id: &str) -> Result<bool> {
        identifier(id)?;
        Ok(
            status_in_tx(&mut self.tx, ctx.namespace(), &[("artifact", id)], true).await?
                == RevocationStatus::Live,
        )
    }

    /// Complete closure status for a compensation decision. An incomplete walk
    /// is a blocked source decision, never permission to release a reservation.
    #[doc(hidden)]
    pub async fn revocation_sources_live(
        &mut self,
        ctx: &Context,
        roots: &[(String, String)],
    ) -> Result<bool> {
        let mut seeds = Vec::with_capacity(roots.len());
        for (kind, id) in roots {
            identifier(id)?;
            seeds.push((kind.as_str(), id.as_str()));
        }
        Ok(
            status_in_tx(&mut self.tx, ctx.namespace(), &seeds, false).await?
                == RevocationStatus::Live,
        )
    }

    /// Registered revocation identity, not permission to consume its content.
    #[doc(hidden)]
    pub async fn registered_revocable_source(
        &mut self,
        ctx: &Context,
        kind: RevocableSourceKind,
        id: &str,
    ) -> Result<bool> {
        identifier(id)?;
        registered_source_in_tx(&mut self.tx, ctx.namespace(), kind, id).await
    }

    /// A conflict isolates new content in this namespace without a new persisted
    /// quarantine format. Accounting and the D4 close path do not call this gate.
    #[doc(hidden)]
    pub async fn ensure_revocation_namespace_live(&mut self, ctx: &Context) -> Result<()> {
        match namespace_collision_in_tx(&mut self.tx, ctx.namespace()).await? {
            Some(id) => Err(namespace_conflict(ctx.namespace(), &id)),
            None => Ok(()),
        }
    }

    /// The node itself: a tombstone of its own kind (run, artifact or memory
    /// record), a revoked memory record row, or a redacted body for any other
    /// kind but a run. A run body is never read here.
    #[doc(hidden)]
    pub async fn revocation_dependency(
        &mut self,
        ctx: &Context,
        kind: &str,
        id: &str,
    ) -> Result<Option<RevocationFinding>> {
        revocation_dependency(&mut self.tx, ctx.namespace(), kind, id).await
    }

    /// Complete raw closure; intermediate kinds count and cycles/diamonds dedupe.
    /// An isolated namespace is its own refusal, not a finding about a node.
    #[doc(hidden)]
    pub async fn revocation_upstream(
        &mut self,
        ctx: &Context,
        roots: &[(String, String)],
        limit: usize,
    ) -> Result<Option<RevocationFinding>> {
        revocation_upstream_in_tx(&mut self.tx, ctx.namespace(), roots, limit).await
    }
}

pub(crate) async fn revocation_dependency(
    tx: &mut Transaction<'_, Sqlite>,
    namespace: &str,
    kind: &str,
    id: &str,
) -> Result<Option<RevocationFinding>> {
    identifier(id)?;
    let row = sqlx::query(
        "SELECT t.body AS tombstone,
                CASE WHEN ?1='memory_record' THEN EXISTS(
                       SELECT 1 FROM memory_records m JOIN memory_banks b ON b.bank_id=m.bank_id
                        WHERE m.record_id=?3 AND b.namespace=?2 AND m.state='revoked')
                     ELSE COALESCE(json_extract(o.body,'$.schema_version')=?4,0)
                END AS redacted
         FROM (SELECT 1) LEFT JOIN objects t
           ON ?1 IN ('run','artifact','memory_record')
          AND t.namespace=?2 AND t.kind='tombstone' AND t.id=?3
         LEFT JOIN objects o
           ON ?1 NOT IN ('run','memory_record') AND o.namespace=?2 AND o.kind=?1 AND o.id=?3",
    )
    .bind(kind)
    .bind(namespace)
    .bind(id)
    .bind(REDACTED_SCHEMA)
    .fetch_one(&mut **tx)
    .await
    .map_err(internal)?;
    Ok(judge(
        kind.into(),
        id.into(),
        row.try_get("tombstone").map_err(internal)?,
        row.try_get::<i64, _>("redacted").map_err(internal)? != 0,
    ))
}

pub(crate) async fn revocation_upstream_in_tx(
    tx: &mut Transaction<'_, Sqlite>,
    namespace: &str,
    roots: &[(String, String)],
    limit: usize,
) -> Result<Option<RevocationFinding>> {
    if let Some(id) = namespace_collision_in_tx(tx, namespace).await? {
        return Err(namespace_conflict(namespace, &id));
    }
    let mut seeds = Vec::with_capacity(roots.len());
    for (kind, id) in roots {
        identifier(id)?;
        seeds.push((kind.as_str(), id.as_str()));
    }
    let nodes = upstream_rows_in_tx(tx, namespace, &seeds, limit, false)
        .await?
        .ok_or_else(|| {
            Error::Conflict(format!(
                "upstream dependency closure exceeds {limit} nodes; it is refused, not truncated"
            ))
        })?;
    Ok(nodes
        .into_iter()
        .find_map(|node| judge(node.kind, node.id, node.tombstone, node.redacted)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;
    use crate::lifecycle::{LifecycleStore, TypedObjectRef};
    use evo_core::{Role, hash};
    use serde_json::{Value, json};

    fn tombstone(id: &str, kind: &str) -> Value {
        json!({"id":id,"schema_version":REVOKE_TOMBSTONE_SCHEMA,"source_kind":kind,
            "reason":"fixture","watermark_seq":1,"watermark_digest":hash(b"watermark"),"created_at":1})
    }

    #[tokio::test]
    async fn memory_record_collision_candidates_never_scan_the_records() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("q03.sqlite3")).await.unwrap();
        let mut session = store.session().await.unwrap();
        let plan: Vec<String> = sqlx::query(sqlx::AssertSqlSafe(format!(
            "EXPLAIN QUERY PLAN {MEMORY_RECORD_ID_CANDIDATES}"
        )))
        .bind("n")
        .fetch_all(&mut *session.tx)
        .await
        .unwrap()
        .iter()
        .map(|row| row.get("detail"))
        .collect();
        println!("{plan:?}");
        assert!(plan[0].starts_with("SEARCH o "), "{plan:?}");
        assert!(plan[0].contains("id>? AND id<?"), "{plan:?}");
        assert!(
            plan.iter()
                .any(|step| step.starts_with("SEARCH m ") && step.contains("(record_id=?)")),
            "{plan:?}"
        );
        assert!(
            !plan.iter().any(|step| step.starts_with("SCAN")),
            "{plan:?}"
        );
    }

    #[test]
    fn service_run_body_accepts_every_combination_of_the_optional_fields() {
        let base = json!({"id":"r","owner":"agent","goal":"g","snapshot_id":"s",
            "improver_version":"unavailable","capabilities":[],"status":"prepared",
            "source":SERVICE_RUN_SOURCE,"created_at":1});
        let optional = [
            ("host_class", "claude-code"),
            ("ingress", "http"),
            ("host_registration", "registered"),
            ("session_id", "session"),
            ("host_model", "model"),
            ("eval_arm_sha256", "digest"),
        ];
        for mask in 0..1 << optional.len() {
            let mut body = base.clone();
            for (bit, (key, value)) in optional.iter().enumerate() {
                if mask & (1 << bit) != 0 {
                    body[*key] = json!(value);
                }
            }
            assert!(service_run_body(&body).is_some(), "{body}");
            body["extra"] = json!(1);
            assert!(service_run_body(&body).is_none(), "{body}");
        }
    }

    // serde would also read the derived struct from an array.
    #[test]
    fn service_run_body_refuses_an_array_of_the_field_values() {
        let array = json!([
            "r",
            "agent",
            "g",
            "s",
            "unavailable",
            [],
            "prepared",
            SERVICE_RUN_SOURCE,
            1,
            null,
            null,
            null,
            null,
            null,
            null
        ]);
        assert!(service_run_body(&array).is_none());
    }

    #[tokio::test]
    async fn service_run_predicate_refuses_another_id() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("q03.sqlite3")).await.unwrap();
        let ctx = Context::new("n", "admin", Role::Admin).unwrap();
        let mut session = store.session().await.unwrap();
        for id in ["r", "other"] {
            session
                .put_edge(&ctx, "artifact", id, "artifact", "s")
                .await
                .unwrap();
        }
        let body = json!({"id":"r","owner":"agent","goal":"g","snapshot_id":"s",
            "improver_version":"unavailable","capabilities":[],"status":"prepared",
            "source":SERVICE_RUN_SOURCE,"created_at":1});
        for (id, expected) in [("r", true), ("other", false)] {
            assert_eq!(
                valid_service_run_source(&mut session.tx, "n", id, &body)
                    .await
                    .unwrap(),
                expected,
                "{id}"
            );
        }
    }

    #[test]
    fn q03_strict_tombstone_checks_all_identity_fields() {
        let good = tombstone("source", "run");
        assert!(strict_tombstone(&good.to_string(), "source").is_some());
        for (field, invalid) in [
            ("schema_version", json!("other")),
            ("id", json!("other")),
            ("source_kind", json!("unknown")),
            ("watermark_seq", json!(0)),
            ("watermark_digest", json!("invalid")),
            ("created_at", json!(-1)),
            ("reason", json!("x".repeat(513))),
        ] {
            let mut body = good.clone();
            body[field] = invalid;
            assert!(
                strict_tombstone(&body.to_string(), "source").is_none(),
                "{field}"
            );
        }
        let mut extra = good;
        extra["extra"] = json!(true);
        assert!(strict_tombstone(&extra.to_string(), "source").is_none());
    }

    #[test]
    fn q03_strict_tombstone_rejects_duplicate_decoded_keys() {
        let body = tombstone("source", "run").to_string();
        let duplicate = body.replace(
            "\"source_kind\":\"run\"",
            "\"source_kind\":\"run\",\"source\\u005fkind\":\"artifact\"",
        );
        assert_ne!(body, duplicate);
        assert!(strict_tombstone(&duplicate, "source").is_none());
        assert!(strict_tombstone("{unreadable", "source").is_none());
    }

    #[tokio::test]
    async fn q03_other_kind_tombstone_keeps_upstream_check() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("q03.sqlite3")).await.unwrap();
        let ctx = Context::new("n", "admin", Role::Admin).unwrap();
        let other = Context::new("other", "admin", Role::Admin).unwrap();
        let mut session = store.session().await.unwrap();
        session
            .put(
                &ctx,
                "artifact",
                "ordinary",
                ctx.actor(),
                &json!({"id":"ordinary"}),
            )
            .await
            .unwrap();
        session
            .put(&ctx, "run", "source", ctx.actor(), &json!({"id":"source"}))
            .await
            .unwrap();
        session
            .put(
                &ctx,
                "tombstone",
                "ordinary",
                ctx.actor(),
                &tombstone("ordinary", "run"),
            )
            .await
            .unwrap();
        session
            .put(
                &other,
                "tombstone",
                "source",
                other.actor(),
                &tombstone("source", "run"),
            )
            .await
            .unwrap();
        session
            .put_edge(&ctx, "artifact", "ordinary", "candidate", "middle")
            .await
            .unwrap();
        session
            .put_edge(&ctx, "candidate", "middle", "run", "source")
            .await
            .unwrap();
        let roots = vec![("artifact".to_string(), "ordinary".to_string())];
        assert!(session.revocation_sources_live(&ctx, &roots).await.unwrap());
        session.commit().await.unwrap();
        LifecycleStore::begin_revoke(
            &ctx,
            &store,
            TypedObjectRef {
                kind: "run".into(),
                id: "source".into(),
            },
            "fixture",
            2,
        )
        .await
        .unwrap();
        let mut session = store.session().await.unwrap();
        assert!(
            session
                .revocation_dependency(&ctx, "artifact", "ordinary")
                .await
                .unwrap()
                .is_none()
        );
        let finding = session
            .revocation_upstream(&ctx, &roots, MAX_UPSTREAM_CLOSURE_NODES)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (finding.kind.as_str(), finding.id.as_str(), finding.cause),
            ("run", "source", RevocationCause::Revoked)
        );
    }

    #[tokio::test]
    async fn q03_upstream_walk_counts_intermediate_kinds_and_deduplicates_diamonds() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("q03.sqlite3")).await.unwrap();
        let ctx = Context::new("n", "admin", Role::Admin).unwrap();
        let mut session = store.session().await.unwrap();
        for (from_kind, from, to_kind, to) in [
            ("artifact", "root", "candidate", "left"),
            ("artifact", "root", "release", "right"),
            ("candidate", "left", "run", "source"),
            ("release", "right", "run", "source"),
            ("run", "source", "artifact", "root"),
        ] {
            session
                .put_edge(&ctx, from_kind, from, to_kind, to)
                .await
                .unwrap();
        }
        let roots = vec![("artifact".to_string(), "root".to_string())];
        assert!(
            session
                .revocation_upstream(&ctx, &roots, 4)
                .await
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            session.revocation_upstream(&ctx, &roots, 3).await,
            Err(Error::Conflict(_))
        ));
        session
            .put(
                &ctx,
                "tombstone",
                "source",
                ctx.actor(),
                &tombstone("source", "run"),
            )
            .await
            .unwrap();
        assert_eq!(
            session
                .revocation_upstream(&ctx, &roots, 4)
                .await
                .unwrap()
                .unwrap()
                .id,
            "source"
        );
        session
            .put(
                &ctx,
                "candidate",
                "redacted-direct",
                ctx.actor(),
                &json!({"schema_version":"rsia.redacted.v1"}),
            )
            .await
            .unwrap();
        assert_eq!(
            session
                .revocation_dependency(&ctx, "candidate", "redacted-direct")
                .await
                .unwrap()
                .unwrap()
                .cause,
            RevocationCause::Redacted
        );
    }

    #[tokio::test]
    async fn q03_unreadable_or_overflowing_closure_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("q03.sqlite3")).await.unwrap();
        let ctx = Context::new("n", "admin", Role::Admin).unwrap();
        let mut session = store.session().await.unwrap();
        session
            .put(&ctx, "tombstone", "root", ctx.actor(), &json!({}))
            .await
            .unwrap();
        assert!(
            !session
                .revocation_sources_live(&ctx, &[("run".into(), "root".into())])
                .await
                .unwrap()
        );
        session.delete(&ctx, "tombstone", "root").await.unwrap();
        sqlx::query(
            "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM n WHERE i<10000)
            INSERT INTO dependencies(namespace,src_kind,src_id,dst_kind,dst_id)
            SELECT 'n','candidate','node-'||i,'candidate','node-'||(i+1) FROM n",
        )
        .execute(&mut *session.tx)
        .await
        .unwrap();
        let roots = [("candidate".to_string(), "node-0".to_string())];
        assert!(!session.revocation_sources_live(&ctx, &roots).await.unwrap());
        assert!(matches!(
            session
                .revocation_upstream(&ctx, &roots, MAX_UPSTREAM_CLOSURE_NODES)
                .await,
            Err(Error::Conflict(_))
        ));
    }
}
