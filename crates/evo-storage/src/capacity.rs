//! Instance measurements read in the same transaction as the admitted intent.
//!
//! Every persisted row of a counted class occupies its slot. Only a completed
//! lawful cleanup frees one: a forged tag, a malformed record or a body that
//! does not parse keeps occupying it, and never fails the whole instance.
use crate::{Session, internal};
use evo_core::capacity::CapacityItem;
use evo_core::{ArtifactKind, CandidateState, Result};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use sqlx::{Row, Sqlite, Transaction, sqlite::SqliteRow};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

fn digest(value: &Value) -> bool {
    value.as_str().is_some_and(|s| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// The shape a lawful redaction has. Without it no cleanup history is read.
fn redaction_shape(kind: &str, id: &str, value: &Value) -> bool {
    let fields = if kind == "replay_world" {
        [
            "schema_version",
            "state",
            "original_schema",
            "original_digest",
            "sealed_digest",
            "metadata",
            "historical_transitions",
        ]
    } else {
        [
            "id",
            "schema_version",
            "state",
            "original_kind",
            "original_schema",
            "original_digest",
            "metadata",
        ]
    };
    let Some(object) = value.as_object() else {
        return false;
    };
    object.len() == fields.len()
        && fields.iter().all(|field| object.contains_key(*field))
        && value["schema_version"] == "rsia.redacted.v1"
        && matches!(value["state"].as_str(), Some("source_revoked" | "revoked"))
        && digest(&value["original_digest"])
        // A service run is bare content: its redaction keeps a null schema,
        // which only a `content_redacted` event can prove below.
        && (value["original_schema"].is_string()
            || (kind == "artifact" && value["original_schema"].is_null()))
        && value["metadata"].is_object()
        && (kind == "replay_world" || value["id"].as_str() == Some(id))
        && (kind != "replay_world" || value["historical_transitions"].is_array())
}

/// Whether `value` is the whole of what a cleanup leaves of a proposal that is
/// not a skill: it took no skill place before either. Anything less keeps one,
/// and so does this form without the record of that cleanup.
fn non_skill_proposal_placeholder(id: &str, value: &Value) -> bool {
    let metadata = &value["metadata"];
    value.as_object().is_some_and(|object| object.len() == 7)
        && value["id"].as_str() == Some(id)
        && value["schema_version"] == "rsia.redacted.v1"
        && value["state"] == "source_revoked"
        && value["original_kind"] == "candidate"
        && value.get("original_schema").is_some_and(Value::is_null)
        && digest(&value["original_digest"])
        && metadata.as_object().is_some_and(|object| object.len() == 2)
        && metadata["state"].is_string()
        && CandidateState::deserialize(&metadata["state"]).is_ok()
        && metadata["kind"].is_string()
        && ArtifactKind::deserialize(&metadata["kind"])
            .is_ok_and(|kind| kind != ArtifactKind::Skill)
}

/// A tombstone that is well formed on its own.
fn tombstone(raw: &str) -> Option<crate::lifecycle::RevokeTombstone> {
    let parsed = crate::lifecycle::parse_strict_json(raw).ok()?;
    let tombstone: crate::lifecycle::RevokeTombstone = serde_json::from_value(parsed).ok()?;
    (tombstone.schema_version == crate::lifecycle::REVOKE_TOMBSTONE_SCHEMA
        && matches!(
            tombstone.source_kind.as_str(),
            "run" | "artifact" | "memory_record"
        )
        && !tombstone.reason.trim().is_empty()
        && tombstone.reason.len() <= 512
        && tombstone.created_at >= 0
        && tombstone.watermark_seq != 0)
        .then_some(tombstone)
}

/// Whether the completed job in `row` ran under this tombstone.
fn under_tombstone(tombstone: &crate::lifecycle::RevokeTombstone, row: &SqliteRow) -> Result<bool> {
    let text = |column| row.try_get::<String, _>(column).map_err(internal);
    Ok(tombstone.id == text("source_id")?
        && tombstone.source_kind == text("source_kind")?
        && tombstone.watermark_seq
            == row.try_get::<i64, _>("watermark_seq").map_err(internal)? as u64
        && tombstone.watermark_digest == text("watermark_digest")?
        && digest(&Value::String(tombstone.watermark_digest.clone())))
}

/// A cleanup event that reached one node, from a completed job under its
/// tombstone.
struct Proof {
    event: String,
    details: String,
}

/// Whether `proofs` show that `value` is what a cleanup left of this node.
fn judge(
    namespace: &str,
    kind: &str,
    id: &str,
    owner: &str,
    value: &Value,
    proofs: &[Proof],
) -> Result<bool> {
    if !redaction_shape(kind, id, value) {
        return Ok(false);
    }
    for Proof { event, details } in proofs {
        if event == "content_redacted" {
            // Details that do not parse prove nothing.
            let Ok(details) = crate::lifecycle::parse_strict_json(details) else {
                continue;
            };
            if value["original_kind"].as_str() != Some(kind)
                || details["original_digest"] != value["original_digest"]
            {
                continue;
            }
            if value["original_schema"] == "rsia.optimization.stage_fact.v2"
                && details["job_scope_digest"]
                    != serde_json::json!(evo_core::fingerprint(&value["metadata"]["job_scope"])?)
            {
                continue;
            }
        } else if event == "e16_content_redacted" {
            let metadata = value["metadata"].as_object().expect("checked object");
            let original_kind = value["original_schema"]
                .as_str()
                .and_then(crate::lifecycle::e16_schema_kind);
            let Ok(details) = crate::lifecycle::parse_strict_json(details) else {
                continue;
            };
            if kind != "artifact"
                || metadata.len() != 9
                || original_kind.is_none()
                || value["original_kind"].as_str() != original_kind
                || details["record_kind"].as_str() != original_kind
                || value["metadata"]["owner_actor"].as_str() != Some(owner)
                || crate::lifecycle::validate_e16_metadata(
                    namespace,
                    metadata,
                    original_kind.unwrap(),
                )
                .is_err()
                || value["metadata"]["payload"]
                    .as_object()
                    .is_none_or(|payload| {
                        payload.iter().any(|(key, value)| {
                            !crate::lifecycle::E16_RETAINED_PAYLOAD_FIELDS.contains(&key.as_str())
                                || value.is_object()
                                || value.is_array()
                        })
                    })
            {
                continue;
            }
        } else if kind != "replay_world" {
            continue;
        }
        return Ok(true);
    }
    Ok(false)
}

macro_rules! proving_events {
    () => {
        "e.event_kind IN ('content_redacted','e16_content_redacted','world_content_redacted')"
    };
}

/// A tag or cleanup event alone cannot free content capacity. The persisted
/// cleanup must have reached this exact node and completed under its tombstone.
pub(crate) async fn lawfully_redacted(
    tx: &mut Transaction<'_, Sqlite>,
    namespace: &str,
    kind: &str,
    id: &str,
    owner: &str,
    value: &Value,
) -> Result<bool> {
    if !redaction_shape(kind, id, value) {
        return Ok(false);
    }
    let rows = sqlx::query(concat!(
        "SELECT j.source_kind,j.source_id,j.watermark_seq,j.watermark_digest,t.body,e.event_kind,e.details
         FROM revoke_cleanup_jobs j
         JOIN revoke_cleanup_frontier f ON f.namespace=j.namespace AND f.job_id=j.job_id
         JOIN revoke_cleanup_events e ON e.namespace=f.namespace AND e.job_id=f.job_id
              AND e.node_kind=f.node_kind AND e.node_id=f.node_id
         JOIN objects t ON t.namespace=j.namespace AND t.kind='tombstone' AND t.id=j.source_id
         WHERE j.namespace=? AND j.state='complete' AND f.node_kind=? AND f.node_id=? AND f.expanded=1
           AND ",
        proving_events!()
    ))
    .bind(namespace).bind(kind).bind(id).fetch_all(&mut **tx).await.map_err(internal)?;
    let mut proofs = Vec::with_capacity(rows.len());
    for row in rows {
        let raw: String = row.try_get("body").map_err(internal)?;
        let Some(tombstone) = tombstone(&raw) else {
            continue;
        };
        if under_tombstone(&tombstone, &row)? {
            proofs.push(Proof {
                event: row.try_get("event_kind").map_err(internal)?,
                details: row.try_get("details").map_err(internal)?,
            });
        }
    }
    judge(namespace, kind, id, owner, value, &proofs)
}

/// Namespace, kind and id.
type Node = (String, String, String);

/// The rows of a query whose every result is a JSON array of rows: stepping
/// through them one by one costs more than the query itself.
async fn batched<T: DeserializeOwned>(
    tx: &mut Transaction<'_, Sqlite>,
    query: String,
    bound: Option<String>,
) -> Result<Vec<T>> {
    // Audited: every query is built in this module from constants alone.
    let mut statement = sqlx::query_scalar::<_, String>(sqlx::AssertSqlSafe(query));
    if let Some(bound) = bound {
        statement = statement.bind(bound);
    }
    let mut rows = Vec::new();
    for batch in statement.fetch_all(&mut **tx).await.map_err(internal)? {
        rows.extend(serde_json::from_str::<Vec<T>>(&batch).map_err(internal)?);
    }
    Ok(rows)
}

/// The proving events of the nodes bound as a JSON array, each found by node.
fn proof_events_query() -> String {
    format!(
        "SELECT json_group_array(json_array(e.namespace,e.job_id,e.node_kind,e.node_id,e.event_kind,e.details))
         FROM json_each(?) n
         CROSS JOIN revoke_cleanup_events e ON e.namespace=n.value->>0
              AND e.node_kind=n.value->>1 AND e.node_id=n.value->>2
         CROSS JOIN revoke_cleanup_frontier f ON f.namespace=e.namespace AND f.job_id=e.job_id
              AND f.node_kind=e.node_kind AND f.node_id=e.node_id
         WHERE f.expanded=1 AND {}
         GROUP BY e.seq/64",
        proving_events!()
    )
}

/// What `lawfully_redacted` reads, for all of `nodes` together. Each completed
/// job is checked against its tombstone once, and the events are read in one
/// pass, so the cost does not grow with the number of nodes times events.
async fn proofs(
    tx: &mut Transaction<'_, Sqlite>,
    nodes: &[&Node],
) -> Result<HashMap<Node, Vec<Proof>>> {
    let mut proofs = HashMap::<Node, Vec<Proof>>::new();
    if nodes.is_empty() {
        return Ok(proofs);
    }
    let rows = sqlx::query(
        "SELECT j.namespace,j.job_id,j.source_kind,j.source_id,j.watermark_seq,j.watermark_digest,t.body
         FROM revoke_cleanup_jobs j
         JOIN objects t ON t.namespace=j.namespace AND t.kind='tombstone' AND t.id=j.source_id
         WHERE j.state='complete'",
    )
    .fetch_all(&mut **tx)
    .await
    .map_err(internal)?;
    let mut tombstones = HashMap::new();
    let mut jobs = HashSet::new();
    for row in rows {
        let namespace: String = row.try_get("namespace").map_err(internal)?;
        let source: String = row.try_get("source_id").map_err(internal)?;
        let raw: String = row.try_get("body").map_err(internal)?;
        let tombstone = tombstones
            .entry((namespace.clone(), source))
            .or_insert_with(|| tombstone(&raw));
        if let Some(tombstone) = tombstone
            && under_tombstone(tombstone, &row)?
        {
            let job: String = row.try_get("job_id").map_err(internal)?;
            jobs.insert((namespace, job));
        }
    }
    let wanted = serde_json::to_string(nodes).map_err(internal)?;
    type Event = (String, String, String, String, String, String);
    let events: Vec<Event> = batched(tx, proof_events_query(), Some(wanted)).await?;
    for (namespace, job, node_kind, node_id, event, details) in events {
        if !jobs.contains(&(namespace.clone(), job)) {
            continue;
        }
        proofs
            .entry((namespace, node_kind, node_id))
            .or_default()
            .push(Proof { event, details });
    }
    Ok(proofs)
}

macro_rules! schema {
    () => {
        "(CASE WHEN json_extract(body,'$.schema_version')='rsia.redacted.v1' \
         THEN json_extract(body,'$.original_schema') ELSE json_extract(body,'$.schema_version') END)"
    };
}
macro_rules! marker {
    () => {
        "json_extract(body,'$.schema_version') IS 'rsia.redacted.v1'"
    };
}
/// The schema a row was written under, also after its content was redacted.
const SCHEMA: &str = schema!();

// Each predicate and column is repeated verbatim in the capacity indexes of the
// migration: SQLite uses a partial index only for the same expressions.
const MARKER: &str = marker!();
/// A skill-index row that is a staged package.
const STAGED: &str = concat!(schema!(), " IS 'rsia.e16.staged_asset.v1'");
/// A redacted service run keeps no `source`. A marked artifact keeps a run slot
/// unless it has every redaction field and names the `rsia.` schema it replaced;
/// a lawful cleanup is what frees the rest.
pub(crate) const RUN_PREDICATE: &str = concat!(
    "kind='run' OR (kind='artifact' AND ((json_extract(body,'$.schema_version') IS NULL \
     AND json_extract(body,'$.source')='trusted_host_snapshot') OR (",
    marker!(),
    " AND (json_extract(body,'$.source')='trusted_host_snapshot' OR \
     json_type(body,'$.original_schema') IS NOT 'text' \
     OR substr(json_extract(body,'$.original_schema'),1,5) IS NOT 'rsia.' \
     OR json_extract(body,'$.state') IS NULL OR json_extract(body,'$.original_kind') IS NULL \
     OR json_extract(body,'$.original_digest') IS NULL OR json_extract(body,'$.metadata') IS NULL))))"
);
const EVENT_PREDICATE: &str = concat!(
    "kind='event' OR (kind='artifact' AND ",
    schema!(),
    " IN ('rsia.e16.import_result.v1','rsia.e16.import_result.v2','rsia.e16.import_result.v3'))"
);
const SKILL_PREDICATE: &str = concat!(
    "(kind='candidate' AND (json_extract(body,'$.proposal.kind')='skill' \
     OR json_extract(body,'$.schema_version')='rsia.redacted.v1')) OR (kind='artifact' AND ",
    schema!(),
    " IN ('rsia.release_candidate.v1','rsia.release_candidate.v2',\
     'rsia.release_candidate.v3')) OR (kind='artifact' AND ",
    schema!(),
    "='rsia.e16.staged_asset.v1' AND COALESCE(json_extract(body,'$.metadata.payload.package_kind'),\
     json_extract(body,'$.payload.package_kind'))='skill')"
);
/// The record kind of a typed envelope, also after its content was redacted.
const RECORD_KIND: &str =
    "COALESCE(json_extract(body,'$.metadata.record_kind'),json_extract(body,'$.record_kind'))";
const EXPLORATION: &str = "'rsia.exploration_artifact_envelope.v1'";
const CURRICULUM: &str = "'rsia.curriculum_artifact_envelope.v1'";

/// One persisted row of a counted class.
struct Occupant {
    namespace: String,
    id: String,
    /// `None` when the body does not parse strictly. Such a row still occupies
    /// its slot instead of failing every admission of the instance.
    value: Option<Value>,
}

impl Occupant {
    /// The original header: the body itself, or the metadata a redaction kept.
    fn header(&self) -> &Value {
        static UNREADABLE: Value = Value::Null;
        match &self.value {
            Some(value) if value["schema_version"] == "rsia.redacted.v1" => &value["metadata"],
            Some(value) => value,
            None => &UNREADABLE,
        }
    }
}

/// Namespace, kind, id, owner and body of a row of `objects`.
type Stored = (String, String, String, String, String);

/// The occupant each stored row is, in order, or `None` once a lawful cleanup
/// redacted it.
async fn occupy(
    tx: &mut Transaction<'_, Sqlite>,
    rows: Vec<Stored>,
) -> Result<Vec<Option<Occupant>>> {
    let mut parsed = Vec::with_capacity(rows.len());
    for (namespace, kind, id, owner, body) in rows {
        let value = crate::lifecycle::parse_strict_json(&body).ok();
        parsed.push(((namespace, kind, id), owner, value));
    }
    let redactions: Vec<&Node> = parsed
        .iter()
        .filter(|((_, kind, id), _, value)| {
            value.as_ref().is_some_and(|v| redaction_shape(kind, id, v))
        })
        .map(|(node, ..)| node)
        .collect();
    let proofs = proofs(tx, &redactions).await?;
    let mut occupants = Vec::with_capacity(parsed.len());
    for (node, owner, value) in parsed {
        if let Some(value) = &value
            && let Some(proofs) = proofs.get(&node)
            && judge(&node.0, &node.1, &node.2, &owner, value, proofs)?
        {
            occupants.push(None);
            continue;
        }
        let (namespace, _, id) = node;
        occupants.push(Some(Occupant {
            namespace,
            id,
            value,
        }));
    }
    Ok(occupants)
}

/// Every row `filter` selects occupies capacity until a lawful cleanup has
/// redacted it. Only the selected rows are read and parsed.
async fn occupants(tx: &mut Transaction<'_, Sqlite>, filter: &str) -> Result<Vec<Occupant>> {
    // Audited: every `filter` is built in this module from constants alone.
    let rows = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT namespace,kind,id,owner,body FROM objects WHERE {filter}"
    )))
    .fetch_all(&mut **tx)
    .await
    .map_err(internal)?;
    Ok(occupy(tx, rows).await?.into_iter().flatten().collect())
}

/// The stored rows of the identities `query` names, read in one statement.
/// The batches by rowid keep every result well inside SQLite's length limit.
async fn indexed_rows(tx: &mut Transaction<'_, Sqlite>, query: String) -> Result<Vec<Stored>> {
    let query = format!(
        "SELECT json_group_array(json_array(o.namespace,o.kind,o.id,o.owner,o.body)) \
         FROM ({query}) i CROSS JOIN objects o \
         ON o.namespace=i.namespace AND o.kind=i.kind AND o.id=i.id GROUP BY o.rowid/64"
    );
    batched(tx, query, None).await
}

/// The identities `query` names whose stored rows still occupy, with their kind.
async fn read_indexed(
    tx: &mut Transaction<'_, Sqlite>,
    query: String,
) -> Result<Vec<(String, Occupant)>> {
    let rows = indexed_rows(tx, query).await?;
    let kinds: Vec<String> = rows.iter().map(|row| row.1.clone()).collect();
    let occupants = occupy(tx, rows).await?;
    Ok(kinds
        .into_iter()
        .zip(occupants)
        .filter_map(|(kind, occupant)| Some((kind, occupant?)))
        .collect())
}

async fn count(tx: &mut Transaction<'_, Sqlite>, query: String) -> Result<u64> {
    // Audited: every query is built in this module from constants alone.
    let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(query))
        .fetch_one(&mut **tx)
        .await
        .map_err(internal)?;
    u64::try_from(count).map_err(|_| evo_core::Error::Internal)
}

// The marker is tested in HAVING: a `WHERE` term beyond the index predicate
// makes SQLite load every body, and the scan is no longer covering.

/// Run identities with an unmarked row.
fn run_count_query() -> String {
    format!(
        "SELECT COUNT(*) FROM (SELECT 1 FROM objects INDEXED BY objects_capacity_run \
         WHERE {RUN_PREDICATE} GROUP BY namespace,id HAVING MIN({MARKER})=0)"
    )
}

fn run_marked_query() -> String {
    format!(
        "SELECT namespace,kind,id FROM objects INDEXED BY objects_capacity_run \
         WHERE {RUN_PREDICATE} GROUP BY namespace,id,kind HAVING MAX({MARKER})=1"
    )
}

/// Unmarked event objects.
fn event_count_query_with(index_hint: &str) -> String {
    format!(
        "SELECT COALESCE(SUM(kind='event' AND ({MARKER})=0),0) \
         FROM objects {index_hint} WHERE {EVENT_PREDICATE}"
    )
}

fn event_count_query() -> String {
    event_count_query_with("INDEXED BY objects_capacity_event")
}

/// The rows of the event index that need their body: import results, and
/// marked event objects.
fn event_read_query_with(index_hint: &str) -> String {
    format!(
        "SELECT namespace,kind,id FROM objects {index_hint} \
         WHERE {EVENT_PREDICATE} GROUP BY namespace,id,kind \
         HAVING kind='artifact' OR MAX({MARKER})=1"
    )
}

fn event_read_query() -> String {
    event_read_query_with("INDEXED BY objects_capacity_event")
}

fn skill_query_with(index_hint: &str) -> String {
    format!(
        "SELECT namespace,kind,id,{MARKER} AS marked,{STAGED} AS staged \
         FROM objects {index_hint} WHERE {SKILL_PREDICATE}"
    )
}

fn skill_query() -> String {
    skill_query_with("INDEXED BY objects_capacity_skill")
}

/// Index-only counts of rows carrying the `rsia.redacted.v1` marker in the
/// three capacity partial indexes (plan2:D-104, plan2:A1-20).
///
/// Computed from covering index scans without reading object bodies or proving
/// cleanups. Used for health warnings; never refuses admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MarkedCapacityRows {
    pub runs: u64,
    pub events: u64,
    pub skills: u64,
}

/// Rows carrying the redaction marker in the run capacity index (covering index only).
fn run_marked_count_query() -> String {
    format!(
        "SELECT COALESCE(SUM(({MARKER})=1),0) \
         FROM objects INDEXED BY objects_capacity_run WHERE {RUN_PREDICATE}"
    )
}

/// Rows carrying the redaction marker in the event capacity index (covering index only).
fn event_marked_count_query() -> String {
    format!(
        "SELECT COALESCE(SUM(({MARKER})=1),0) \
         FROM objects INDEXED BY objects_capacity_event WHERE {EVENT_PREDICATE}"
    )
}

/// Rows carrying the redaction marker in the skill capacity index (covering index only).
fn skill_marked_count_query() -> String {
    format!(
        "SELECT COALESCE(SUM(({MARKER})=1),0) \
         FROM objects INDEXED BY objects_capacity_skill WHERE {SKILL_PREDICATE}"
    )
}

/// Exact SQL statements used by [`marked_rows`] so `EXPLAIN QUERY PLAN` tests
/// verify every cleared-row health count uses its covering capacity index.
pub(crate) fn marked_rows_explain_sqls() -> [(&'static str, String); 3] {
    [
        ("capacity_runs_marked_count", run_marked_count_query()),
        ("capacity_events_marked_count", event_marked_count_query()),
        ("capacity_skills_marked_count", skill_marked_count_query()),
    ]
}

/// Read the index-only count of marked (`rsia.redacted.v1`) rows in all three
/// capacity partial indexes inside an existing SQLite transaction.
pub(crate) async fn marked_rows(tx: &mut Transaction<'_, Sqlite>) -> Result<MarkedCapacityRows> {
    Ok(MarkedCapacityRows {
        runs: count(tx, run_marked_count_query()).await?,
        events: count(tx, event_marked_count_query()).await?,
        skills: count(tx, skill_marked_count_query()).await?,
    })
}

/// Every identity in the run index, marked or not: never fewer than `runs`.
fn run_bound_query() -> String {
    format!(
        "SELECT COUNT(*) FROM (SELECT 1 FROM objects INDEXED BY objects_capacity_run \
         WHERE {RUN_PREDICATE} GROUP BY namespace,id)"
    )
}

/// Every row in the skill index: never fewer than `skills`.
fn skill_bound_query() -> String {
    format!(
        "SELECT COUNT(*) FROM objects INDEXED BY objects_capacity_skill WHERE {SKILL_PREDICATE}"
    )
}

/// Exact SQL statements used by [`runs`], [`events`], and [`skills`] so
/// `EXPLAIN QUERY PLAN` tests verify every capacity count uses its index
/// (`plan2:H3-03`).
pub(crate) fn instance_capacity_explain_sqls() -> [(&'static str, String); 5] {
    [
        ("capacity_runs_count", run_count_query()),
        ("capacity_runs_marked", run_marked_query()),
        ("capacity_events_count", event_count_query()),
        ("capacity_events_read", event_read_query()),
        ("capacity_skills", skill_query()),
    ]
}

/// Service and source runs, one per identity.
pub(crate) async fn runs(tx: &mut Transaction<'_, Sqlite>) -> Result<u64> {
    let mut used = count(tx, run_count_query()).await?;
    let marked: BTreeSet<_> = read_indexed(tx, run_marked_query())
        .await?
        .into_iter()
        .map(|(_, row)| (row.namespace, row.id))
        .collect();
    for (namespace, id) in marked {
        // An unmarked row of the same identity is already counted.
        let counted: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT EXISTS(SELECT 1 FROM objects INDEXED BY objects_capacity_run \
             WHERE ({RUN_PREDICATE}) AND namespace=? AND id=? AND NOT ({MARKER}))"
        )))
        .bind(&namespace)
        .bind(&id)
        .fetch_one(&mut **tx)
        .await
        .map_err(internal)?;
        used += u64::from(counted == 0);
    }
    Ok(used)
}

fn distinct<'a>(ids: impl Iterator<Item = (&'a str, &'a str)>) -> u64 {
    ids.collect::<BTreeSet<_>>().len() as u64
}

/// The filter of an item each of whose rows is one identity.
fn row_class(item: CapacityItem) -> Option<String> {
    use CapacityItem::*;
    let artifact = |schemas: &str| format!("kind='artifact' AND {SCHEMA} IN ({schemas})");
    let envelope = |schemas: &str, kind: &str| {
        format!("kind='artifact' AND {SCHEMA} IN ({schemas}) AND {RECORD_KIND}='{kind}'")
    };
    Some(match item {
        StagingPackage => artifact("'rsia.e16.staged_asset.v1'"),
        ManagementJobRecord => {
            format!(
                "kind='job' AND {SCHEMA} IN ('rsia.management_job.v1','rsia.management_job.v2')"
            )
        }
        ConsolidationClaim => artifact("'rsia.monitoring.consolidation_claim.v1'"),
        PracticeAttemptSet => {
            artifact("'rsia.practice_attempt_set.v1','rsia.practice_attempt_set.v2'")
        }
        HostSurface => artifact("'rsia.host_surface_record.v1','rsia.host_surface_record.v2'"),
        TraceExport => artifact(&format!("'{}'", crate::TRACE_EXPORT_SCHEMA)),
        ExternalService => artifact(
            "'rsia.registered_external_provider.v1','rsia.registered_external_provider.v2',\
             'rsia.registered_external_provider.v3','rsia.registered_resource_instrumentation.v1'",
        ),
        MetaTrial => envelope(
            "'rsia.meta_trial_artifact_envelope.v1','rsia.typed_artifact_envelope.v1',\
             'rsia.exploration_artifact_envelope.v1'",
            "meta_trial_v1",
        ),
        ExplorationWorld => envelope(EXPLORATION, "exploration_world_v1"),
        OptimizationHistory => envelope(EXPLORATION, "optimization_history_v1"),
        CurriculumProbeJob => envelope(CURRICULUM, "coverage_probe_job_v1"),
        SelectionRecord => envelope(CURRICULUM, "curriculum_selection_v1"),
        ReplayEconomicExperiment => envelope(
            "'rsia.replay_economic_artifact_envelope.v1'",
            "replay_economic_experiment_v1",
        ),
        RepairTemplate => artifact(&format!("'{}'", evo_core::strategy::REPAIR_TEMPLATE_SCHEMA)),
        DirectionHint => artifact(&format!(
            "'{}'",
            evo_core::direction_hint::DIRECTION_HINT_SCHEMA
        )),
        ImproverRelease => format!(
            "kind IN ('release','artifact') AND {SCHEMA}='{}'",
            evo_core::improver::IMPROVER_RELEASE_SCHEMA
        ),
        FormalRegistrationVersion => artifact("'rsia.formal_registration_version.v1'"),
        _ => return None,
    })
}

/// Event objects plus the events every import result version declares. A
/// result whose count is unreadable occupies one event.
async fn events_with_queries(
    tx: &mut Transaction<'_, Sqlite>,
    count_query: String,
    read_query: String,
) -> Result<u64> {
    let mut used = count(tx, count_query).await?;
    for (kind, row) in read_indexed(tx, read_query).await? {
        let declared = if kind == "event" {
            1
        } else {
            row.header()["payload"]["aggregate_summary"]["total_events"]
                .as_u64()
                .unwrap_or(1)
        };
        used = used.saturating_add(declared);
    }
    Ok(used)
}

pub(crate) async fn events(tx: &mut Transaction<'_, Sqlite>) -> Result<u64> {
    events_with_queries(tx, event_count_query(), event_read_query()).await
}

/// Count Event occupancy without Phase-2 partial indexes (used on Phase-1 databases).
pub(crate) async fn count_events_unindexed(tx: &mut Transaction<'_, Sqlite>) -> Result<u64> {
    events_with_queries(tx, event_count_query_with(""), event_read_query_with("")).await
}

/// Count ExternalService occupancy without Phase-2 partial indexes.
pub(crate) async fn count_external_services(tx: &mut Transaction<'_, Sqlite>) -> Result<u64> {
    let filter = row_class(CapacityItem::ExternalService).ok_or(evo_core::Error::Internal)?;
    Ok(occupants(tx, &filter).await?.len() as u64)
}

/// The stored row `namespace`/`kind`/`id`.
async fn stored(
    tx: &mut Transaction<'_, Sqlite>,
    namespace: &str,
    kind: &str,
    id: &str,
) -> Result<SqliteRow> {
    sqlx::query(
        "SELECT namespace,kind,id,owner,body FROM objects WHERE namespace=? AND kind=? AND id=?",
    )
    .bind(namespace)
    .bind(kind)
    .bind(id)
    .fetch_one(&mut **tx)
    .await
    .map_err(internal)
}

/// The proposals among `judged` that are not skills and that a completed
/// cleanup recorded replacing. Such a cleanup leaves a null schema, which
/// `judge` does not accept of a candidate.
async fn cleared_non_skill_proposals(
    tx: &mut Transaction<'_, Sqlite>,
    judged: &HashMap<Node, Option<Occupant>>,
) -> Result<HashSet<Node>> {
    let claimed: Vec<(&Node, &Value)> = judged
        .iter()
        .filter_map(|(node, occupant)| Some((node, occupant.as_ref()?.value.as_ref()?)))
        .filter(|(node, value)| {
            // No other kind reaches here in this shape: the skill index takes a
            // marked artifact only by an original schema that is not null.
            node.1 == "candidate" && non_skill_proposal_placeholder(&node.2, value)
        })
        .collect();
    let nodes: Vec<&Node> = claimed.iter().map(|(node, _)| *node).collect();
    let proofs = proofs(tx, &nodes).await?;
    Ok(claimed
        .into_iter()
        .filter(|(node, value)| {
            proofs.get(*node).into_iter().flatten().any(|proof| {
                // Details that do not parse prove nothing.
                proof.event == "content_redacted"
                    && crate::lifecycle::parse_strict_json(&proof.details)
                        .is_ok_and(|details| details["original_digest"] == value["original_digest"])
            })
        })
        .map(|(node, _)| node.clone())
        .collect())
}

/// Skill births: Skill candidates (never Improver ones), release candidates
/// and staged Skill packages. A staged projection proven by its edge from a
/// Current release candidate is the same Skill.
async fn skills_with_query(tx: &mut Transaction<'_, Sqlite>, base: String) -> Result<u64> {
    let rows: Vec<(String, String, String, i64, Option<i64>)> = batched(
        tx,
        format!(
            "SELECT json_group_array(json_array(namespace,kind,id,marked,staged)) FROM ({base})"
        ),
        None,
    )
    .await?;
    // Marked rows and staged packages are judged by their bodies, together.
    let bodies = indexed_rows(
        tx,
        format!(
            "SELECT namespace,kind,id FROM ({base}) WHERE marked OR (kind='artifact' AND staged)",
        ),
    )
    .await?;
    let nodes: Vec<Node> = bodies
        .iter()
        .map(|row| (row.0.clone(), row.1.clone(), row.2.clone()))
        .collect();
    let mut judged: HashMap<Node, Option<Occupant>> =
        nodes.into_iter().zip(occupy(tx, bodies).await?).collect();
    let cleared = cleared_non_skill_proposals(tx, &judged).await?;
    let mut ids = BTreeSet::new();
    let mut unmarked_releases = BTreeSet::new();
    let mut staged = Vec::new();
    for (namespace, kind, id, marked, staged_package) in rows {
        let marked = marked != 0;
        let is_staged = kind == "artifact" && staged_package.is_some_and(|s| s != 0);
        let occupant = if marked || is_staged {
            let node = (namespace.clone(), kind.clone(), id.clone());
            let Some(occupant) = judged.remove(&node).flatten() else {
                continue;
            };
            if cleared.contains(&node) {
                continue;
            }
            Some(occupant)
        } else {
            None
        };
        ids.insert((namespace.clone(), format!("{kind}:{id}")));
        if let (true, Some(occupant)) = (is_staged, occupant) {
            staged.push(occupant);
        } else if kind == "artifact" && !marked {
            unmarked_releases.insert((namespace, id));
        }
    }
    for row in staged {
        let Some(candidate) = row.header()["payload"]["candidate_ref"].as_str() else {
            continue;
        };
        let release = (row.namespace.clone(), candidate.to_owned());
        if !unmarked_releases.contains(&release) {
            continue;
        }
        let edge: i64 = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM dependencies WHERE namespace=? AND src_kind='artifact' AND src_id=? AND dst_kind='artifact' AND dst_id=?)")
            .bind(&row.namespace).bind(candidate).bind(&row.id).fetch_one(&mut **tx).await.map_err(internal)?;
        if edge == 0 {
            continue;
        }
        // Current only if its body parses strictly and is not redacted.
        let body = stored(tx, &row.namespace, "artifact", candidate).await?;
        let raw: String = body.try_get("body").map_err(internal)?;
        if crate::lifecycle::parse_strict_json(&raw)
            .is_ok_and(|v| v["schema_version"] != "rsia.redacted.v1")
        {
            ids.remove(&(release.0, format!("artifact:{candidate}")));
        }
    }
    Ok(ids.len() as u64)
}

pub(crate) async fn skills(tx: &mut Transaction<'_, Sqlite>) -> Result<u64> {
    skills_with_query(tx, skill_query()).await
}

/// Count Skill occupancy without Phase-2 partial indexes (used on Phase-1 databases).
pub(crate) async fn count_skills_unindexed(tx: &mut Transaction<'_, Sqlite>) -> Result<u64> {
    skills_with_query(tx, skill_query_with("")).await
}

/// Materialized nodes plus claimed dispatches whose node is not written yet.
async fn exploration_nodes(tx: &mut Transaction<'_, Sqlite>) -> Result<u64> {
    let rows = occupants(
        tx,
        &format!(
            "kind='artifact' AND {SCHEMA}={EXPLORATION} \
             AND {RECORD_KIND} IN ('exploration_node_v1','exploration_dispatch_v1')"
        ),
    )
    .await?;
    let mut ids = BTreeSet::new();
    let mut nodes = BTreeSet::new();
    let mut intents = Vec::new();
    for row in &rows {
        let header = row.header();
        let payload = &header["payload"];
        if header["record_kind"] != "exploration_dispatch_v1" {
            let node = format!(
                "node-{}-{}",
                payload["world_id"].as_str().unwrap_or(""),
                payload["node"]["node_seq"].as_u64().unwrap_or(0)
            );
            nodes.insert((row.namespace.as_str(), node));
            ids.insert((row.namespace.as_str(), row.id.clone()));
        } else if payload["state"] == "claimed" {
            let node = payload["node_id"]
                .as_str()
                .or_else(|| payload["id"].as_str());
            intents.push((row.namespace.as_str(), node.unwrap_or(&row.id).to_owned()));
        }
    }
    for intent in intents {
        if !nodes.contains(&intent) {
            ids.insert(intent);
        }
    }
    Ok(ids.len() as u64)
}

/// Both projections of one development cycle name its observed report.
async fn development_cycles(tx: &mut Transaction<'_, Sqlite>) -> Result<u64> {
    let rows = occupants(
        tx,
        &format!(
            "kind='artifact' AND ({SCHEMA} IN ('rsia.monitoring.development_cycle.v1',\
             'rsia.monitoring.development_cycle.v2') OR ({SCHEMA}={CURRICULUM} \
             AND {RECORD_KIND}='development_cycle_receipt_v1'))"
        ),
    )
    .await?;
    Ok(distinct(rows.iter().map(|row| {
        let header = row.header();
        let report = header["report_fact_id"]
            .as_str()
            .or_else(|| header["payload"]["development_observed_fact_id"].as_str());
        (row.namespace.as_str(), report.unwrap_or(&row.id))
    })))
}

/// Failure records are embedded in learner states and identified once.
async fn failure_records(tx: &mut Transaction<'_, Sqlite>) -> Result<u64> {
    let rows = occupants(
        tx,
        &format!("kind='artifact' AND {SCHEMA}={CURRICULUM} AND {RECORD_KIND}='learner_state_v2'"),
    )
    .await?;
    let mut ids = BTreeSet::new();
    for row in &rows {
        if row.value.is_none() {
            ids.insert((row.namespace.as_str(), row.id.as_str()));
        }
        for failure in row.header()["payload"]["failure_records"]
            .as_array()
            .into_iter()
            .flatten()
        {
            if let Some(id) = failure["record_id"].as_str() {
                ids.insert((row.namespace.as_str(), id));
            }
        }
    }
    Ok(ids.len() as u64)
}

/// Replay worlds live in their own table; a sealed manifest may be redacted.
async fn replay_worlds(tx: &mut Transaction<'_, Sqlite>) -> Result<u64> {
    let rows = sqlx::query("SELECT namespace,id,manifest FROM replay_worlds")
        .fetch_all(&mut **tx)
        .await
        .map_err(internal)?;
    let mut used = 0;
    for row in rows {
        let namespace: String = row.try_get("namespace").map_err(internal)?;
        let id: String = row.try_get("id").map_err(internal)?;
        let raw: String = row.try_get("manifest").map_err(internal)?;
        let lawful = match crate::lifecycle::parse_strict_json(&raw) {
            Ok(value) => lawfully_redacted(tx, &namespace, "replay_world", &id, "", &value).await?,
            Err(_) => false,
        };
        used += u64::from(!lawful);
    }
    Ok(used)
}

/// One declared group of the server scope a current first claim persists.
#[derive(Deserialize)]
struct GroupScope {
    episode_id: String,
    request_id: String,
    step: u64,
    attempt: u64,
    input_digest: String,
}

/// Jobs whose server scope is not closed yet. A legacy v1 claim has no server
/// scope: it occupies the slot only while a live lease still runs for it.
async fn active_optimization_jobs(tx: &mut Transaction<'_, Sqlite>, now: i64) -> Result<u64> {
    // Audited: the text interpolates only a constant.
    let rows: Vec<(String, String, String)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT namespace,id,body FROM objects WHERE kind='artifact' AND {SCHEMA} IN \
         ('rsia.optimization.stage_fact.v1','rsia.optimization.stage_fact.v2') AND \
         COALESCE(json_extract(body,'$.metadata.kind'),json_extract(body,'$.kind'))='step_prepared'"
    )))
    .fetch_all(&mut **tx)
    .await
    .map_err(internal)?;
    let mut active = 0;
    let mut jobs = BTreeMap::<(String, String), Option<Value>>::new();
    for (namespace, id, raw) in rows {
        let Ok(value) = crate::lifecycle::parse_strict_json(&raw) else {
            jobs.insert((namespace, id), None);
            continue;
        };
        let redacted = value["schema_version"] == "rsia.redacted.v1";
        let header = if redacted { &value["metadata"] } else { &value };
        let schema = if redacted {
            &value["original_schema"]
        } else {
            &value["schema_version"]
        };
        if schema == "rsia.optimization.stage_fact.v1" {
            if let (Some(episode), Some(step), Some(attempt), Some(request)) = (
                header["episode_id"].as_str(),
                header["step"].as_u64(),
                header["attempt"].as_u64(),
                header["request_id"].as_str(),
            ) && ledger(tx, &namespace, &id, (episode, step, attempt, request), now)
                .await?
                .is_some_and(|ledger| ledger.live != 0)
            {
                active += 1;
            }
            continue;
        }
        let scope = if redacted {
            &header["job_scope"]
        } else {
            &value["payload"]["job_scope"]
        };
        let key = (
            namespace,
            scope["job_id"].as_str().map_or(id, str::to_owned),
        );
        match jobs.entry(key) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(Some(scope.clone()));
            }
            // Members of one job persist one scope; a disagreeing one keeps it open.
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                if entry.get().as_ref() != Some(scope) {
                    entry.insert(None);
                }
            }
        }
    }
    for ((namespace, _), scope) in jobs {
        let groups = scope.as_ref().and_then(|scope| {
            serde_json::from_value::<Vec<GroupScope>>(scope["groups"].clone()).ok()
        });
        let (Some(scope), Some(groups)) = (scope, groups) else {
            active += 1;
            continue;
        };
        if groups.is_empty() {
            active += 1;
            continue;
        }
        for group in &groups {
            if !group_closed(tx, &namespace, &scope, &groups, group, now).await? {
                active += 1;
                break;
            }
        }
    }
    Ok(active)
}

fn optstage_prepared_id(namespace: &str, group: &GroupScope) -> Result<String> {
    Ok(format!(
        "optstage-{}",
        evo_core::fingerprint(&(
            "rsia.optimization.stage_fact.v2",
            namespace,
            &group.episode_id,
            group.step,
            group.attempt,
            "merge",
            "step_prepared",
            &group.request_id,
        ))?
    ))
}

fn management_stable_id(
    prefix: &str,
    namespace: &str,
    actor: &str,
    operation: &str,
    request_key: &str,
) -> String {
    let digest =
        evo_core::hash(format!("{namespace}\0{actor}\0{operation}\0{request_key}").as_bytes());
    format!("{prefix}-{}", &digest[..24])
}

/// A multi-group job seals all resolved members into `job_scope.groups` before
/// `claim_optimization_job` validates each member's inputs; a member whose own
/// inputs fail validation is skipped and never gets a persisted `step_prepared`
/// row. Only a multi-group member with at least one persisted sibling under the
/// exact same scope and zero artifacts, edges, budget rows or job references is
/// treated as never claimed.
async fn skipped_group_never_claimed(
    tx: &mut Transaction<'_, Sqlite>,
    namespace: &str,
    scope: &Value,
    groups: &[GroupScope],
    group: &GroupScope,
    id: &str,
    now: i64,
) -> Result<bool> {
    if groups.len() <= 1 {
        return Ok(false);
    }
    let mut has_persisted_sibling = false;
    let mut sibling_shares_episode = false;
    for other in groups {
        let other_id = optstage_prepared_id(namespace, other)?;
        if other_id == id {
            continue;
        }
        if other.episode_id == group.episode_id {
            sibling_shares_episode = true;
        }
        if has_persisted_sibling {
            continue;
        }
        let Some(other_raw) = sqlx::query_scalar::<_, String>(
            "SELECT body FROM objects WHERE namespace=?1 AND kind='artifact' AND id=?2",
        )
        .bind(namespace)
        .bind(&other_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(internal)?
        else {
            continue;
        };
        let Ok(other_val) = crate::lifecycle::parse_strict_json(&other_raw) else {
            continue;
        };
        let other_redacted = other_val["schema_version"] == "rsia.redacted.v1";
        let (other_schema, other_header, other_scope) = if other_redacted {
            (
                &other_val["original_schema"],
                &other_val["metadata"],
                &other_val["metadata"]["job_scope"],
            )
        } else {
            (
                &other_val["schema_version"],
                &other_val,
                &other_val["payload"]["job_scope"],
            )
        };
        if other_schema == "rsia.optimization.stage_fact.v2"
            && other_header["input_digest"] == other.input_digest.as_str()
            && other_scope == scope
        {
            has_persisted_sibling = true;
        }
    }
    if !has_persisted_sibling {
        return Ok(false);
    }
    let has_dep: i64 = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM dependencies WHERE namespace=?1 AND \
         ((src_kind='artifact' AND src_id=?2) OR (dst_kind='artifact' AND dst_id=?2)))",
    )
    .bind(namespace)
    .bind(id)
    .fetch_one(&mut **tx)
    .await
    .map_err(internal)?;
    if has_dep != 0 {
        return Ok(false);
    }
    let has_stage_fact: i64 = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM objects WHERE namespace=?1 AND kind='artifact' AND (\
         (json_extract(body,'$.schema_version') IN ('rsia.optimization.stage_fact.v1','rsia.optimization.stage_fact.v2') \
          AND json_extract(body,'$.episode_id')=?2 AND json_extract(body,'$.request_id')=?3 \
          AND json_extract(body,'$.step')=?4 AND json_extract(body,'$.attempt')=?5) OR \
         (json_extract(body,'$.schema_version')='rsia.redacted.v1' \
          AND json_extract(body,'$.original_schema') IN ('rsia.optimization.stage_fact.v1','rsia.optimization.stage_fact.v2') \
          AND json_extract(body,'$.metadata.episode_id')=?2 AND json_extract(body,'$.metadata.request_id')=?3 \
          AND json_extract(body,'$.metadata.step')=?4 AND json_extract(body,'$.metadata.attempt')=?5)))",
    )
    .bind(namespace)
    .bind(&group.episode_id)
    .bind(&group.request_id)
    .bind(group.step as i64)
    .bind(group.attempt as i64)
    .fetch_one(&mut **tx)
    .await
    .map_err(internal)?;
    if has_stage_fact != 0 {
        return Ok(false);
    }
    let key = (
        group.episode_id.as_str(),
        group.step,
        group.attempt,
        group.request_id.as_str(),
    );
    let Some(group_ledger) = ledger(tx, namespace, id, key, now).await? else {
        return Ok(false);
    };
    if !group_ledger.facts.is_empty()
        || group_ledger.calls != 0
        || group_ledger.unfinished != 0
        || group_ledger.live != 0
    {
        return Ok(false);
    }
    let has_budget_call: i64 = if sibling_shares_episode {
        sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM root_budget_calls WHERE namespace=?1 AND dispatch_group_id=?2 AND (\
             call_id=?3 OR COALESCE(json_extract(request_artifact_body,'$.request_id'),\
             json_extract(request_artifact_body,'$.request.request_id'),\
             json_extract(request_artifact_body,'$.metadata.request_id'))=?3))",
        )
        .bind(namespace)
        .bind(&group.episode_id)
        .bind(&group.request_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(internal)?
    } else {
        sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM root_budget_calls WHERE namespace=?1 AND dispatch_group_id=?2)",
        )
        .bind(namespace)
        .bind(&group.episode_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(internal)?
    };
    if has_budget_call != 0 {
        return Ok(false);
    }
    let has_job_ref: i64 = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM objects WHERE namespace=?1 AND kind='job' AND instr(body,?2)>0)",
    )
    .bind(namespace)
    .bind(id)
    .fetch_one(&mut **tx)
    .await
    .map_err(internal)?;
    Ok(has_job_ref == 0)
}

/// Verifies the namespace audit hash chain in `tx` and proves that `job_id`
/// recorded authenticated `management.job.claim`, `management.optimization.stage`,
/// and a subsequent `management.job.finish` by `(owner_actor, owner_role)` with
/// no later claim, stage registration, or draining entry. Any broken chain or
/// unreadable payload returns `Ok(false)` (fail closed).
async fn management_job_finish_audited(
    tx: &mut Transaction<'_, Sqlite>,
    namespace: &str,
    job_id: &str,
    owner_actor: &str,
    owner_role: evo_core::Role,
) -> Result<bool> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct AuditEntry<'a> {
        #[serde(borrow)]
        actor: std::borrow::Cow<'a, str>,
        role: evo_core::Role,
        #[serde(borrow)]
        operation: std::borrow::Cow<'a, str>,
        #[serde(borrow)]
        entity: std::borrow::Cow<'a, str>,
        timestamp: i64,
        #[serde(default, borrow)]
        actor_host: Option<std::borrow::Cow<'a, str>>,
        #[serde(default, borrow)]
        actor_host_class: Option<std::borrow::Cow<'a, str>>,
        #[serde(default)]
        source_ingress: Option<evo_core::ServiceRunIngress>,
    }

    let snapshot = sqlx::query(
        "SELECT COUNT(*) AS row_count,COALESCE(MAX(seq),0) AS watermark FROM audit WHERE namespace=?",
    )
    .bind(namespace)
    .fetch_one(&mut **tx)
    .await
    .map_err(internal)?;
    let count: i64 = snapshot.try_get("row_count").map_err(internal)?;
    let watermark: i64 = snapshot.try_get("watermark").map_err(internal)?;
    if count <= 0 || watermark <= 0 {
        return Ok(false);
    }

    let mut scanned = 0_i64;
    let mut after = 0_i64;
    let mut previous = String::new();
    let mut last_claim = None;
    let mut last_stage = None;
    let mut last_non_terminal = None;
    let mut last_finish = None;

    loop {
        let rows = sqlx::query(
            "SELECT seq,typeof(payload) AS payload_type,length(CAST(payload AS BLOB)) AS payload_bytes,\
             previous_hash,digest,payload FROM audit WHERE namespace=? AND seq>? AND seq<=? ORDER BY seq LIMIT 64",
        )
        .bind(namespace)
        .bind(after)
        .bind(watermark)
        .fetch_all(&mut **tx)
        .await
        .map_err(internal)?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            let seq: i64 = row.try_get("seq").map_err(internal)?;
            let payload_type: String = row.try_get("payload_type").map_err(internal)?;
            let payload_bytes: i64 = row.try_get("payload_bytes").map_err(internal)?;
            let prev: String = row.try_get("previous_hash").map_err(internal)?;
            let digest_hex: String = row.try_get("digest").map_err(internal)?;
            if seq <= after
                || seq > watermark
                || scanned >= count
                || payload_type != "text"
                || payload_bytes <= 0
                || prev != previous
                || !digest(&Value::String(digest_hex.clone()))
            {
                return Ok(false);
            }
            let payload_raw: String = row.try_get("payload").map_err(internal)?;
            let mut authenticated = Vec::with_capacity(previous.len() + 1 + payload_raw.len());
            authenticated.extend_from_slice(previous.as_bytes());
            authenticated.push(b'\n');
            authenticated.extend_from_slice(payload_raw.as_bytes());
            if evo_core::hash(&authenticated) != digest_hex {
                return Ok(false);
            }
            if payload_raw
                .bytes()
                .find(|byte| !matches!(*byte, b' ' | b'\t' | b'\n' | b'\r'))
                != Some(b'{')
            {
                return Ok(false);
            }
            let Ok(entry) = serde_json::from_str::<AuditEntry<'_>>(&payload_raw) else {
                return Ok(false);
            };
            let attribution_valid = match (
                entry.actor_host.as_deref(),
                entry.actor_host_class.as_deref(),
            ) {
                (None, None) => entry.source_ingress.is_none(),
                (Some(actor_host), Some(actor_host_class)) => {
                    entry.role == evo_core::Role::Host
                        && evo_core::identifier(actor_host).is_ok()
                        && evo_core::validate_host_class(actor_host_class).is_ok()
                }
                _ => false,
            };
            if entry.timestamp < 0
                || evo_core::identifier(entry.actor.as_ref()).is_err()
                || !attribution_valid
            {
                return Ok(false);
            }
            if entry.entity == job_id && entry.actor == owner_actor && entry.role == owner_role {
                match entry.operation.as_ref() {
                    "management.job.claim" => last_claim = Some(seq),
                    "management.optimization.stage" => last_stage = Some(seq),
                    "management.job.draining" | "management.job.unknown_continuation" => {
                        last_non_terminal = Some(seq)
                    }
                    "management.job.finish" => last_finish = Some(seq),
                    _ => {}
                }
            }
            previous = digest_hex;
            after = seq;
            scanned = scanned.checked_add(1).ok_or(evo_core::Error::Internal)?;
        }
    }
    if scanned != count || after != watermark {
        return Ok(false);
    }
    let (Some(claim_seq), Some(stage_seq), Some(finish_seq)) =
        (last_claim, last_stage, last_finish)
    else {
        return Ok(false);
    };
    Ok(finish_seq > claim_seq
        && finish_seq > stage_seq
        && last_non_terminal.is_none_or(|seq| finish_seq > seq))
}

struct BudgetCallClosureRow {
    namespace: String,
    billing_scope: String,
    call_id: String,
    dispatch_group_id: String,
    actual_input_digest: String,
    state: String,
    execution_closed: i64,
    actual_cost_micros: Option<i64>,
    usage_record_id: Option<String>,
    lease_until: i64,
}

impl BudgetCallClosureRow {
    fn from_sqlite_row(row: &SqliteRow) -> Result<Self> {
        Ok(Self {
            namespace: row.try_get("namespace").map_err(internal)?,
            billing_scope: row.try_get("billing_scope").map_err(internal)?,
            call_id: row.try_get("call_id").map_err(internal)?,
            dispatch_group_id: row.try_get("dispatch_group_id").map_err(internal)?,
            actual_input_digest: row.try_get("actual_input_digest").map_err(internal)?,
            state: row.try_get("state").map_err(internal)?,
            execution_closed: row.try_get("execution_closed").map_err(internal)?,
            actual_cost_micros: row.try_get("actual_cost_micros").map_err(internal)?,
            usage_record_id: row.try_get("usage_record_id").map_err(internal)?,
            lease_until: row.try_get("lease_until").map_err(internal)?,
        })
    }

    fn is_closed(&self, now: i64) -> bool {
        let state_closed = match self.state.as_str() {
            "finalized" => {
                self.actual_cost_micros.is_some()
                    && self
                        .usage_record_id
                        .as_deref()
                        .is_some_and(|usage| !usage.is_empty())
            }
            "released" | "cancelled" => true,
            _ => false,
        };
        let live_lease = self.lease_until > now
            && (matches!(self.state.as_str(), "reserved" | "dispatched" | "uncertain")
                || (self.state == "finalized" && self.execution_closed == 0));
        state_closed && self.execution_closed == 1 && !live_lease
    }
}

/// Read-side closure for an `optimization.step` management job that persisted
/// `step_prepared` and then settled to an authentic terminal state (`failed`,
/// `cancelled`, or `blocked`) without writing `step_completed` (plan2:D-122,
/// plan2:RV-39). Any unreadable, ambiguous, forged, open, or mismatched record
/// fails closed and keeps occupying the slot.
#[allow(clippy::too_many_arguments)]
async fn settled_by_management_job(
    tx: &mut Transaction<'_, Sqlite>,
    namespace: &str,
    groups: &[GroupScope],
    group: &GroupScope,
    id: &str,
    owner: &str,
    raw: &str,
    prepared: &Value,
    redacted: bool,
    group_ledger: &Ledger,
    now: i64,
) -> Result<bool> {
    if groups.len() != 1 || group.step != 0 || group.attempt != 0 {
        return Ok(false);
    }
    let expected_record_digest = if redacted {
        if !lawfully_redacted(tx, namespace, "artifact", id, owner, prepared).await? {
            return Ok(false);
        }
        let meta = &prepared["metadata"];
        if prepared["original_kind"].as_str() != Some("artifact")
            || prepared["original_schema"].as_str() != Some("rsia.optimization.stage_fact.v2")
            || meta["artifact_id"].as_str() != Some(id)
            || meta["kind"].as_str() != Some("step_prepared")
            || meta["namespace"].as_str() != Some(namespace)
            || meta["episode_id"].as_str() != Some(group.episode_id.as_str())
            || meta["request_id"].as_str() != Some(group.request_id.as_str())
            || meta["step"].as_u64() != Some(group.step)
            || meta["attempt"].as_u64() != Some(group.attempt)
            || meta["input_digest"].as_str() != Some(group.input_digest.as_str())
        {
            return Ok(false);
        }
        let Some(original_digest) = prepared["original_digest"].as_str() else {
            return Ok(false);
        };
        if !digest(&Value::String(original_digest.to_owned())) {
            return Ok(false);
        }
        original_digest.to_owned()
    } else {
        if prepared["artifact_id"].as_str() != Some(id)
            || prepared["kind"].as_str() != Some("step_prepared")
            || prepared["namespace"].as_str() != Some(namespace)
            || prepared["episode_id"].as_str() != Some(group.episode_id.as_str())
            || prepared["request_id"].as_str() != Some(group.request_id.as_str())
            || prepared["step"].as_u64() != Some(group.step)
            || prepared["attempt"].as_u64() != Some(group.attempt)
            || prepared["input_digest"].as_str() != Some(group.input_digest.as_str())
        {
            return Ok(false);
        }
        evo_core::hash(raw.as_bytes())
    };

    // Ledger parity with the normal terminal branch plus zero live leases.
    if group_ledger.unfinished != 0
        || group_ledger.live != 0
        || !receipts_closed(tx, namespace, &group.episode_id, &group_ledger.facts).await?
    {
        return Ok(false);
    }

    let job_rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT id,owner,body FROM objects WHERE namespace=? AND kind='job' ORDER BY rowid LIMIT 10001",
    )
    .bind(namespace)
    .fetch_all(&mut **tx)
    .await
    .map_err(internal)?;
    if job_rows.len() > 10000 {
        return Ok(false);
    }

    let mut candidates = Vec::new();
    for (physical_id, physical_owner, job_raw) in job_rows {
        let Ok(producer) = evo_core::fingerprint(&(namespace, &physical_owner, &physical_id))
        else {
            return Ok(false);
        };
        let owns_producer = group.episode_id == format!("management-episode-{producer}")
            || group.request_id == format!("management-opt-{producer}");
        match crate::decode_management_job_for_recovery(&physical_id, &job_raw) {
            Err(_) => {
                if owns_producer
                    || job_raw.contains(id)
                    || job_raw.contains(&group.episode_id)
                    || job_raw.contains(&group.request_id)
                {
                    return Ok(false);
                }
            }
            Ok(None) | Ok(Some(crate::VersionedManagementJob::V1(_))) => {
                if owns_producer || job_raw.contains(id) {
                    return Ok(false);
                }
            }
            Ok(Some(crate::VersionedManagementJob::V2(job))) => {
                let owns_stage = job
                    .optimization
                    .as_ref()
                    .is_some_and(|opt| opt.stages.iter().any(|stage| stage.artifact_id == id));
                if owns_stage || owns_producer {
                    candidates.push((physical_id, physical_owner, producer, job));
                }
            }
        }
    }
    if candidates.len() != 1 {
        return Ok(false);
    }
    let (physical_id, physical_owner, producer, job) = candidates.pop().expect("checked len == 1");

    if job.id != physical_id
        || job.owner_actor != physical_owner
        || job.owner_role != evo_core::Role::Admin
        || job.operation != "optimization.step"
        || job.id
            != management_stable_id(
                "management-job",
                namespace,
                &job.owner_actor,
                &job.operation,
                &job.request_key,
            )
        || job.private_input_ref
            != management_stable_id(
                "management-input",
                namespace,
                &job.owner_actor,
                &job.operation,
                &job.request_key,
            )
        || group.episode_id != format!("management-episode-{producer}")
        || group.request_id != format!("management-opt-{producer}")
    {
        return Ok(false);
    }

    // Without `step_completed`, `Succeeded` is impossible on an authentic
    // optimization.step job; only settled Failed / Cancelled / Blocked states
    // with no pending terminal, no lease token, and cleared lease_until qualify.
    if !matches!(
        job.state,
        crate::ManagementJobState::Failed
            | crate::ManagementJobState::Cancelled
            | crate::ManagementJobState::Blocked
    ) || job.pending_terminal_state.is_some()
        || job.lease_token.is_some()
        || job.lease_until != 0
        || job.generation == 0
        || job.step.is_empty()
        || matches!(
            job.step.as_str(),
            "accepted" | "capacity_wait" | "claimed" | "before_optimization_resolve"
        )
        || job.error_code.as_deref().is_none_or(|code| code.is_empty())
    {
        return Ok(false);
    }
    if job.state == crate::ManagementJobState::Cancelled
        && (!job.cancel_requested
            || job.cancel_arrival.is_none()
            || job.error_code.as_deref() != Some("cancelled"))
    {
        return Ok(false);
    }
    let unbalanced_result = match job.result.as_ref() {
        None => None,
        Some(crate::ManagementResultV2::Optimization(
            crate::ManagementOptimizationResultV2::OptimizationLedgerUnbalanced {
                foreign_calls,
                missing_calls,
            },
        )) if job.state == crate::ManagementJobState::Blocked
            && job.step == "optimization_ledger_unbalanced" =>
        {
            Some((foreign_calls, missing_calls))
        }
        _ => return Ok(false),
    };

    let Some(progress) = job.optimization.as_ref() else {
        return Ok(false);
    };
    if progress.journal_actor.is_empty()
        || progress.journal_actor != owner
        || !digest(&Value::String(progress.private_input_digest.clone()))
    {
        return Ok(false);
    }
    let mut seen_stage_ids = HashSet::with_capacity(progress.stages.len());
    let mut dispatch_prepared_ids = HashSet::new();
    let mut matched_prepared = None;
    for stage in &progress.stages {
        if stage.generation == 0
            || stage.generation > job.generation
            || !seen_stage_ids.insert(stage.artifact_id.as_str())
        {
            return Ok(false);
        }
        if stage.kind == "dispatch_prepared" {
            dispatch_prepared_ids.insert(stage.artifact_id.as_str());
        }
        if (stage.artifact_id == id || stage.kind == "step_prepared")
            && matched_prepared.replace(stage).is_some()
        {
            return Ok(false);
        }
    }
    let Some(stage_ref) = matched_prepared else {
        return Ok(false);
    };
    if stage_ref.artifact_id != id
        || stage_ref.kind != "step_prepared"
        || stage_ref.request_id != group.request_id
        || stage_ref.input_digest != group.input_digest
        || stage_ref.record_digest != expected_record_digest
        || stage_ref.dispatch_not_performed
    {
        return Ok(false);
    }

    // Cross-table anti-forgery witnesses: job->stage edge, private input row,
    // and authenticated audit hash chain ending in `management.job.finish`.
    let has_stage_edge: i64 = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM dependencies WHERE namespace=?1 \
         AND src_kind='job' AND src_id=?2 AND dst_kind='artifact' AND dst_id=?3)",
    )
    .bind(namespace)
    .bind(&job.id)
    .bind(id)
    .fetch_one(&mut **tx)
    .await
    .map_err(internal)?;
    if has_stage_edge == 0 {
        return Ok(false);
    }
    let Some((priv_owner, priv_raw)) = sqlx::query_as::<_, (String, String)>(
        "SELECT owner,body FROM objects WHERE namespace=?1 AND kind='artifact' AND id=?2",
    )
    .bind(namespace)
    .bind(&job.private_input_ref)
    .fetch_optional(&mut **tx)
    .await
    .map_err(internal)?
    else {
        return Ok(false);
    };
    if priv_owner != job.owner_actor {
        return Ok(false);
    }
    let Ok(priv_val) = crate::lifecycle::parse_strict_json(&priv_raw) else {
        return Ok(false);
    };
    let priv_valid = if priv_val["schema_version"] == "rsia.redacted.v1" {
        lawfully_redacted(
            tx,
            namespace,
            "artifact",
            &job.private_input_ref,
            &priv_owner,
            &priv_val,
        )
        .await?
            && priv_val["original_digest"].as_str() == Some(progress.private_input_digest.as_str())
    } else {
        evo_core::hash(priv_raw.as_bytes()) == progress.private_input_digest
            && priv_val["id"].as_str() == Some(job.private_input_ref.as_str())
            && priv_val["operation"].as_str() == Some("optimization.step")
            && priv_val["payload_digest"].as_str() == Some(job.payload_digest.as_str())
    };
    if !priv_valid {
        return Ok(false);
    }
    if !management_job_finish_audited(tx, namespace, &job.id, &job.owner_actor, job.owner_role)
        .await?
    {
        return Ok(false);
    }

    // Verify all ledger rows in this dispatch group and all registered calls.
    let group_rows_raw = sqlx::query(
        "SELECT namespace,billing_scope,call_id,dispatch_group_id,actual_input_digest,\
         state,execution_closed,actual_cost_micros,usage_record_id,lease_until \
         FROM root_budget_calls WHERE namespace=?1 AND dispatch_group_id=?2",
    )
    .bind(namespace)
    .bind(&group.episode_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(internal)?;
    let mut group_rows = HashMap::with_capacity(group_rows_raw.len());
    for row in &group_rows_raw {
        let parsed = BudgetCallClosureRow::from_sqlite_row(row)?;
        if !parsed.is_closed(now) {
            return Ok(false);
        }
        group_rows.insert(
            (parsed.billing_scope.clone(), parsed.call_id.clone()),
            parsed,
        );
    }

    let mut seen_call_keys = HashSet::with_capacity(progress.calls.len());
    let mut missing_registered = Vec::new();
    for call_ref in &progress.calls {
        if call_ref.generation == 0
            || call_ref.generation > job.generation
            || !dispatch_prepared_ids.contains(call_ref.prepared_stage_id.as_str())
            || !seen_call_keys.insert((call_ref.billing_scope.clone(), call_ref.call_id.clone()))
        {
            return Ok(false);
        }
        let key = (call_ref.billing_scope.clone(), call_ref.call_id.clone());
        if let Some(existing) = group_rows.get(&key) {
            if unbalanced_result.is_none()
                && (existing.namespace != namespace
                    || existing.dispatch_group_id != group.episode_id
                    || existing.actual_input_digest != call_ref.actual_input_digest)
            {
                return Ok(false);
            }
        } else {
            let direct = sqlx::query(
                "SELECT namespace,billing_scope,call_id,dispatch_group_id,actual_input_digest,\
                 state,execution_closed,actual_cost_micros,usage_record_id,lease_until \
                 FROM root_budget_calls WHERE billing_scope=?1 AND call_id=?2",
            )
            .bind(&call_ref.billing_scope)
            .bind(&call_ref.call_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(internal)?;
            if let Some(row) = direct {
                let parsed = BudgetCallClosureRow::from_sqlite_row(&row)?;
                if !parsed.is_closed(now) || unbalanced_result.is_none() {
                    return Ok(false);
                }
            } else {
                missing_registered.push(key);
            }
        }
    }

    if let Some((_foreign_calls, missing_calls)) = unbalanced_result {
        let reported_missing: HashSet<(String, String)> = missing_calls
            .iter()
            .map(|entry| (entry.billing_scope.clone(), entry.call_id.clone()))
            .collect();
        for missing_key in &missing_registered {
            if !reported_missing.contains(missing_key) {
                return Ok(false);
            }
        }
        let mut stopped_scopes = HashSet::new();
        for entry in missing_calls {
            if stopped_scopes.insert(entry.billing_scope.as_str()) {
                let stopped: Option<i64> =
                    sqlx::query_scalar("SELECT stopped FROM root_budgets WHERE billing_scope=?1")
                        .bind(&entry.billing_scope)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(internal)?;
                if stopped != Some(1) {
                    return Ok(false);
                }
            }
        }
    } else if !missing_registered.is_empty() || group_rows.len() != seen_call_keys.len() {
        return Ok(false);
    }

    Ok(true)
}

/// A group is closed by any terminal fact once its paid execution is
/// reconciled, by a completed cleanup that cancelled it before dispatch, or by
/// an authentic terminal management job that owns its `step_prepared` claim
/// once all ledger rows and observed dispatches are closed.
/// A step run for an exploration dispatch or a consolidation claim (whose id
/// is the step's episode) also ends with that owner's terminal record: the
/// coordinator never resumes a step it settled.
async fn group_closed(
    tx: &mut Transaction<'_, Sqlite>,
    namespace: &str,
    scope: &Value,
    groups: &[GroupScope],
    group: &GroupScope,
    now: i64,
) -> Result<bool> {
    let id = optstage_prepared_id(namespace, group)?;
    let Some((owner, raw)) = sqlx::query_as::<_, (String, String)>(
        "SELECT owner,body FROM objects WHERE namespace=? AND kind='artifact' AND id=?",
    )
    .bind(namespace)
    .bind(&id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(internal)?
    else {
        return skipped_group_never_claimed(tx, namespace, scope, groups, group, &id, now).await;
    };
    let Ok(prepared) = crate::lifecycle::parse_strict_json(&raw) else {
        return Ok(false);
    };
    let redacted = prepared["schema_version"] == "rsia.redacted.v1";
    let (schema, header, persisted_scope) = if redacted {
        let metadata = &prepared["metadata"];
        (
            &prepared["original_schema"],
            metadata,
            &metadata["job_scope"],
        )
    } else {
        (
            &prepared["schema_version"],
            &prepared,
            &prepared["payload"]["job_scope"],
        )
    };
    if schema != "rsia.optimization.stage_fact.v2"
        || header["input_digest"] != group.input_digest.as_str()
        || persisted_scope != scope
    {
        return Ok(false);
    }
    let key = (
        group.episode_id.as_str(),
        group.step,
        group.attempt,
        group.request_id.as_str(),
    );
    let Some(ledger) = ledger(tx, namespace, &id, key, now).await? else {
        return Ok(false);
    };
    let terminal: i64 = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM objects WHERE namespace=? AND kind='artifact' AND (
          (json_extract(body,'$.schema_version') IN ('rsia.optimization.stage_fact.v1','rsia.optimization.stage_fact.v2') AND json_extract(body,'$.kind')='step_completed' AND json_extract(body,'$.episode_id')=?2 AND json_extract(body,'$.request_id')=?3 AND json_extract(body,'$.input_digest')=?4 AND json_extract(body,'$.step')=?5 AND json_extract(body,'$.attempt')=?6) OR
          (json_extract(body,'$.schema_version')='rsia.redacted.v1' AND json_extract(body,'$.original_schema') IN ('rsia.optimization.stage_fact.v1','rsia.optimization.stage_fact.v2') AND json_extract(body,'$.metadata.kind')='step_completed' AND json_extract(body,'$.metadata.episode_id')=?2 AND json_extract(body,'$.metadata.request_id')=?3 AND json_extract(body,'$.metadata.input_digest')=?4 AND json_extract(body,'$.metadata.step')=?5 AND json_extract(body,'$.metadata.attempt')=?6) OR
          (json_extract(body,'$.schema_version')='rsia.exploration_artifact_envelope.v1' AND json_extract(body,'$.record_kind')='exploration_dispatch_v1' AND json_extract(body,'$.payload.world_id')=?2 AND json_extract(body,'$.payload.idempotency_key')=?3 AND json_extract(body,'$.payload.state') IN ('observed','uncertain')) OR
          (json_extract(body,'$.schema_version')='rsia.monitoring.consolidation_run.v1' AND json_extract(body,'$.claim_id')=?2)))")
        .bind(namespace).bind(&group.episode_id).bind(&group.request_id).bind(&group.input_digest)
        .bind(group.step as i64).bind(group.attempt as i64)
        .fetch_one(&mut **tx).await.map_err(internal)?;
    if terminal == 0 {
        // A redacted label or an expired lease proves no cancellation.
        if redacted
            && ledger.facts.is_empty()
            && ledger.calls == 0
            && lawfully_redacted(tx, namespace, "artifact", &id, &owner, &prepared).await?
        {
            return Ok(true);
        }
        return settled_by_management_job(
            tx, namespace, groups, group, &id, &owner, &raw, &prepared, redacted, &ledger, now,
        )
        .await;
    }
    Ok(ledger.unfinished == 0
        && receipts_closed(tx, namespace, &group.episode_id, &ledger.facts).await?)
}

/// The facts recorded against one first claim and the paid calls they name.
struct Ledger {
    facts: Vec<Value>,
    calls: i64,
    unfinished: i64,
    live: i64,
}

/// Recovery facts keep the exact first claim as an edge; an episode alone
/// also holds other steps and cannot establish ownership. `None` when a
/// fact on that edge names another step.
async fn ledger(
    tx: &mut Transaction<'_, Sqlite>,
    namespace: &str,
    prepared: &str,
    (episode, step, attempt, request): (&str, u64, u64, &str),
    now: i64,
) -> Result<Option<Ledger>> {
    let rows: Vec<String> = sqlx::query_scalar(r#"SELECT f.body FROM dependencies d
        JOIN objects f ON f.namespace=d.namespace AND f.kind=d.src_kind AND f.id=d.src_id
        WHERE d.namespace=? AND d.src_kind='artifact' AND d.dst_kind='artifact' AND d.dst_id=?
          AND COALESCE(json_extract(f.body,'$.schema_version'), '') IN ('rsia.optimization.stage_fact.v1','rsia.optimization.stage_fact.v2','rsia.redacted.v1')
          AND COALESCE(json_extract(f.body,'$.kind'),json_extract(f.body,'$.metadata.kind')) IN ('dispatch_prepared','dispatch_observed','development_observed')"#)
        .bind(namespace).bind(prepared).fetch_all(&mut **tx).await.map_err(internal)?;
    let mut facts = Vec::with_capacity(rows.len());
    let mut requests = BTreeSet::from([request.to_owned()]);
    let mut calls = BTreeSet::new();
    let mut usage = BTreeSet::new();
    for raw in rows {
        let Ok(value) = crate::lifecycle::parse_strict_json(&raw) else {
            return Ok(None);
        };
        let redacted = value["schema_version"] == "rsia.redacted.v1";
        let header = if redacted { &value["metadata"] } else { &value };
        let Some(request) = header["request_id"].as_str() else {
            return Ok(None);
        };
        if header["namespace"] != namespace
            || header["episode_id"] != episode
            || header["step"] != step
            || header["attempt"] != attempt
        {
            return Ok(None);
        }
        requests.insert(request.to_owned());
        let payload = if redacted {
            &header["historical_facts"]
        } else {
            &value["payload"]
        };
        for receipt in [
            &payload["execution_receipt"],
            &payload["dispatch"]["receipt"],
        ] {
            calls.extend(receipt["call_id"].as_str().map(str::to_owned));
            usage.extend(receipt["usage_record_id"].as_str().map(str::to_owned));
        }
        for id in payload["usage_record_ids"].as_array().into_iter().flatten() {
            usage.extend(id.as_str().map(str::to_owned));
        }
        facts.push(value);
    }
    let json = |ids: &BTreeSet<String>| serde_json::to_string(ids).map_err(internal);
    let accounting = sqlx::query(r#"SELECT COUNT(*) AS calls,
            COALESCE(SUM(CASE WHEN state IN ('reserved','dispatched','uncertain') OR execution_closed=0
                OR (state='finalized' AND (actual_cost_micros IS NULL OR usage_record_id IS NULL)) THEN 1 ELSE 0 END),0) AS unfinished,
            COALESCE(SUM(CASE WHEN lease_until>?5 AND (state IN ('reserved','dispatched','uncertain')
                OR (state='finalized' AND execution_closed=0)) THEN 1 ELSE 0 END),0) AS live
            FROM root_budget_calls WHERE namespace=?1 AND (
                call_id IN (SELECT value FROM json_each(?2))
                OR COALESCE(json_extract(request_artifact_body,'$.request_id'),json_extract(request_artifact_body,'$.request.request_id'),json_extract(request_artifact_body,'$.metadata.request_id')) IN (SELECT value FROM json_each(?2))
                OR call_id IN (SELECT value FROM json_each(?3))
                OR usage_record_id IN (SELECT value FROM json_each(?4)))"#)
        .bind(namespace).bind(json(&requests)?).bind(json(&calls)?).bind(json(&usage)?).bind(now)
        .fetch_one(&mut **tx).await.map_err(internal)?;
    Ok(Some(Ledger {
        facts,
        calls: accounting.try_get("calls").map_err(internal)?,
        unfinished: accounting.try_get("unfinished").map_err(internal)?,
        live: accounting.try_get("live").map_err(internal)?,
    }))
}

/// Every external provider dispatch a group observed is finalized, charged
/// and execution-closed in the root ledger. Fixture dispatches carry no bill.
async fn receipts_closed(
    tx: &mut Transaction<'_, Sqlite>,
    namespace: &str,
    episode: &str,
    facts: &[Value],
) -> Result<bool> {
    for value in facts {
        let (header, payload) = if value["schema_version"] == "rsia.redacted.v1" {
            (&value["metadata"], &value["metadata"]["historical_facts"])
        } else {
            (value, &value["payload"])
        };
        if header["kind"] != "dispatch_observed" {
            continue;
        }
        let receipt = if payload["status"] == "completed" {
            &payload["execution_receipt"]
        } else if payload["dispatch"]["state"] == "dispatched" {
            &payload["dispatch"]["receipt"]
        } else {
            continue;
        };
        match receipt["provenance"].as_str() {
            Some("fixture") => continue,
            Some("external_provider") => {}
            _ => return Ok(false),
        }
        let (Some(call), Some(dispatch)) =
            (receipt["call_id"].as_str(), receipt["dispatch_id"].as_str())
        else {
            return Ok(false);
        };
        let closed:i64=sqlx::query_scalar("SELECT COUNT(*) FROM root_budget_calls WHERE namespace=? AND call_id=? AND dispatch_id=? AND dispatch_group_id=? AND state='finalized' AND execution_closed=1 AND actual_cost_micros IS NOT NULL AND usage_record_id=? AND provider_request_id=?")
          .bind(namespace).bind(call).bind(dispatch).bind(episode).bind(receipt["usage_record_id"].as_str()).bind(receipt["provider_request_id"].as_str()).fetch_one(&mut **tx).await.map_err(internal)?;
        if closed != 1 {
            return Ok(false);
        }
    }
    Ok(true)
}

impl Session {
    /// Existing derived proposals remain spent for their original claim.
    pub async fn capacity_proposals_for_claim(
        &mut self,
        ctx: &evo_core::Context,
        claim_id: &str,
    ) -> Result<u64> {
        let used:i64=sqlx::query_scalar("SELECT COUNT(*) FROM objects WHERE namespace=? AND kind='artifact' AND (
          (json_extract(body,'$.schema_version') IN ('rsia.monitoring.consolidation_proposal.v1','rsia.monitoring.consolidation_proposal.v2') AND json_extract(body,'$.claim_id')=?) OR
          (json_extract(body,'$.schema_version')='rsia.redacted.v1' AND json_extract(body,'$.original_schema') IN ('rsia.monitoring.consolidation_proposal.v1','rsia.monitoring.consolidation_proposal.v2') AND json_extract(body,'$.metadata.claim_id')=?))")
          .bind(ctx.namespace()).bind(claim_id).bind(claim_id).fetch_one(&mut *self.tx).await.map_err(internal)?;
        u64::try_from(used).map_err(|_| evo_core::Error::Internal)
    }

    /// Existing staging bindings remain spent for their original claim (§3.3.2:
    /// at most one staging binding per claim).
    pub async fn capacity_staging_bindings_for_claim(
        &mut self,
        ctx: &evo_core::Context,
        claim_id: &str,
    ) -> Result<u64> {
        let used: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM objects s
             WHERE s.namespace=?1 AND s.kind='artifact' AND (
               (json_extract(s.body,'$.schema_version')='rsia.monitoring.consolidation_staging.v1'
                AND json_extract(s.body,'$.proposal_id') IN (
                  SELECT p.id FROM objects p
                  WHERE p.namespace=?1 AND p.kind='artifact' AND (
                    (json_extract(p.body,'$.schema_version') IN ('rsia.monitoring.consolidation_proposal.v1','rsia.monitoring.consolidation_proposal.v2')
                     AND json_extract(p.body,'$.claim_id')=?2) OR
                    (json_extract(p.body,'$.schema_version')='rsia.redacted.v1'
                     AND json_extract(p.body,'$.original_schema') IN ('rsia.monitoring.consolidation_proposal.v1','rsia.monitoring.consolidation_proposal.v2')
                     AND json_extract(p.body,'$.metadata.claim_id')=?2)
                  )
                )) OR
               (json_extract(s.body,'$.schema_version')='rsia.redacted.v1'
                AND json_extract(s.body,'$.original_schema')='rsia.monitoring.consolidation_staging.v1'
                AND json_extract(s.body,'$.metadata.proposal_id') IN (
                  SELECT p.id FROM objects p
                  WHERE p.namespace=?1 AND p.kind='artifact' AND (
                    (json_extract(p.body,'$.schema_version') IN ('rsia.monitoring.consolidation_proposal.v1','rsia.monitoring.consolidation_proposal.v2')
                     AND json_extract(p.body,'$.claim_id')=?2) OR
                    (json_extract(p.body,'$.schema_version')='rsia.redacted.v1'
                     AND json_extract(p.body,'$.original_schema') IN ('rsia.monitoring.consolidation_proposal.v1','rsia.monitoring.consolidation_proposal.v2')
                     AND json_extract(p.body,'$.metadata.claim_id')=?2)
                  )
                ))
             )",
        )
        .bind(ctx.namespace())
        .bind(claim_id)
        .fetch_one(&mut *self.tx)
        .await
        .map_err(internal)?;
        u64::try_from(used).map_err(|_| evo_core::Error::Internal)
    }

    /// Environment reset receipts remain spent for their failed exploration node
    /// (§3.3.2: at most one reset receipt per exploration node).
    pub async fn capacity_reset_receipts_for_node(
        &mut self,
        ctx: &evo_core::Context,
        node_id: &str,
    ) -> Result<u64> {
        let used: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM objects WHERE namespace=?1 AND kind='artifact' AND (
               (json_extract(body,'$.schema_version')='rsia.exploration_reset_receipt.v1'
                AND json_extract(body,'$.failed_node_id')=?2) OR
               (json_extract(body,'$.schema_version')='rsia.redacted.v1'
                AND json_extract(body,'$.original_schema')='rsia.exploration_reset_receipt.v1'
                AND json_extract(body,'$.metadata.failed_node_id')=?2) OR
               (json_extract(body,'$.schema_version')='rsia.exploration_artifact_envelope.v1'
                AND json_extract(body,'$.record_kind')='reset_receipt_v1'
                AND json_extract(body,'$.payload.failed_node_id')=?2) OR
               (json_extract(body,'$.schema_version')='rsia.redacted.v1'
                AND json_extract(body,'$.original_schema')='rsia.exploration_artifact_envelope.v1'
                AND json_extract(body,'$.metadata.record_kind')='reset_receipt_v1'
                AND json_extract(body,'$.metadata.failed_node_id')=?2)
             )",
        )
        .bind(ctx.namespace())
        .bind(node_id)
        .fetch_one(&mut *self.tx)
        .await
        .map_err(internal)?;
        u64::try_from(used).map_err(|_| evo_core::Error::Internal)
    }

    pub async fn capacity_cycle_exists(
        &mut self,
        ctx: &evo_core::Context,
        report_id: &str,
    ) -> Result<bool> {
        let found: i64 = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM objects WHERE namespace=? AND kind='artifact' AND (
          (json_extract(body,'$.schema_version') IN ('rsia.monitoring.development_cycle.v1','rsia.monitoring.development_cycle.v2') AND json_extract(body,'$.report_fact_id')=?) OR
          (json_extract(body,'$.schema_version')='rsia.curriculum_artifact_envelope.v1' AND json_extract(body,'$.record_kind')='development_cycle_receipt_v1' AND json_extract(body,'$.payload.development_observed_fact_id')=?)))")
          .bind(ctx.namespace()).bind(report_id).bind(report_id).fetch_one(&mut *self.tx).await.map_err(internal)?;
        Ok(found != 0)
    }

    pub async fn capacity_failure_ids(
        &mut self,
        ctx: &evo_core::Context,
    ) -> Result<BTreeSet<String>> {
        let ids: Vec<String> = sqlx::query_scalar("SELECT DISTINCT json_extract(f.value,'$.record_id') FROM objects o,json_each(o.body,'$.payload.failure_records') f
          WHERE o.namespace=? AND o.kind='artifact' AND json_extract(o.body,'$.schema_version')='rsia.curriculum_artifact_envelope.v1'
          AND json_extract(o.body,'$.record_kind')='learner_state_v2' AND json_type(f.value,'$.record_id')='text'")
          .bind(ctx.namespace()).fetch_all(&mut *self.tx).await.map_err(internal)?;
        Ok(ids.into_iter().collect())
    }

    /// Index-only count of rows carrying the `rsia.redacted.v1` marker in the
    /// run, event, and skill capacity partial indexes (plan2:D-104, plan2:A1-20).
    pub async fn marked_capacity_rows(&mut self) -> Result<MarkedCapacityRows> {
        marked_rows(&mut self.tx).await
    }

    /// Aggregate counts only; this grants no cross-namespace content access.
    /// Each item reads only its own class of rows.
    pub async fn capacity_used(&mut self, item: CapacityItem) -> Result<u64> {
        use CapacityItem::*;
        if let Some(filter) = row_class(item) {
            let rows = occupants(&mut self.tx, &filter).await?;
            return Ok(distinct(
                rows.iter()
                    .map(|row| (row.namespace.as_str(), row.id.as_str())),
            ));
        }
        match item {
            ActiveLease => {
                let now = self.now()?;
                crate::count_active_leases(&mut self.tx, now).await
            }
            ConcurrentManagementDispatch => {
                let now = self.now()?;
                Ok(crate::count_management_job_capacity(&mut self.tx, now)
                    .await?
                    .concurrent_dispatches)
            }
            Run => runs(&mut self.tx).await,
            ReplayWorld => replay_worlds(&mut self.tx).await,
            Event => events(&mut self.tx).await,
            Skill => skills(&mut self.tx).await,
            ExplorationNode => exploration_nodes(&mut self.tx).await,
            DevelopmentCycle => development_cycles(&mut self.tx).await,
            FailureRecord => failure_records(&mut self.tx).await,
            ConcurrentOptimizationJob => {
                let now = self.now()?;
                active_optimization_jobs(&mut self.tx, now).await
            }
            // Prepare slots live in the Store guard; owner-scoped items are
            // admitted against their owner; the rest have no producer yet.
            _ => Ok(0),
        }
    }

    /// The producer supplies the actual missing identities, after idempotency
    /// and before its first persistent or outbound side effect.
    pub async fn admit_capacity(&mut self, intent: &[(CapacityItem, u64)]) -> Result<()> {
        for &(item, delta) in intent {
            if delta != 0 {
                let limit = match item {
                    CapacityItem::Run => self.limits().runs,
                    _ => item.limit(),
                };
                self.admit_within(item, limit, delta).await?;
            }
        }
        Ok(())
    }

    /// Admits `delta` more of `item`, whose limit only a test passes otherwise.
    /// A run or skill whose index bound fits is admitted without proving any
    /// cleanup; anything else, so every refusal, is decided on the exact count.
    /// Returns whether the bound answered.
    async fn admit_within(&mut self, item: CapacityItem, limit: u64, delta: u64) -> Result<bool> {
        let bound = match item {
            CapacityItem::Run => Some(run_bound_query()),
            CapacityItem::Skill => Some(skill_bound_query()),
            _ => None,
        };
        if let Some(query) = bound {
            let bound = count(&mut self.tx, query).await?;
            if item.admit_within(limit, bound, delta).is_ok() {
                return Ok(true);
            }
        }
        let used = self.capacity_used(item).await?;
        item.admit_within(limit, used, delta)?;
        Ok(false)
    }
}

/// Process-local prepare admission shared by every clone/service of this Store.
#[derive(Debug)]
#[must_use = "dropping the guard releases the prepare slot"]
pub struct InflightPrepareGuard {
    counter: std::sync::Arc<std::sync::atomic::AtomicU64>,
}
impl Drop for InflightPrepareGuard {
    fn drop(&mut self) {
        self.counter
            .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}
impl crate::Store {
    pub fn inflight_prepare(&self) -> u64 {
        self.inflight_prepare
            .load(std::sync::atomic::Ordering::Acquire)
    }
    pub fn begin_inflight_prepare(&self) -> Result<InflightPrepareGuard> {
        use std::sync::atomic::Ordering;
        let mut used = self.inflight_prepare();
        loop {
            CapacityItem::InflightPrepare.admit(used, 1)?;
            match self.inflight_prepare.compare_exchange_weak(
                used,
                used + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(InflightPrepareGuard {
                        counter: self.inflight_prepare.clone(),
                    });
                }
                Err(observed) => used = observed,
            }
        }
    }
}

#[cfg(test)]
#[path = "capacity_tests.rs"]
mod tests;

#[cfg(test)]
mod slot_release_tests {
    use super::*;
    use crate::budget::RootBudgetAuthorization;
    use crate::{
        MANAGEMENT_JOB_V2_SCHEMA, ManagementCancelArrival, ManagementForeignLedgerCall,
        ManagementJobState, ManagementJobV2, ManagementLedgerAmount, ManagementMissingLedgerCall,
        ManagementOptimizationCallProducer, ManagementOptimizationCallRef,
        ManagementOptimizationProgressV2, ManagementOptimizationResultV2,
        ManagementOptimizationStageRef, ManagementPendingTerminalState, ManagementResultV2, Store,
    };
    use evo_core::capacity::CapacityItem;
    use evo_core::{Context, Role, fingerprint, hash};
    use serde_json::json;

    const NS: &str = "opt-slot-ns";
    const ADMIN: &str = "admin";
    const WORKER: &str = "rsia-engine-worker";
    const SCOPE: &str = "slot-billing-scope";
    const ROOT_BUDGET_ID: &str = "slot-root-budget";

    fn admin_ctx() -> Context {
        Context::new(NS, ADMIN, Role::Admin).unwrap()
    }

    fn worker_ctx() -> Context {
        Context::new(NS, WORKER, Role::Worker).unwrap()
    }

    async fn open_store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("slot.sqlite3")).await.unwrap();
        store
            .authorize_root_budget(
                &admin_ctx(),
                &RootBudgetAuthorization {
                    root_budget_id: ROOT_BUDGET_ID.into(),
                    billing_scope: SCOPE.into(),
                    allowed_namespaces: vec![NS.into()],
                    currency: "USD".into(),
                    pricing_version: "price-v1".into(),
                    payment_subject: "slot-fixture".into(),
                    authorization_receipt_digest: hash(b"slot-receipt"),
                    per_call_cap_micros: 100,
                    total_limit_micros: 1_000,
                    created_at: 1,
                },
            )
            .await
            .unwrap();
        (dir, store)
    }

    struct SeededMgmtOpt {
        job_id: String,
        episode_id: String,
        job: ManagementJobV2,
    }

    #[derive(Clone, Copy)]
    struct CallSeed<'a> {
        state: &'a str,
        execution_closed: i64,
        actual_cost_micros: Option<i64>,
        usage_record_id: Option<&'a str>,
        provider_request_id: Option<&'a str>,
        dispatch_id: Option<&'a str>,
        lease_until: i64,
    }

    #[allow(clippy::too_many_arguments)]
    async fn seed_mgmt_opt(
        store: &Store,
        request_key: &str,
        with_dispatch_prepared: bool,
        call_seed: Option<CallSeed<'_>>,
        dispatch_observed: Option<Value>,
        final_state: ManagementJobState,
        step: &str,
        error_code: Option<&str>,
        cancel_requested: bool,
        cancel_arrival: Option<ManagementCancelArrival>,
        pending_terminal: Option<ManagementPendingTerminalState>,
        lease_token: Option<&str>,
        lease_until: i64,
        result: Option<ManagementResultV2>,
        audit_finish: bool,
    ) -> SeededMgmtOpt {
        let admin = admin_ctx();
        let worker = worker_ctx();
        let job_id = management_stable_id(
            "management-job",
            NS,
            ADMIN,
            "optimization.step",
            request_key,
        );
        let private_input_id = management_stable_id(
            "management-input",
            NS,
            ADMIN,
            "optimization.step",
            request_key,
        );
        let payload_digest = hash(format!("payload:{request_key}").as_bytes());
        let producer = fingerprint(&(NS, ADMIN, &job_id)).unwrap();
        let episode_id = format!("management-episode-{producer}");
        let request_id = format!("management-opt-{producer}");
        let input_digest = hash(format!("input:{request_key}").as_bytes());

        let group_json = json!({
            "group_id": "single",
            "episode_id": episode_id,
            "request_id": request_id,
            "step": 0_u64,
            "attempt": 0_u64,
            "input_digest": input_digest,
        });
        let job_scope = json!({
            "job_id": format!("optjob-{}", fingerprint(&("rsia.optimization.job.v2", NS, &job_id, &group_json)).unwrap()),
            "groups": [group_json],
        });
        let step_prepared_id = optstage_prepared_id(
            NS,
            &GroupScope {
                episode_id: episode_id.clone(),
                request_id: request_id.clone(),
                step: 0,
                attempt: 0,
                input_digest: input_digest.clone(),
            },
        )
        .unwrap();
        let step_prepared_body = json!({
            "schema_version": "rsia.optimization.stage_fact.v2",
            "artifact_id": step_prepared_id,
            "namespace": NS,
            "episode_id": episode_id,
            "step": 0_u64,
            "attempt": 0_u64,
            "stage": "merge",
            "kind": "step_prepared",
            "request_id": request_id,
            "input_digest": input_digest,
            "output_digest": null,
            "dependencies": [],
            "payload": {
                "job_scope": job_scope,
            },
        });
        let step_prepared_raw = serde_json::to_string(&step_prepared_body).unwrap();
        let step_prepared_digest = hash(step_prepared_raw.as_bytes());

        let private_body = json!({
            "id": private_input_id,
            "schema_version": "rsia.management_private_input.v2",
            "operation": "optimization.step",
            "payload_digest": payload_digest,
            "payload": {},
        });
        let private_raw = serde_json::to_string(&private_body).unwrap();
        let private_input_digest = hash(private_raw.as_bytes());

        let call_id = format!("call-{request_key}");
        let call_input_digest = hash(format!("call-input:{request_key}").as_bytes());
        let dispatch_prepared_id = format!(
            "optstage-{}",
            fingerprint(&(
                "rsia.optimization.stage_fact.v1",
                NS,
                &episode_id,
                0_u64,
                0_u64,
                "reflect_failure",
                "dispatch_prepared",
                &call_id,
            ))
            .unwrap()
        );

        let mut stages = vec![ManagementOptimizationStageRef {
            artifact_id: step_prepared_id.clone(),
            kind: "step_prepared".into(),
            request_id: request_id.clone(),
            record_digest: step_prepared_digest.clone(),
            dispatch_not_performed: false,
            input_digest: input_digest.clone(),
            generation: 1,
        }];
        let mut calls = Vec::new();

        let mut session = store.session().await.unwrap();
        session
            .put(&admin, "artifact", &private_input_id, ADMIN, &private_body)
            .await
            .unwrap();
        session
            .put(
                &worker,
                "artifact",
                &step_prepared_id,
                WORKER,
                &step_prepared_body,
            )
            .await
            .unwrap();
        session
            .put_edge(&admin, "job", &job_id, "artifact", &step_prepared_id)
            .await
            .unwrap();
        session
            .audit(&admin, "management.job.claim", &job_id)
            .await
            .unwrap();
        session
            .audit(&admin, "management.optimization.stage", &job_id)
            .await
            .unwrap();

        if with_dispatch_prepared {
            let dp_body = json!({
                "schema_version": "rsia.optimization.stage_fact.v1",
                "artifact_id": dispatch_prepared_id,
                "namespace": NS,
                "episode_id": episode_id,
                "step": 0_u64,
                "attempt": 0_u64,
                "stage": "reflect_failure",
                "kind": "dispatch_prepared",
                "request_id": call_id,
                "input_digest": call_input_digest,
                "output_digest": null,
                "dependencies": [{"kind": "artifact", "id": step_prepared_id}],
                "payload": {},
            });
            let dp_raw = serde_json::to_string(&dp_body).unwrap();
            session
                .put(&worker, "artifact", &dispatch_prepared_id, WORKER, &dp_body)
                .await
                .unwrap();
            session
                .put_edge(
                    &worker,
                    "artifact",
                    &dispatch_prepared_id,
                    "artifact",
                    &step_prepared_id,
                )
                .await
                .unwrap();
            stages.push(ManagementOptimizationStageRef {
                artifact_id: dispatch_prepared_id.clone(),
                kind: "dispatch_prepared".into(),
                request_id: call_id.clone(),
                record_digest: hash(dp_raw.as_bytes()),
                dispatch_not_performed: false,
                input_digest: call_input_digest.clone(),
                generation: 1,
            });
            calls.push(ManagementOptimizationCallRef {
                producer_actor: WORKER.into(),
                budget_ref_digest: hash(b"budget-ref"),
                producer: ManagementOptimizationCallProducer::Model,
                prepared_stage_id: dispatch_prepared_id.clone(),
                generation: 1,
                billing_scope: SCOPE.into(),
                root_budget_id: ROOT_BUDGET_ID.into(),
                call_id: call_id.clone(),
                actual_input_digest: call_input_digest.clone(),
                request_schema: "rsia.bound_model_request.v1".into(),
                request_digest: hash(b"req-body"),
                lease_token: hash(b"call-lease"),
                lease_epoch: 1,
            });
        }

        if let Some(observed_payload) = dispatch_observed {
            let obs_id = format!(
                "optstage-{}",
                fingerprint(&(
                    "rsia.optimization.stage_fact.v1",
                    NS,
                    &episode_id,
                    0_u64,
                    0_u64,
                    "reflect_failure",
                    "dispatch_observed",
                    &call_id,
                ))
                .unwrap()
            );
            let obs_body = json!({
                "schema_version": "rsia.optimization.stage_fact.v1",
                "artifact_id": obs_id,
                "namespace": NS,
                "episode_id": episode_id,
                "step": 0_u64,
                "attempt": 0_u64,
                "stage": "reflect_failure",
                "kind": "dispatch_observed",
                "request_id": call_id,
                "input_digest": call_input_digest,
                "output_digest": null,
                "dependencies": [{"kind": "artifact", "id": step_prepared_id}],
                "payload": observed_payload,
            });
            session
                .put(&worker, "artifact", &obs_id, WORKER, &obs_body)
                .await
                .unwrap();
            session
                .put_edge(&worker, "artifact", &obs_id, "artifact", &step_prepared_id)
                .await
                .unwrap();
        }

        if let Some(call) = call_seed {
            sqlx::query(
                "INSERT OR IGNORE INTO root_budget_dispatch_groups(billing_scope,dispatch_group_id,owner_namespace,created_at) \
                 VALUES(?1,?2,?3,1)",
            )
            .bind(SCOPE)
            .bind(&episode_id)
            .bind(NS)
            .execute(&mut *session.tx)
            .await
            .unwrap();
            let req_body = json!({"request_id": call_id}).to_string();
            let req_digest = hash(req_body.as_bytes());
            let (closed_at, close_reason) =
                if call.execution_closed == 1 && call.dispatch_id.is_some() {
                    (Some(50_i64), Some("reconciled"))
                } else {
                    (None, None)
                };
            sqlx::query(
                "INSERT INTO root_budget_calls(\
                 billing_scope,call_id,dispatch_group_id,namespace,stage,actual_input_digest,\
                 request_artifact_schema,request_artifact_digest,request_artifact_body,\
                 reserved_micros,state,lease_token,lease_epoch,lease_until,\
                 dispatch_id,provider_request_id,usage_record_id,actual_cost_micros,\
                 execution_closed,execution_closed_at,execution_close_reason,created_at)\
                 VALUES(?1,?2,?3,?4,'reflection',?5,'rsia.bound_model_request.v1',?6,?7,\
                        10,?8,?9,1,?10,?11,?12,?13,?14,?15,?16,?17,1)",
            )
            .bind(SCOPE)
            .bind(&call_id)
            .bind(&episode_id)
            .bind(NS)
            .bind(&call_input_digest)
            .bind(&req_digest)
            .bind(&req_body)
            .bind(call.state)
            .bind(hash(b"call-lease"))
            .bind(call.lease_until)
            .bind(call.dispatch_id)
            .bind(call.provider_request_id)
            .bind(call.usage_record_id)
            .bind(call.actual_cost_micros)
            .bind(call.execution_closed)
            .bind(closed_at)
            .bind(close_reason)
            .execute(&mut *session.tx)
            .await
            .unwrap();
        }

        let job = ManagementJobV2 {
            id: job_id.clone(),
            schema_version: MANAGEMENT_JOB_V2_SCHEMA.into(),
            operation: "optimization.step".into(),
            request_key: request_key.into(),
            payload_digest: payload_digest.clone(),
            owner_actor: ADMIN.into(),
            owner_role: Role::Admin,
            state: final_state,
            step: step.into(),
            private_input_ref: private_input_id.clone(),
            result,
            error_code: error_code.map(str::to_owned),
            cancel_requested,
            lease_token: lease_token.map(str::to_owned),
            lease_until,
            generation: 1,
            diagnostics: vec![],
            created_at: 10,
            finished_at: matches!(
                final_state,
                ManagementJobState::Succeeded
                    | ManagementJobState::Failed
                    | ManagementJobState::Cancelled
                    | ManagementJobState::Blocked
            )
            .then_some(50),
            cancel_arrival,
            pending_terminal_state: pending_terminal,
            optimization: Some(ManagementOptimizationProgressV2 {
                private_input_digest: private_input_digest.clone(),
                journal_actor: WORKER.into(),
                stages,
                calls,
            }),
            backup: None,
            routing_policy_digest: None,
            routing_model_digest: None,
            development_control_id: None,
        };
        session
            .put(&admin, "job", &job_id, ADMIN, &job)
            .await
            .unwrap();
        if audit_finish {
            session
                .audit(&admin, "management.job.finish", &job_id)
                .await
                .unwrap();
        }
        session.commit().await.unwrap();

        SeededMgmtOpt {
            job_id,
            episode_id,
            job,
        }
    }

    async fn opt_used(store: &Store) -> u64 {
        let mut s = store.session().await.unwrap();
        let used = s
            .capacity_used(CapacityItem::ConcurrentOptimizationJob)
            .await
            .unwrap();
        s.commit().await.unwrap();
        used
    }

    #[tokio::test]
    async fn allow_forced_kill_reconciled_releases_slot() {
        let (_dir, store) = open_store().await;
        seed_mgmt_opt(
            &store,
            "forced-kill-reconciled",
            true,
            Some(CallSeed {
                state: "finalized",
                execution_closed: 1,
                actual_cost_micros: Some(1),
                usage_record_id: Some("usage-reconciled-1"),
                provider_request_id: Some("prov-req-1"),
                dispatch_id: Some("disp-1"),
                lease_until: 50,
            }),
            None,
            ManagementJobState::Failed,
            "worker_exited_before_commit",
            Some("management_worker_exited"),
            false,
            None,
            None,
            None,
            0,
            None,
            true,
        )
        .await;
        assert_eq!(opt_used(&store).await, 0);
    }

    #[tokio::test]
    async fn allow_never_dispatched_settled_job_releases_slot() {
        let (_dir, store) = open_store().await;
        seed_mgmt_opt(
            &store,
            "never-dispatched",
            false,
            None,
            None,
            ManagementJobState::Failed,
            "worker_exited_before_commit",
            Some("management_worker_exited"),
            false,
            None,
            None,
            None,
            0,
            None,
            true,
        )
        .await;
        assert_eq!(opt_used(&store).await, 0);
    }

    #[tokio::test]
    async fn allow_cancelled_after_side_effect_settled_releases_slot() {
        let (_dir, store) = open_store().await;
        let call_id = "call-cancelled-after-se";
        let observed = json!({
            "status": "completed",
            "execution_receipt": {
                "provenance": "external_provider",
                "call_id": call_id,
                "dispatch_id": "disp-cancel-1",
                "usage_record_id": "usage-cancel-1",
                "provider_request_id": "prov-cancel-1",
            },
        });
        seed_mgmt_opt(
            &store,
            "cancelled-after-se",
            true,
            Some(CallSeed {
                state: "finalized",
                execution_closed: 1,
                actual_cost_micros: Some(7),
                usage_record_id: Some("usage-cancel-1"),
                provider_request_id: Some("prov-cancel-1"),
                dispatch_id: Some("disp-cancel-1"),
                lease_until: 50,
            }),
            Some(observed),
            ManagementJobState::Cancelled,
            "cancelled",
            Some("cancelled"),
            true,
            Some(ManagementCancelArrival::AfterSideEffect),
            None,
            None,
            0,
            None,
            true,
        )
        .await;
        assert_eq!(opt_used(&store).await, 0);
    }

    #[tokio::test]
    async fn allow_blocked_with_all_ledger_rows_closed_releases_slot() {
        // Case A: blocked partial commit with closed finalized call.
        let (_dir1, store1) = open_store().await;
        seed_mgmt_opt(
            &store1,
            "blocked-partial",
            true,
            Some(CallSeed {
                state: "finalized",
                execution_closed: 1,
                actual_cost_micros: Some(5),
                usage_record_id: Some("usage-blocked-1"),
                provider_request_id: Some("prov-blocked-1"),
                dispatch_id: Some("disp-blocked-1"),
                lease_until: 50,
            }),
            None,
            ManagementJobState::Blocked,
            "optimization_partial_commit",
            Some("blocked_partial_commit"),
            false,
            None,
            None,
            None,
            0,
            None,
            true,
        )
        .await;
        assert_eq!(opt_used(&store1).await, 0);

        // Case B: blocked optimization_ledger_unbalanced with closed foreign row
        // and stopped root budget for a missing registered call.
        let (_dir2, store2) = open_store().await;
        let seeded = seed_mgmt_opt(
            &store2,
            "blocked-unbalanced",
            true,
            None,
            None,
            ManagementJobState::Blocked,
            "optimization_ledger_unbalanced",
            Some("optimization_ledger_missing"),
            false,
            None,
            None,
            None,
            0,
            Some(ManagementResultV2::Optimization(
                ManagementOptimizationResultV2::OptimizationLedgerUnbalanced {
                    foreign_calls: vec![ManagementForeignLedgerCall {
                        billing_scope: SCOPE.into(),
                        call_id: "foreign-call-closed".into(),
                        state: crate::budget::BudgetCallState::Released,
                        reserved_micros: 10,
                        actual_cost_micros: None,
                        mismatch: None,
                    }],
                    missing_calls: vec![ManagementMissingLedgerCall {
                        billing_scope: SCOPE.into(),
                        call_id: "call-blocked-unbalanced".into(),
                        root_budget_id: ROOT_BUDGET_ID.into(),
                        request_digest: hash(b"req-body"),
                        producer: ManagementOptimizationCallProducer::Model,
                        amount: ManagementLedgerAmount::Unknown,
                        last_event: None,
                        mismatch: None,
                    }],
                },
            )),
            true,
        )
        .await;
        // Insert a closed foreign row in the same dispatch group.
        let mut s = store2.session().await.unwrap();
        sqlx::query(
            "INSERT OR IGNORE INTO root_budget_dispatch_groups(billing_scope,dispatch_group_id,owner_namespace,created_at) VALUES(?1,?2,?3,1)",
        )
        .bind(SCOPE)
        .bind(&seeded.episode_id)
        .bind(NS)
        .execute(&mut *s.tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO root_budget_calls(\
             billing_scope,call_id,dispatch_group_id,namespace,stage,actual_input_digest,\
             reserved_micros,state,lease_token,lease_epoch,lease_until,execution_closed,created_at)\
             VALUES(?1,'foreign-call-closed',?2,?3,'reflection',?4,10,'released',?5,1,0,1,1)",
        )
        .bind(SCOPE)
        .bind(&seeded.episode_id)
        .bind(NS)
        .bind(hash(b"foreign"))
        .bind(hash(b"foreign-lease"))
        .execute(&mut *s.tx)
        .await
        .unwrap();
        s.commit().await.unwrap();
        // Before stopping the root budget for the missing call, slot stays occupied.
        assert_eq!(opt_used(&store2).await, 1);
        // Once the root budget is stopped (as `close_unbalanced_optimization` does), slot releases.
        store2
            .stop_root_budget(&admin_ctx(), SCOPE, "optimization_ledger_missing", 60)
            .await
            .unwrap();
        assert_eq!(opt_used(&store2).await, 0);
    }

    #[tokio::test]
    async fn allow_skipped_invalid_input_group_in_multigroup_job_releases_when_sibling_completes() {
        let (_dir, store) = open_store().await;
        let worker = worker_ctx();
        let group_a = GroupScope {
            episode_id: "ep-group-a".into(),
            request_id: "req-group-a".into(),
            step: 0,
            attempt: 0,
            input_digest: hash(b"group-a-in"),
        };
        let group_b = GroupScope {
            episode_id: "ep-group-b".into(),
            request_id: "req-group-b".into(),
            step: 0,
            attempt: 0,
            input_digest: hash(b"group-b-in"),
        };
        let id_a = optstage_prepared_id(NS, &group_a).unwrap();
        let id_b = optstage_prepared_id(NS, &group_b).unwrap();
        let job_scope = json!({
            "job_id": format!("optjob-{}", hash(b"multigroup-skip")),
            "groups": [
                {"episode_id": group_a.episode_id, "request_id": group_a.request_id, "step": 0, "attempt": 0, "input_digest": group_a.input_digest},
                {"episode_id": group_b.episode_id, "request_id": group_b.request_id, "step": 0, "attempt": 0, "input_digest": group_b.input_digest},
            ]
        });
        let prepared_a = json!({
            "schema_version": "rsia.optimization.stage_fact.v2",
            "artifact_id": id_a,
            "namespace": NS,
            "episode_id": group_a.episode_id,
            "step": 0,
            "attempt": 0,
            "stage": "merge",
            "kind": "step_prepared",
            "request_id": group_a.request_id,
            "input_digest": group_a.input_digest,
            "output_digest": null,
            "dependencies": [],
            "payload": {"job_scope": job_scope},
        });
        let mut s = store.session().await.unwrap();
        s.put(&worker, "artifact", &id_a, WORKER, &prepared_a)
            .await
            .unwrap();
        s.commit().await.unwrap();

        // While claimed sibling Group A has not completed, the job still occupies the slot.
        assert_eq!(opt_used(&store).await, 1);

        // Once Group A writes step_completed, skipped Group B (never persisted, zero
        // edges/facts/calls/job refs) must not lock the slot forever.
        let completed_a_id = format!("optstage-{}", hash(b"completed-a"));
        let completed_a = json!({
            "schema_version": "rsia.optimization.stage_fact.v1",
            "artifact_id": completed_a_id,
            "namespace": NS,
            "episode_id": group_a.episode_id,
            "step": 0,
            "attempt": 0,
            "stage": "merge",
            "kind": "step_completed",
            "request_id": group_a.request_id,
            "input_digest": group_a.input_digest,
            "output_digest": null,
            "dependencies": [],
            "payload": {"status": "completed"},
        });
        let mut s = store.session().await.unwrap();
        s.put(&worker, "artifact", &completed_a_id, WORKER, &completed_a)
            .await
            .unwrap();
        s.commit().await.unwrap();
        assert_eq!(opt_used(&store).await, 0);

        // Safety check: if missing Group B left a budget call or dependency edge
        // (i.e. a deleted claim rather than a skipped group), it must keep occupying!
        let mut s = store.session().await.unwrap();
        s.put_edge(&worker, "artifact", "orphan-src", "artifact", &id_b)
            .await
            .unwrap();
        s.commit().await.unwrap();
        assert_eq!(opt_used(&store).await, 1);

        // Remove the edge, add an orphaned budget call for Group B -> still occupies.
        let mut s = store.session().await.unwrap();
        sqlx::query("DELETE FROM dependencies WHERE namespace=?1 AND dst_id=?2")
            .bind(NS)
            .bind(&id_b)
            .execute(&mut *s.tx)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO root_budget_dispatch_groups(billing_scope,dispatch_group_id,owner_namespace,created_at) VALUES(?1,?2,?3,1)",
        )
        .bind(SCOPE)
        .bind(&group_b.episode_id)
        .bind(NS)
        .execute(&mut *s.tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO root_budget_calls(\
             billing_scope,call_id,dispatch_group_id,namespace,stage,actual_input_digest,\
             reserved_micros,state,lease_token,lease_epoch,lease_until,execution_closed,created_at)\
             VALUES(?1,'orphan-call-b',?2,?3,'reflection',?4,10,'finalized',?5,1,0,1,1)",
        )
        .bind(SCOPE)
        .bind(&group_b.episode_id)
        .bind(NS)
        .bind(hash(b"b"))
        .bind(hash(b"b-lease"))
        .execute(&mut *s.tx)
        .await
        .unwrap();
        s.commit().await.unwrap();
        assert_eq!(opt_used(&store).await, 1);
    }

    #[tokio::test]
    async fn refuse_empty_groups_scope_keeps_occupying() {
        let (_dir, store) = open_store().await;
        let worker = worker_ctx();
        let bad_id = format!("optstage-{}", hash(b"empty-groups"));
        let bad_body = json!({
            "schema_version": "rsia.optimization.stage_fact.v2",
            "artifact_id": bad_id,
            "namespace": NS,
            "episode_id": "ep-empty",
            "step": 0,
            "attempt": 0,
            "stage": "merge",
            "kind": "step_prepared",
            "request_id": "req-empty",
            "input_digest": hash(b"empty"),
            "output_digest": null,
            "dependencies": [],
            "payload": {
                "job_scope": {
                    "job_id": format!("optjob-{}", hash(b"empty")),
                    "groups": [],
                }
            },
        });
        let mut s = store.session().await.unwrap();
        s.put(&worker, "artifact", &bad_id, WORKER, &bad_body)
            .await
            .unwrap();
        s.commit().await.unwrap();
        assert_eq!(opt_used(&store).await, 1);
    }

    #[tokio::test]
    async fn refuse_job_still_draining_pending_terminal_or_lease_token() {
        // 1. Still draining (even with closed ledger).
        let (_d1, s1) = open_store().await;
        seed_mgmt_opt(
            &s1,
            "still-draining",
            false,
            None,
            None,
            ManagementJobState::Draining,
            "draining",
            Some("management_worker_exited"),
            false,
            None,
            Some(ManagementPendingTerminalState::Failed),
            None,
            0,
            None,
            false,
        )
        .await;
        assert_eq!(opt_used(&s1).await, 1);

        // 2. Terminal state still carrying a lease_token.
        let (_d2, s2) = open_store().await;
        seed_mgmt_opt(
            &s2,
            "still-has-lease-token",
            false,
            None,
            None,
            ManagementJobState::Failed,
            "worker_exited_before_commit",
            Some("management_worker_exited"),
            false,
            None,
            None,
            Some(&hash(b"live-token")),
            0,
            None,
            true,
        )
        .await;
        assert_eq!(opt_used(&s2).await, 1);

        // 3. Terminal state with non-zero lease_until.
        let (_d3, s3) = open_store().await;
        seed_mgmt_opt(
            &s3,
            "nonzero-lease-until",
            false,
            None,
            None,
            ManagementJobState::Failed,
            "worker_exited_before_commit",
            Some("management_worker_exited"),
            false,
            None,
            None,
            None,
            50,
            None,
            true,
        )
        .await;
        assert_eq!(opt_used(&s3).await, 1);
    }

    #[tokio::test]
    async fn refuse_open_ledger_row() {
        for open_state in ["reserved", "dispatched", "uncertain"] {
            let (_dir, store) = open_store().await;
            let dispatch_id = (open_state != "reserved").then_some("disp-open-1");
            let exec_closed = i64::from(open_state != "dispatched");
            seed_mgmt_opt(
                &store,
                &format!("open-{open_state}"),
                true,
                Some(CallSeed {
                    state: open_state,
                    execution_closed: exec_closed,
                    actual_cost_micros: None,
                    usage_record_id: None,
                    provider_request_id: None,
                    dispatch_id,
                    lease_until: 50,
                }),
                None,
                ManagementJobState::Failed,
                "worker_exited_before_commit",
                Some("management_worker_exited"),
                false,
                None,
                None,
                None,
                0,
                None,
                true,
            )
            .await;
            assert_eq!(
                opt_used(&store).await,
                1,
                "open ledger state {open_state} must still occupy"
            );
        }
    }

    #[tokio::test]
    async fn refuse_execution_not_closed_or_missing_cost_or_usage() {
        let cases = [
            ("exec-not-closed", 0_i64, Some(1_i64), Some("usage-1")),
            ("missing-cost", 1_i64, None, Some("usage-1")),
            ("missing-usage", 1_i64, Some(1_i64), None),
        ];
        for (label, exec_closed, cost, usage) in cases {
            let (_dir, store) = open_store().await;
            seed_mgmt_opt(
                &store,
                label,
                true,
                Some(CallSeed {
                    state: "finalized",
                    execution_closed: exec_closed,
                    actual_cost_micros: cost,
                    usage_record_id: usage,
                    provider_request_id: Some("prov-1"),
                    dispatch_id: Some("disp-1"),
                    lease_until: 50,
                }),
                None,
                ManagementJobState::Failed,
                "worker_exited_before_commit",
                Some("management_worker_exited"),
                false,
                None,
                None,
                None,
                0,
                None,
                true,
            )
            .await;
            assert_eq!(opt_used(&store).await, 1, "{label} must still occupy");
        }
    }

    #[tokio::test]
    async fn refuse_observed_dispatch_mismatch_with_ledger() {
        // 1. Observed external dispatch receipt has mismatched usage_record_id.
        let (_d1, s1) = open_store().await;
        seed_mgmt_opt(
            &s1,
            "mismatch-usage",
            true,
            Some(CallSeed {
                state: "finalized",
                execution_closed: 1,
                actual_cost_micros: Some(5),
                usage_record_id: Some("usage-actual"),
                provider_request_id: Some("prov-actual"),
                dispatch_id: Some("disp-actual"),
                lease_until: 50,
            }),
            Some(json!({
                "status": "completed",
                "execution_receipt": {
                    "provenance": "external_provider",
                    "call_id": "call-mismatch-usage",
                    "dispatch_id": "disp-actual",
                    "usage_record_id": "usage-other",
                    "provider_request_id": "prov-actual",
                },
            })),
            ManagementJobState::Failed,
            "worker_exited_before_commit",
            Some("management_worker_exited"),
            false,
            None,
            None,
            None,
            0,
            None,
            true,
        )
        .await;
        assert_eq!(opt_used(&s1).await, 1);

        // 2. Registered call in job.optimization.calls has no row in root_budget_calls.
        let (_d2, s2) = open_store().await;
        seed_mgmt_opt(
            &s2,
            "missing-registered-call",
            true,
            None,
            None,
            ManagementJobState::Failed,
            "worker_exited_before_commit",
            Some("management_worker_exited"),
            false,
            None,
            None,
            None,
            0,
            None,
            true,
        )
        .await;
        assert_eq!(opt_used(&s2).await, 1);
    }

    #[tokio::test]
    async fn refuse_missing_or_ambiguous_owner_or_digest_mismatch() {
        // 1. Missing owner job (job row deleted).
        let (_d1, s1) = open_store().await;
        let seeded1 = seed_mgmt_opt(
            &s1,
            "missing-owner",
            false,
            None,
            None,
            ManagementJobState::Failed,
            "worker_exited_before_commit",
            Some("management_worker_exited"),
            false,
            None,
            None,
            None,
            0,
            None,
            true,
        )
        .await;
        assert_eq!(opt_used(&s1).await, 0);
        let mut s = s1.session().await.unwrap();
        sqlx::query("DELETE FROM objects WHERE namespace=?1 AND kind='job' AND id=?2")
            .bind(NS)
            .bind(&seeded1.job_id)
            .execute(&mut *s.tx)
            .await
            .unwrap();
        s.commit().await.unwrap();
        assert_eq!(opt_used(&s1).await, 1);

        // 2. Ambiguous owner (a second management job also references the same step_prepared id).
        let (_d2, s2) = open_store().await;
        let seeded2 = seed_mgmt_opt(
            &s2,
            "ambiguous-owner-1",
            false,
            None,
            None,
            ManagementJobState::Failed,
            "worker_exited_before_commit",
            Some("management_worker_exited"),
            false,
            None,
            None,
            None,
            0,
            None,
            true,
        )
        .await;
        let second_id = management_stable_id(
            "management-job",
            NS,
            ADMIN,
            "optimization.step",
            "ambiguous-owner-2",
        );
        let second_priv = management_stable_id(
            "management-input",
            NS,
            ADMIN,
            "optimization.step",
            "ambiguous-owner-2",
        );
        let mut second_job = seeded2.job.clone();
        second_job.id = second_id.clone();
        second_job.request_key = "ambiguous-owner-2".into();
        second_job.private_input_ref = second_priv;
        let mut s = s2.session().await.unwrap();
        s.put(&admin_ctx(), "job", &second_id, ADMIN, &second_job)
            .await
            .unwrap();
        s.commit().await.unwrap();
        assert_eq!(opt_used(&s2).await, 1);

        // 3. Record digest mismatch on stage_ref.
        let (_d3, s3) = open_store().await;
        let mut seeded3 = seed_mgmt_opt(
            &s3,
            "bad-record-digest",
            false,
            None,
            None,
            ManagementJobState::Failed,
            "worker_exited_before_commit",
            Some("management_worker_exited"),
            false,
            None,
            None,
            None,
            0,
            None,
            true,
        )
        .await;
        seeded3.job.optimization.as_mut().unwrap().stages[0].record_digest = hash(b"wrong-record");
        let mut s = s3.session().await.unwrap();
        s.put(&admin_ctx(), "job", &seeded3.job_id, ADMIN, &seeded3.job)
            .await
            .unwrap();
        s.commit().await.unwrap();
        assert_eq!(opt_used(&s3).await, 1);

        // 4. Input digest mismatch on stage_ref.
        let (_d4, s4) = open_store().await;
        let mut seeded4 = seed_mgmt_opt(
            &s4,
            "bad-input-digest",
            false,
            None,
            None,
            ManagementJobState::Failed,
            "worker_exited_before_commit",
            Some("management_worker_exited"),
            false,
            None,
            None,
            None,
            0,
            None,
            true,
        )
        .await;
        seeded4.job.optimization.as_mut().unwrap().stages[0].input_digest = hash(b"wrong-input");
        let mut s = s4.session().await.unwrap();
        s.put(&admin_ctx(), "job", &seeded4.job_id, ADMIN, &seeded4.job)
            .await
            .unwrap();
        s.commit().await.unwrap();
        assert_eq!(opt_used(&s4).await, 1);
    }

    #[tokio::test]
    async fn refuse_forged_terminal_state() {
        // 1. Forged Failed state written without `management.job.finish` in audit chain.
        let (_d1, s1) = open_store().await;
        seed_mgmt_opt(
            &s1,
            "forged-no-finish-audit",
            false,
            None,
            None,
            ManagementJobState::Failed,
            "worker_exited_before_commit",
            Some("management_worker_exited"),
            false,
            None,
            None,
            None,
            0,
            None,
            false,
        )
        .await;
        assert_eq!(opt_used(&s1).await, 1);

        // 2. Forged Succeeded state without `step_completed` artifact (even with finish audit).
        let (_d2, s2) = open_store().await;
        seed_mgmt_opt(
            &s2,
            "forged-succeeded-no-completed",
            false,
            None,
            None,
            ManagementJobState::Succeeded,
            "optimization_completed",
            None,
            false,
            None,
            None,
            None,
            0,
            None,
            true,
        )
        .await;
        assert_eq!(opt_used(&s2).await, 1);

        // 3. Tampered audit hash chain fails closed (returns 1, never Err).
        let (_d3, s3) = open_store().await;
        seed_mgmt_opt(
            &s3,
            "tampered-audit-chain",
            false,
            None,
            None,
            ManagementJobState::Failed,
            "worker_exited_before_commit",
            Some("management_worker_exited"),
            false,
            None,
            None,
            None,
            0,
            None,
            true,
        )
        .await;
        assert_eq!(opt_used(&s3).await, 0);
        let mut s = s3.session().await.unwrap();
        sqlx::query("UPDATE audit SET digest=?1 WHERE namespace=?2 AND seq=(SELECT MAX(seq) FROM audit WHERE namespace=?2)")
            .bind(hash(b"tampered-digest"))
            .bind(NS)
            .execute(&mut *s.tx)
            .await
            .unwrap();
        s.commit().await.unwrap();
        assert_eq!(opt_used(&s3).await, 1);

        // 4. `management.job.draining` recorded after `management.job.finish`.
        let (_d4, s4) = open_store().await;
        let seeded4 = seed_mgmt_opt(
            &s4,
            "draining-after-finish",
            false,
            None,
            None,
            ManagementJobState::Failed,
            "worker_exited_before_commit",
            Some("management_worker_exited"),
            false,
            None,
            None,
            None,
            0,
            None,
            true,
        )
        .await;
        assert_eq!(opt_used(&s4).await, 0);
        let mut s = s4.session().await.unwrap();
        s.audit(&admin_ctx(), "management.job.draining", &seeded4.job_id)
            .await
            .unwrap();
        s.commit().await.unwrap();
        assert_eq!(opt_used(&s4).await, 1);
    }

    #[tokio::test]
    async fn refuse_expired_lease_without_terminal_settlement() {
        let (_dir, store) = open_store().await;
        // Clock is at 1_000, lease_until is 100 (expired), but job is still Running.
        seed_mgmt_opt(
            &store,
            "expired-lease-running",
            false,
            None,
            None,
            ManagementJobState::Running,
            "claimed",
            None,
            false,
            None,
            None,
            Some(&hash(b"expired-lease-token")),
            100,
            None,
            false,
        )
        .await;
        assert_eq!(opt_used(&store).await, 1);
    }

    #[tokio::test]
    async fn refuse_non_settled_states_running_queued_draining_and_succeeded_even_with_finish_audit()
     {
        // Under the exact same closed-ledger, matching-dispatch-observed, zero-lease,
        // and finish-audited conditions that allow a Failed job to release the slot,
        // non-settled states and Succeeded without step_completed must keep occupying.
        let mut leaked = Vec::new();
        for (label, state) in [
            ("running", ManagementJobState::Running),
            ("queued", ManagementJobState::Queued),
            ("draining", ManagementJobState::Draining),
            ("succeeded", ManagementJobState::Succeeded),
        ] {
            let (_dir, store) = open_store().await;
            let request_key = format!("non-settled-{label}");
            let call_id = format!("call-{request_key}");
            let observed = json!({
                "status": "completed",
                "execution_receipt": {
                    "provenance": "external_provider",
                    "call_id": call_id,
                    "dispatch_id": format!("disp-{label}"),
                    "usage_record_id": format!("usage-{label}"),
                    "provider_request_id": format!("prov-{label}"),
                },
            });
            let usage_id = format!("usage-{label}");
            let prov_id = format!("prov-{label}");
            let disp_id = format!("disp-{label}");
            seed_mgmt_opt(
                &store,
                &request_key,
                true,
                Some(CallSeed {
                    state: "finalized",
                    execution_closed: 1,
                    actual_cost_micros: Some(1),
                    usage_record_id: Some(&usage_id),
                    provider_request_id: Some(&prov_id),
                    dispatch_id: Some(&disp_id),
                    lease_until: 50,
                }),
                Some(observed),
                state,
                "worker_exited_before_commit",
                Some("management_worker_exited"),
                false,
                None,
                None,
                None,
                0,
                None,
                true,
            )
            .await;
            if opt_used(&store).await != 1 {
                leaked.push(label);
            }
        }
        assert!(
            leaked.is_empty(),
            "non-settled or step_completed-less Succeeded states must keep occupying ConcurrentOptimizationJob; leaked={leaked:?}"
        );
    }

    #[tokio::test]
    async fn refuse_multigroup_scope_when_no_member_group_has_claim_row() {
        let (_dir, store) = open_store().await;
        let worker = worker_ctx();
        let group_a = GroupScope {
            episode_id: "ep-nomember-a".into(),
            request_id: "req-nomember-a".into(),
            step: 0,
            attempt: 0,
            input_digest: hash(b"nomember-a-in"),
        };
        let group_b = GroupScope {
            episode_id: "ep-nomember-b".into(),
            request_id: "req-nomember-b".into(),
            step: 0,
            attempt: 0,
            input_digest: hash(b"nomember-b-in"),
        };
        let job_scope = json!({
            "job_id": format!("optjob-{}", hash(b"nomember-job")),
            "groups": [
                {"episode_id": group_a.episode_id, "request_id": group_a.request_id, "step": 0, "attempt": 0, "input_digest": group_a.input_digest},
                {"episode_id": group_b.episode_id, "request_id": group_b.request_id, "step": 0, "attempt": 0, "input_digest": group_b.input_digest},
            ]
        });
        // Seed only a non-member carrier step_prepared row carrying the 2-group scope;
        // neither declared member has a persisted step_prepared claim row.
        let carrier_id = format!("optstage-{}", hash(b"nomember-carrier"));
        let carrier_body = json!({
            "schema_version": "rsia.optimization.stage_fact.v2",
            "artifact_id": carrier_id,
            "namespace": NS,
            "episode_id": "ep-nomember-carrier",
            "step": 0,
            "attempt": 0,
            "stage": "merge",
            "kind": "step_prepared",
            "request_id": "req-nomember-carrier",
            "input_digest": hash(b"nomember-carrier-in"),
            "output_digest": null,
            "dependencies": [],
            "payload": {"job_scope": job_scope},
        });
        let mut s = store.session().await.unwrap();
        s.put(&worker, "artifact", &carrier_id, WORKER, &carrier_body)
            .await
            .unwrap();
        s.commit().await.unwrap();

        assert_eq!(
            opt_used(&store).await,
            1,
            "multi-group scope with zero persisted member claims must stay occupied"
        );
    }

    #[tokio::test]
    async fn refuse_multigroup_skipped_member_when_sibling_differs_in_scope_or_input_digest() {
        let mut failed_variants = Vec::new();

        // Variant 1: sibling optstage_prepared_id exists, but carries a different job_scope.
        {
            let (_dir, store) = open_store().await;
            let worker = worker_ctx();
            let group_a = GroupScope {
                episode_id: "ep-diffscope-a".into(),
                request_id: "req-diffscope-a".into(),
                step: 0,
                attempt: 0,
                input_digest: hash(b"diffscope-a-in"),
            };
            let group_b = GroupScope {
                episode_id: "ep-diffscope-b".into(),
                request_id: "req-diffscope-b".into(),
                step: 0,
                attempt: 0,
                input_digest: hash(b"diffscope-b-in"),
            };
            let id_a = optstage_prepared_id(NS, &group_a).unwrap();
            let id_b = optstage_prepared_id(NS, &group_b).unwrap();
            let target_scope = json!({
                "job_id": format!("optjob-{}", hash(b"diffscope-target")),
                "groups": [
                    {"episode_id": group_a.episode_id, "request_id": group_a.request_id, "step": 0, "attempt": 0, "input_digest": group_a.input_digest},
                    {"episode_id": group_b.episode_id, "request_id": group_b.request_id, "step": 0, "attempt": 0, "input_digest": group_b.input_digest},
                ]
            });
            let other_scope = json!({
                "job_id": format!("optjob-{}", hash(b"diffscope-other")),
                "groups": [
                    {"episode_id": group_a.episode_id, "request_id": group_a.request_id, "step": 0, "attempt": 0, "input_digest": group_a.input_digest},
                ]
            });
            let prepared_a_other_scope = json!({
                "schema_version": "rsia.optimization.stage_fact.v2",
                "artifact_id": id_a,
                "namespace": NS,
                "episode_id": group_a.episode_id,
                "step": 0,
                "attempt": 0,
                "stage": "merge",
                "kind": "step_prepared",
                "request_id": group_a.request_id,
                "input_digest": group_a.input_digest,
                "output_digest": null,
                "dependencies": [],
                "payload": {"job_scope": other_scope},
            });
            let completed_a_id = format!("optstage-{}", hash(b"diffscope-completed-a"));
            let completed_a = json!({
                "schema_version": "rsia.optimization.stage_fact.v1",
                "artifact_id": completed_a_id,
                "namespace": NS,
                "episode_id": group_a.episode_id,
                "step": 0,
                "attempt": 0,
                "stage": "merge",
                "kind": "step_completed",
                "request_id": group_a.request_id,
                "input_digest": group_a.input_digest,
                "output_digest": null,
                "dependencies": [],
                "payload": {"status": "completed"},
            });
            let carrier_id = format!("optstage-{}", hash(b"diffscope-carrier"));
            let carrier_body = json!({
                "schema_version": "rsia.optimization.stage_fact.v2",
                "artifact_id": carrier_id,
                "namespace": NS,
                "episode_id": "ep-diffscope-carrier",
                "step": 0,
                "attempt": 0,
                "stage": "merge",
                "kind": "step_prepared",
                "request_id": "req-diffscope-carrier",
                "input_digest": hash(b"diffscope-carrier-in"),
                "output_digest": null,
                "dependencies": [],
                "payload": {"job_scope": target_scope},
            });
            let mut s = store.session().await.unwrap();
            s.put(&worker, "artifact", &id_a, WORKER, &prepared_a_other_scope)
                .await
                .unwrap();
            s.put(&worker, "artifact", &completed_a_id, WORKER, &completed_a)
                .await
                .unwrap();
            s.put(&worker, "artifact", &carrier_id, WORKER, &carrier_body)
                .await
                .unwrap();
            s.commit().await.unwrap();

            assert_eq!(opt_used(&store).await, 1);
            let groups = vec![group_a, group_b];
            let mut s = store.session().await.unwrap();
            let skipped = skipped_group_never_claimed(
                &mut s.tx,
                NS,
                &target_scope,
                &groups,
                &groups[1],
                &id_b,
                1_000,
            )
            .await
            .unwrap();
            s.commit().await.unwrap();
            if skipped {
                failed_variants.push("different_job_scope");
            }
        }

        // Variant 2: sibling optstage_prepared_id exists with matching job_scope,
        // but a different input_digest than declared in job_scope.groups.
        {
            let (_dir, store) = open_store().await;
            let worker = worker_ctx();
            let group_a = GroupScope {
                episode_id: "ep-diffdigest-a".into(),
                request_id: "req-diffdigest-a".into(),
                step: 0,
                attempt: 0,
                input_digest: hash(b"diffdigest-a-expected"),
            };
            let group_b = GroupScope {
                episode_id: "ep-diffdigest-b".into(),
                request_id: "req-diffdigest-b".into(),
                step: 0,
                attempt: 0,
                input_digest: hash(b"diffdigest-b-expected"),
            };
            let id_a = optstage_prepared_id(NS, &group_a).unwrap();
            let id_b = optstage_prepared_id(NS, &group_b).unwrap();
            let target_scope = json!({
                "job_id": format!("optjob-{}", hash(b"diffdigest-target")),
                "groups": [
                    {"episode_id": group_a.episode_id, "request_id": group_a.request_id, "step": 0, "attempt": 0, "input_digest": group_a.input_digest},
                    {"episode_id": group_b.episode_id, "request_id": group_b.request_id, "step": 0, "attempt": 0, "input_digest": group_b.input_digest},
                ]
            });
            let prepared_a_wrong_digest = json!({
                "schema_version": "rsia.optimization.stage_fact.v2",
                "artifact_id": id_a,
                "namespace": NS,
                "episode_id": group_a.episode_id,
                "step": 0,
                "attempt": 0,
                "stage": "merge",
                "kind": "step_prepared",
                "request_id": group_a.request_id,
                "input_digest": hash(b"diffdigest-a-mismatched"),
                "output_digest": null,
                "dependencies": [],
                "payload": {"job_scope": target_scope},
            });
            let mut s = store.session().await.unwrap();
            s.put(&worker, "artifact", &id_a, WORKER, &prepared_a_wrong_digest)
                .await
                .unwrap();
            s.commit().await.unwrap();

            assert_eq!(opt_used(&store).await, 1);
            let groups = vec![group_a, group_b];
            let mut s = store.session().await.unwrap();
            let skipped = skipped_group_never_claimed(
                &mut s.tx,
                NS,
                &target_scope,
                &groups,
                &groups[1],
                &id_b,
                1_000,
            )
            .await
            .unwrap();
            s.commit().await.unwrap();
            if skipped {
                failed_variants.push("different_input_digest");
            }
        }

        assert!(
            failed_variants.is_empty(),
            "skipped_group_never_claimed must reject siblings with mismatched job_scope or input_digest; failed={failed_variants:?}"
        );
    }

    #[tokio::test]
    async fn refuse_missing_job_stage_edge_or_tampered_private_input() {
        // 1. Missing (job -> step_prepared) dependency edge.
        let (_d1, s1) = open_store().await;
        let seeded1 = seed_mgmt_opt(
            &s1,
            "missing-stage-edge",
            false,
            None,
            None,
            ManagementJobState::Failed,
            "worker_exited_before_commit",
            Some("management_worker_exited"),
            false,
            None,
            None,
            None,
            0,
            None,
            true,
        )
        .await;
        assert_eq!(opt_used(&s1).await, 0);
        let mut s = s1.session().await.unwrap();
        sqlx::query("DELETE FROM dependencies WHERE namespace=?1 AND src_kind='job' AND src_id=?2")
            .bind(NS)
            .bind(&seeded1.job_id)
            .execute(&mut *s.tx)
            .await
            .unwrap();
        s.commit().await.unwrap();
        assert_eq!(opt_used(&s1).await, 1);

        // 2. Tampered private_input_ref digest.
        let (_d2, s2) = open_store().await;
        let seeded2 = seed_mgmt_opt(
            &s2,
            "tampered-private-input",
            false,
            None,
            None,
            ManagementJobState::Failed,
            "worker_exited_before_commit",
            Some("management_worker_exited"),
            false,
            None,
            None,
            None,
            0,
            None,
            true,
        )
        .await;
        assert_eq!(opt_used(&s2).await, 0);
        let mut s = s2.session().await.unwrap();
        s.put(
            &admin_ctx(),
            "artifact",
            &seeded2.job.private_input_ref,
            ADMIN,
            &json!({
                "id": seeded2.job.private_input_ref,
                "schema_version": "rsia.management_private_input.v2",
                "operation": "optimization.step",
                "payload_digest": seeded2.job.payload_digest,
                "payload": {"tampered": true},
            }),
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
        assert_eq!(opt_used(&s2).await, 1);
    }
}
