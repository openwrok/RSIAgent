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
        for group in &groups {
            if !group_closed(tx, &namespace, &scope, group, now).await? {
                active += 1;
                break;
            }
        }
    }
    Ok(active)
}

/// A group is closed by any terminal fact once its paid execution is
/// reconciled, or by a completed cleanup that cancelled it before dispatch.
/// A step run for an exploration dispatch or a consolidation claim (whose id
/// is the step's episode) also ends with that owner's terminal record: the
/// coordinator never resumes a step it settled.
async fn group_closed(
    tx: &mut Transaction<'_, Sqlite>,
    namespace: &str,
    scope: &Value,
    group: &GroupScope,
    now: i64,
) -> Result<bool> {
    let id = format!(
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
    );
    let Some((owner, raw)) = sqlx::query_as::<_, (String, String)>(
        "SELECT owner,body FROM objects WHERE namespace=? AND kind='artifact' AND id=?",
    )
    .bind(namespace)
    .bind(&id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(internal)?
    else {
        return Ok(false);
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
        return Ok(redacted
            && ledger.facts.is_empty()
            && ledger.calls == 0
            && lawfully_redacted(tx, namespace, "artifact", &id, &owner, &prepared).await?);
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
