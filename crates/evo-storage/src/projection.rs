//! Backfill of the two read-only projection tables, `view_candidate_index` and
//! `view_report_index`, from the candidate and formal report records already
//! stored (plan2:A1-16, plan2:D-65, plan2:D-104, plan2:D-114). Migrations only
//! create the tables empty. Nothing is printed here: the caller decides what to
//! do with the [`BackfillReport`].
//!
//! Only formal reports are projected. Whoever later writes a descriptive report
//! writes its row in the same transaction.

use crate::{REDACTED_SCHEMA, Session, Store, internal, upstream_rows_in_tx};
use evo_core::contract::{ResolvedBundle, ResolvedBundleV3, SkillSnapshot, ValueOrigin};
use evo_core::evaluation::Verdict;
use evo_core::memory_policy::MemoryPolicyV1;
use evo_core::{
    Context, Error, Result, Strategy, canonical_fingerprint, fingerprint, hash, identifier,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{Row, Sqlite, Transaction};
use std::collections::{BTreeMap, BTreeSet};

const MISMATCH: &str = "projection_backfill_mismatch";
const CANDIDATE_PREFIX: &str = "rsia.release_candidate.";
const CANDIDATE_V1: &str = "rsia.release_candidate.v1";
const CANDIDATE_V2: &str = "rsia.release_candidate.v2";
const ENVELOPE: &str = "rsia.typed_artifact_envelope.v1";
const RELEASE: &str = "rsia.persistent_release.v1";
const FORMAL_V3: &str = "rsia.formal_evaluation.v3";
const FORMAL_DERIVED: &str = "rsia.formal_judgment.v1";
const FORMAL_KIND: &str = "formal_evaluation_v2";
const TICKET_KIND: &str = "evaluation_ticket_v2";
const FORMAL_COMPLETE_AUDIT: &str = "complete_formal_evaluation";
const EXTERNAL_HOST: &str = "registered_external_host";
const AUTHORITY_V2: &str = "rsia.issued_formal_authority.v2";
const AUTHORITY_V3: &str = "rsia.issued_formal_authority.v3";
const ENVIRONMENT_SIGNATURE: &str = "rsia.environment_signature.v1";
const ENVIRONMENT_SIGNATURE_ID: &str = "rsia.environment_signature_id.v1";
/// The migration that creates the two tables.
const PROJECTION_MIGRATION: i64 = 9;
const OBJECT_PAGE: i64 = 64;
const AUDIT_PAGE: i64 = 512;
const CLOSURE_LIMIT: usize = 100_000;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct ProjectionCounts {
    /// Rows written by this run.
    pub projected: u64,
    /// Stored records that can be projected, with or without a row before.
    pub source: u64,
    /// Redacted or unreadable records; they get no row.
    pub skipped_unparseable: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProjectedObject {
    pub namespace: String,
    /// `candidate` or `report`.
    pub class: &'static str,
    /// Candidate id or report id.
    pub id: String,
}

/// A report row whose digest is over the report alone, although the engine's
/// view would bind it to an issued authority record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigestFallback {
    pub namespace: String,
    pub report_id: String,
    /// `authority_missing` or `authority_unreadable`.
    pub reason: &'static str,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BackfillReport {
    pub candidates: ProjectionCounts,
    pub reports: ProjectionCounts,
    /// Rows scanned from `objects` during projection collection.
    pub scanned_object_rows: u64,
    /// Rows scanned from `audit` while resolving first-seen timestamps.
    pub scanned_audit_rows: u64,
    /// Rows given the time their table was created: neither the record nor
    /// the audit chain has a time for them. Early stopped and invalid reports
    /// are always among them, as no audit row names them.
    pub untimed: Vec<ProjectedObject>,
    pub report_only_digests: Vec<DigestFallback>,
    /// Candidate versions this build does not read, with how many records each
    /// has; they are part of `candidates.skipped_unparseable`.
    pub unknown_candidate_versions: BTreeMap<String, u64>,
}

impl BackfillReport {
    /// The one-line JSON event for the start-up log.
    pub fn json_line(&self) -> Result<String> {
        #[derive(Serialize)]
        struct Line {
            event: &'static str,
            candidates: ProjectionCounts,
            reports: ProjectionCounts,
        }
        serde_json::to_string(&Line {
            event: "projection_backfill",
            candidates: self.candidates,
            reports: self.reports,
        })
        .map_err(internal)
    }

    /// Startup stderr lines: the summary event followed by one JSON line per
    /// untimed projection, per report-only digest fallback, and per unknown
    /// candidate schema version (`plan2:A1-16`, `plan2:D-104`).
    pub fn log_lines(&self) -> Result<Vec<String>> {
        #[derive(Serialize)]
        struct UntimedLine<'a> {
            event: &'static str,
            namespace: &'a str,
            class: &'static str,
            id: &'a str,
        }
        #[derive(Serialize)]
        struct ReportOnlyDigestLine<'a> {
            event: &'static str,
            namespace: &'a str,
            report_id: &'a str,
            reason: &'static str,
        }
        #[derive(Serialize)]
        struct UnknownCandidateVersionLine<'a> {
            event: &'static str,
            schema_version: &'a str,
            count: u64,
        }
        let mut lines = Vec::with_capacity(
            1 + self.untimed.len()
                + self.report_only_digests.len()
                + self.unknown_candidate_versions.len(),
        );
        lines.push(self.json_line()?);
        for item in &self.untimed {
            lines.push(
                serde_json::to_string(&UntimedLine {
                    event: "projection_backfill_untimed",
                    namespace: &item.namespace,
                    class: item.class,
                    id: &item.id,
                })
                .map_err(internal)?,
            );
        }
        for item in &self.report_only_digests {
            lines.push(
                serde_json::to_string(&ReportOnlyDigestLine {
                    event: "projection_backfill_report_only_digest",
                    namespace: &item.namespace,
                    report_id: &item.report_id,
                    reason: item.reason,
                })
                .map_err(internal)?,
            );
        }
        for (schema_version, &count) in &self.unknown_candidate_versions {
            lines.push(
                serde_json::to_string(&UnknownCandidateVersionLine {
                    event: "projection_backfill_unknown_candidate_version",
                    schema_version,
                    count,
                })
                .map_err(internal)?,
            );
        }
        Ok(lines)
    }
}

/// Write the missing projection rows of every namespace in one transaction.
/// Existing rows are never rewritten. If a projectable record is still without
/// a row afterwards, nothing is committed and the error is
/// `projection_backfill_mismatch`.
pub async fn backfill_projections(store: &Store) -> Result<BackfillReport> {
    let mut tx = store
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(internal)?;
    let mut sources = collect(&mut tx).await?;
    read_audit_times(&mut tx, &mut sources).await?;
    verify_environment_signature_witnesses(&mut tx, &store.audit_chain, &mut sources).await?;
    bind_authority_digests(&mut tx, &mut sources).await?;
    let migrated = migration_time(&mut tx).await?;
    let mut report = sources.report();
    insert_candidates(&mut tx, &sources, migrated, &mut report).await?;
    insert_reports(&mut tx, &sources, migrated, &mut report).await?;
    if missing_rows(&mut tx, &sources).await? != 0 {
        tx.rollback().await.map_err(internal)?;
        return Err(Error::Conflict(MISMATCH.into()));
    }
    tx.commit().await.map_err(internal)?;
    Ok(report)
}

/// Whether every projectable record has its row. Writes nothing. Rows whose
/// source is gone or redacted do not count against it.
pub async fn projections_complete(store: &Store) -> Result<bool> {
    let mut tx = store.pool.begin().await.map_err(internal)?;
    let complete = projections_complete_in_tx(&mut tx).await?;
    tx.rollback().await.map_err(internal)?;
    Ok(complete)
}

pub(crate) async fn projections_complete_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
) -> Result<bool> {
    let sources = collect(tx).await?;
    let missing = missing_rows(tx, &sources).await?;
    Ok(missing == 0)
}

pub(crate) async fn stale_revoked_projections_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
) -> Result<Vec<(bool, Key)>> {
    let sources = collect(tx).await?;
    let mut stale = Vec::new();
    let rows: Vec<Key> = sqlx::query_as(
        "SELECT namespace,candidate_id FROM view_candidate_index WHERE state<>'revoked'",
    )
    .fetch_all(&mut **tx)
    .await
    .map_err(internal)?;
    for key in rows {
        let roots = [
            ("artifact".into(), key.1.clone()),
            ("candidate".into(), key.1.clone()),
        ];
        if sources.candidates.get(&key).is_some_and(|c| c.revoked)
            || upstream_revoked(tx, &key.0, &roots).await?
        {
            stale.push((true, key));
        }
    }
    let rows: Vec<Key> =
        sqlx::query_as("SELECT namespace,report_id FROM view_report_index WHERE state<>'revoked'")
            .fetch_all(&mut **tx)
            .await
            .map_err(internal)?;
    for key in rows {
        let mut roots = vec![
            ("artifact".into(), key.1.clone()),
            (
                "artifact".into(),
                format!("e05-{}", fingerprint(&(FORMAL_KIND, &key.1))?),
            ),
        ];
        if let Some(report) = sources.reports.get(&key)
            && !roots.iter().any(|(_, id)| id == &report.physical_id)
        {
            roots.push(("artifact".into(), report.physical_id.clone()));
        }
        if sources.reports.get(&key).is_some_and(|r| r.revoked)
            || upstream_revoked(tx, &key.0, &roots).await?
        {
            stale.push((false, key));
        }
    }
    Ok(stale)
}

/// Sets the rows whose source is revoked to `revoked`, 500 to a transaction,
/// and returns how many there were; with `write` false it only counts them. A
/// revoked source is what the backfill takes for one, and also, since a
/// cleared record no longer names its own sources, its redaction.
pub(crate) async fn revoke_projections(store: &Store, write: bool) -> Result<u64> {
    let mut tx = store.pool.begin().await.map_err(internal)?;
    let stale = stale_revoked_projections_in_tx(&mut tx).await?;
    tx.rollback().await.map_err(internal)?;
    if write {
        for page in stale.chunks(500) {
            let mut tx = store
                .pool
                .begin_with("BEGIN IMMEDIATE")
                .await
                .map_err(internal)?;
            for (is_candidate, (namespace, id)) in page {
                if *is_candidate {
                    mark_candidate_projection_revoked(&mut tx, namespace, id).await?;
                } else {
                    mark_report_projection_revoked(&mut tx, namespace, id).await?;
                }
            }
            tx.commit().await.map_err(internal)?;
        }
    }
    Ok(stale.len() as u64)
}

/// (namespace, candidate id or report id)
type Key = (String, String);
type Refs = Vec<(String, String)>;

struct Candidate {
    parent_digest: String,
    bundle_digest: String,
    edit_manifest_digest: String,
    profile_id: String,
    proposer_actor: String,
    roots: Refs,
    revoked: bool,
    created_at: Option<i64>,
}

struct FormalReport {
    physical_id: String,
    verdict: &'static str,
    complete_batch: bool,
    external_host: bool,
    digest: String,
    digest_fallback: Option<&'static str>,
    ticket_id: String,
    revoked: bool,
    created_at: Option<i64>,
    audit_seq: Option<i64>,
}

struct ReportEnvironmentSignature {
    physical_id: String,
    body_digest: String,
    subject_digest: String,
    grader_isolation: Option<String>,
    applicable_config_json: String,
    model_unverified: bool,
    created_at_ms: i64,
    revoked: bool,
}

#[derive(Default)]
struct Sources {
    candidates: BTreeMap<Key, Candidate>,
    reports: BTreeMap<Key, FormalReport>,
    environment_signatures: BTreeMap<Key, ReportEnvironmentSignature>,
    /// Release states, by candidate.
    releases: BTreeMap<Key, Vec<String>>,
    /// Ticket (by report id) to the candidate it names.
    tickets: BTreeMap<Key, BTreeSet<String>>,
    skipped_candidates: BTreeSet<Key>,
    skipped_reports: BTreeSet<Key>,
    unknown_versions: BTreeMap<String, u64>,
    scanned_object_rows: u64,
    scanned_audit_rows: u64,
}

impl Sources {
    fn report(&self) -> BackfillReport {
        let count = |source: usize, skipped: usize| ProjectionCounts {
            projected: 0,
            source: source as u64,
            skipped_unparseable: skipped as u64,
        };
        BackfillReport {
            candidates: count(self.candidates.len(), self.skipped_candidates.len()),
            reports: count(self.reports.len(), self.skipped_reports.len()),
            scanned_object_rows: self.scanned_object_rows,
            scanned_audit_rows: self.scanned_audit_rows,
            untimed: Vec::new(),
            report_only_digests: Vec::new(),
            unknown_candidate_versions: self.unknown_versions.clone(),
        }
    }

    /// The candidate a report is about, when its ticket names a stored one.
    fn report_candidate(&self, namespace: &str, ticket_id: &str) -> Option<(&Key, &Candidate)> {
        self.tickets
            .get(&(namespace.to_owned(), ticket_id.to_owned()))?
            .iter()
            .find_map(|id| {
                self.candidates
                    .get_key_value(&(namespace.to_owned(), id.clone()))
            })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct SourceRef {
    kind: String,
    id: String,
    content_digest: String,
}

/// Strict mirror of the candidate records; the bundle type differs by version.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct CandidateWire<B> {
    id: String,
    schema_version: String,
    bundle: B,
    bundle_digest: String,
    environment_digest: String,
    profile_id: String,
    parent_digest: String,
    proposer_actor: String,
    sources: Vec<SourceRef>,
    revoke_watermark: u64,
}

struct BundleParts<'a> {
    schema_version: &'a str,
    profile_id: &'a str,
    parent_digest: &'a str,
    digest: &'a str,
    skill: &'a SkillSnapshot,
    improver: &'a Strategy,
    origins: &'a [ValueOrigin],
}

trait Bundle {
    fn parts(&self) -> BundleParts<'_>;
}

macro_rules! bundle {
    ($type:ty) => {
        impl Bundle for $type {
            fn parts(&self) -> BundleParts<'_> {
                BundleParts {
                    schema_version: &self.schema_version,
                    profile_id: &self.profile_id,
                    parent_digest: &self.parent_digest,
                    digest: &self.digest,
                    skill: &self.skill,
                    improver: &self.improver,
                    origins: &self.origins,
                }
            }
        }
    };
}
bundle!(ResolvedBundle);
bundle!(ResolvedBundleV3);

/// Canonical edit-manifest digest stored in `view_candidate_index` and
/// recomputed from the candidate bundle on approval (plan2:AM-40, plan2:D-74).
pub fn candidate_edit_manifest_digest(
    schema_version: &str,
    parent_digest: &str,
    origins: &[ValueOrigin],
    skill: &SkillSnapshot,
    improver: &Strategy,
    memory_policy: Option<&MemoryPolicyV1>,
) -> Result<String> {
    canonical_fingerprint(&(
        "rsia.candidate_edit_manifest.v1",
        schema_version,
        parent_digest,
        origins,
        skill,
        improver,
        memory_policy,
    ))
}

/// Candidate projection row fields written atomically on candidate staging
/// (plan2:AM-40, plan2:D-74).
#[derive(Debug, Clone, Copy)]
pub struct CandidateProjectionInput<'a> {
    pub candidate_id: &'a str,
    pub parent_digest: &'a str,
    pub bundle_digest: &'a str,
    pub edit_manifest_digest: &'a str,
    pub profile_id: &'a str,
    pub proposer_actor: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportKind {
    Formal,
    Descriptive,
}

impl ReportKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Formal => "formal",
            Self::Descriptive => "descriptive",
        }
    }
}

/// Report projection row fields written atomically when a formal or
/// descriptive evaluation report is persisted (plan2:AM-40, plan2:D-74).
#[derive(Debug, Clone, Copy)]
pub struct ReportProjectionInput<'a> {
    pub report_id: &'a str,
    pub report_digest: &'a str,
    pub record_kind: &'a str,
    pub report_kind: ReportKind,
    pub verdict: &'a str,
    pub grader_isolation: Option<&'a str>,
    pub applicable_config_json: &'a str,
    pub model_unverified: bool,
}

fn validate_hex64(value: &str, label: &str) -> Result<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(Error::Invalid(format!(
            "{label}: expected 64 lowercase hex"
        )));
    }
    Ok(())
}

fn parse_candidate<B>(id: &str, body: &str) -> Option<Candidate>
where
    B: Bundle + serde::de::DeserializeOwned,
{
    let record: CandidateWire<B> = serde_json::from_str(body).ok()?;
    let bundle = record.bundle.parts();
    let digest_ok = |value: &str| value.len() == 64;
    if record.id != id
        || bundle.digest != record.bundle_digest
        || bundle.profile_id != record.profile_id
        || bundle.parent_digest != record.parent_digest
        || !digest_ok(&record.bundle_digest)
        || !digest_ok(&record.parent_digest)
        || identifier(id).is_err()
        || identifier(&record.profile_id).is_err()
        || identifier(&record.proposer_actor).is_err()
    {
        return None;
    }
    // Neither stored bundle version has a memory policy.
    let edit_manifest_digest = candidate_edit_manifest_digest(
        bundle.schema_version,
        bundle.parent_digest,
        bundle.origins,
        bundle.skill,
        bundle.improver,
        None,
    )
    .ok()?;
    Some(Candidate {
        parent_digest: record.parent_digest,
        bundle_digest: record.bundle_digest,
        edit_manifest_digest,
        profile_id: record.profile_id,
        proposer_actor: record.proposer_actor,
        roots: record.sources.into_iter().map(|s| (s.kind, s.id)).collect(),
        revoked: false,
        created_at: None,
    })
}

/// Strict mirror of the formal result; nested evidence is kept opaque.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case", tag = "variant", deny_unknown_fields)]
#[allow(dead_code, clippy::large_enum_variant)]
enum Formal {
    CompleteBatch {
        evidence_scope: String,
        cost_evidence_scope: String,
        ticket_id: String,
        ticket_digest: String,
        manifest_digest: String,
        candidate_bundle_digest: String,
        baseline_bundle_digest: String,
        environment_digest: String,
        verdict: Verdict,
        report: Value,
        anchor_evidence_digest: String,
        resource_evidence_digest: String,
        #[serde(default)]
        stored_dependency_binding: Option<Value>,
    },
    EarlyStopped {
        evidence_scope: String,
        ticket_id: String,
        ticket_digest: String,
        certificate: Value,
    },
    Invalid {
        evidence_scope: String,
        ticket_id: String,
        ticket_digest: String,
        reasons: Vec<String>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct FormalV3 {
    schema_version: String,
    decision_version: String,
    result: Formal,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct FormalDerived {
    schema_version: String,
    report_id: String,
    source_ticket_id: String,
    input_snapshot: Value,
    input_digest: String,
    judgment_version: String,
    source_report_ref: Value,
    judgment: Formal,
}

/// The exact payload bytes of an envelope. Their hash is the report digest the
/// evaluator computes over the typed value, which `Value` would reorder.
fn payload_text<'a>(id: &str, record_kind: &str, body: &'a str) -> Option<&'a str> {
    let head = format!(
        "{{\"schema_version\":\"{ENVELOPE}\",\"id\":\"{id}\",\"record_kind\":\"{record_kind}\",\"payload\":"
    );
    body.strip_prefix(head.as_str())?.strip_suffix('}')
}

/// What a formal report concluded, as far as the verdict column goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormalOutcome {
    CompleteBatch(Verdict),
    EarlyStopped,
    Invalid,
}

/// The verdict column of a formal report row, for every writer of that row.
pub fn formal_verdict(outcome: FormalOutcome) -> &'static str {
    match outcome {
        FormalOutcome::CompleteBatch(verdict) => match verdict {
            Verdict::Improved => "improved",
            Verdict::Noninferior => "noninferior",
            Verdict::Inconclusive => "inconclusive",
            Verdict::Regressed => "regressed",
            Verdict::Invalid => "invalid",
        },
        FormalOutcome::EarlyStopped => "early_stopped",
        FormalOutcome::Invalid => "invalid",
    }
}

/// Only formal evaluations are projected. Whoever writes a descriptive report
/// writes its row in the same transaction.
fn is_report_record(record_kind: &str) -> bool {
    record_kind == FORMAL_KIND
}

fn parse_report(id: &str, body: &str) -> Option<(String, FormalReport)> {
    let payload = payload_text(id, FORMAL_KIND, body)?;
    let value: Value = serde_json::from_str(payload).ok()?;
    let (report_id, ticket_id, formal) = match value.get("schema_version").map(Value::as_str) {
        None => (None, None, serde_json::from_str::<Formal>(payload).ok()?),
        Some(Some(FORMAL_V3)) => {
            let wire: FormalV3 = serde_json::from_str(payload).ok()?;
            (None, None, wire.result)
        }
        Some(Some(FORMAL_DERIVED)) => {
            let wire: FormalDerived = serde_json::from_str(payload).ok()?;
            (
                Some(wire.report_id),
                Some(wire.source_ticket_id),
                wire.judgment,
            )
        }
        Some(_) => return None,
    };
    let (evidence_scope, own_ticket) = match &formal {
        Formal::CompleteBatch {
            evidence_scope,
            ticket_id,
            ..
        }
        | Formal::EarlyStopped {
            evidence_scope,
            ticket_id,
            ..
        }
        | Formal::Invalid {
            evidence_scope,
            ticket_id,
            ..
        } => (evidence_scope.clone(), ticket_id.clone()),
    };
    let report_id = report_id.unwrap_or_else(|| own_ticket.clone());
    let ticket_id = ticket_id.unwrap_or(own_ticket);
    let expected = format!("e05-{}", fingerprint(&(FORMAL_KIND, &report_id)).ok()?);
    if expected != id || identifier(&report_id).is_err() {
        return None;
    }
    let outcome = match formal {
        Formal::CompleteBatch { verdict, .. } => FormalOutcome::CompleteBatch(verdict),
        Formal::EarlyStopped { .. } => FormalOutcome::EarlyStopped,
        Formal::Invalid { .. } => FormalOutcome::Invalid,
    };
    Some((
        report_id,
        FormalReport {
            physical_id: id.to_owned(),
            verdict: formal_verdict(outcome),
            complete_batch: matches!(outcome, FormalOutcome::CompleteBatch(_)),
            external_host: evidence_scope == EXTERNAL_HOST,
            digest: hash(payload.as_bytes()),
            digest_fallback: None,
            ticket_id,
            revoked: false,
            created_at: None,
            audit_seq: None,
        },
    ))
}

/// A candidate of a version this build does not read. The change that starts
/// to write `rsia.release_candidate.v3` must add it here in the same change.
fn unknown_candidate(sources: &mut Sources, key: Key, version: &str) {
    if sources.skipped_candidates.insert(key) {
        *sources
            .unknown_versions
            .entry(version.to_owned())
            .or_default() += 1;
    }
}

fn parse_environment_signature(
    id: &str,
    body: &str,
) -> Option<(String, ReportEnvironmentSignature)> {
    let value: Value = serde_json::from_str::<evo_core::contract::StrictJsonValue>(body)
        .ok()?
        .0;
    let body_digest = canonical_fingerprint(&value).ok()?;
    let map = value.as_object()?;
    if map.get("schema_version").and_then(Value::as_str) != Some(ENVIRONMENT_SIGNATURE) {
        return None;
    }
    let stored_id = map.get("id").and_then(Value::as_str)?;
    let created_at_ms = map.get("created_at_ms").and_then(Value::as_i64)?;
    if created_at_ms <= 0 {
        return None;
    }
    let subject = map.get("subject").and_then(Value::as_object)?;
    if subject.get("kind").and_then(Value::as_str) != Some("formal_report") {
        return None;
    }
    let report_id = subject.get("id").and_then(Value::as_str)?;
    if report_id.is_empty() {
        return None;
    }
    let subject_digest = subject.get("digest").and_then(Value::as_str)?;
    validate_hex64(subject_digest, "subject.digest").ok()?;
    let expected_preimage = serde_json::json!({
        "schema": ENVIRONMENT_SIGNATURE_ID,
        "subject_kind": "formal_report",
        "subject_id": report_id,
    });
    let expected_full = canonical_fingerprint(&expected_preimage).ok()?;
    let expected_id = format!("envsig-{}", &expected_full[..32]);
    if stored_id != id || id != expected_id {
        return None;
    }
    let host_class = map.get("host_class")?.clone();
    let host_model = map.get("host_model").and_then(Value::as_str)?;
    let exec_profile_digest = map.get("execution_profile_sha256")?.clone();
    let routing_policy_digest = map.get("routing_policy_digest")?.clone();
    let grader_isolation = match map.get("grader_isolation") {
        Some(Value::String(s)) if s == "distinct_uid" => Some(s.clone()),
        _ => return None,
    };
    let mut stripped = map.clone();
    stripped.remove("id");
    stripped.remove("subject");
    stripped.remove("created_at_ms");
    let environment_signature_digest = canonical_fingerprint(&Value::Object(stripped)).ok()?;
    let applicable_config = serde_json::json!({
        "host_class": host_class,
        "host_model": host_model,
        "exec_profile_digest": exec_profile_digest,
        "routing_policy_digest": routing_policy_digest,
        "environment_signature_digest": environment_signature_digest,
    });
    let applicable_config_json = serde_json::to_string(&applicable_config).ok()?;
    Some((
        report_id.to_owned(),
        ReportEnvironmentSignature {
            physical_id: id.to_owned(),
            body_digest,
            subject_digest: subject_digest.to_owned(),
            grader_isolation,
            applicable_config_json,
            model_unverified: host_model == "unknown",
            created_at_ms,
            revoked: false,
        },
    ))
}

/// Drops any stored `rsia.environment_signature.v1` whose body lacks an
/// authenticated `Role::Evaluator` content witness in the verified audit chain
/// (`plan2:AM-52`, `plan2:D-87`, `plan2:H1-03`). Audit-chain integrity errors
/// propagate rather than being silently ignored.
async fn verify_environment_signature_witnesses(
    tx: &mut Transaction<'_, Sqlite>,
    audit_chain: &crate::AuditChainCache,
    sources: &mut Sources,
) -> Result<()> {
    let mut unwitnessed = Vec::new();
    for (key, sig) in &sources.environment_signatures {
        let operation = format!(
            "formal.evaluator.content.v1.{}",
            fingerprint(&(key.0.as_str(), "artifact", sig.physical_id.as_str()))?
        );
        let entity = fingerprint(&(
            key.0.as_str(),
            "artifact",
            sig.physical_id.as_str(),
            sig.body_digest.as_str(),
        ))?;
        if !crate::has_role_audit_witness_in_tx(
            tx,
            audit_chain,
            &key.0,
            evo_core::Role::Evaluator,
            &operation,
            &entity,
        )
        .await?
        {
            unwitnessed.push(key.clone());
        }
    }
    for key in unwitnessed {
        sources.environment_signatures.remove(&key);
    }
    Ok(())
}

fn classify(sources: &mut Sources, namespace: String, kind: &str, id: String, body: &str) {
    let Ok(value) = serde_json::from_str::<Value>(body) else {
        return;
    };
    let text = |value: &Value| value.as_str().map(str::to_owned);
    let schema = value["schema_version"].as_str().unwrap_or_default();
    let key = (namespace.clone(), id.clone());
    match (kind, schema) {
        ("release", RELEASE) => {
            if let (Some(candidate), Some(state)) =
                (text(&value["candidate_id"]), text(&value["state"]))
            {
                sources
                    .releases
                    .entry((namespace, candidate))
                    .or_default()
                    .push(state);
            }
        }
        ("artifact" | "candidate", CANDIDATE_V1) => {
            match parse_candidate::<ResolvedBundle>(&id, body) {
                Some(candidate) => {
                    sources.candidates.insert(key, candidate);
                }
                None => {
                    sources.skipped_candidates.insert(key);
                }
            }
        }
        ("artifact", CANDIDATE_V2) => match parse_candidate::<ResolvedBundleV3>(&id, body) {
            Some(candidate) => {
                sources.candidates.insert(key, candidate);
            }
            None => {
                sources.skipped_candidates.insert(key);
            }
        },
        ("artifact", ENVELOPE) => {
            let record_kind = value["record_kind"].as_str().unwrap_or_default();
            if record_kind == TICKET_KIND {
                let payload = &value["payload"];
                if let Some(ticket) = payload["id"].as_str() {
                    let named = [
                        &payload["candidate_digest"],
                        &payload["candidate_dependency_binding"]["candidate_id"],
                    ]
                    .into_iter()
                    .filter_map(text)
                    .collect();
                    sources
                        .tickets
                        .insert((namespace, ticket.to_owned()), named);
                }
            } else if is_report_record(record_kind) {
                match parse_report(&id, body) {
                    Some((report_id, report)) => {
                        sources.reports.insert((namespace, report_id), report);
                    }
                    None => {
                        sources.skipped_reports.insert(key);
                    }
                }
            }
        }
        ("artifact", ENVIRONMENT_SIGNATURE) => {
            if let Some((report_id, signature)) = parse_environment_signature(&id, body) {
                sources
                    .environment_signatures
                    .insert((namespace, report_id), signature);
            }
        }
        ("artifact" | "candidate", REDACTED_SCHEMA) => match value["original_schema"].as_str() {
            Some(CANDIDATE_V1 | CANDIDATE_V2) => {
                sources.skipped_candidates.insert(key);
            }
            Some(version) if version.starts_with(CANDIDATE_PREFIX) => {
                unknown_candidate(sources, key, version);
            }
            Some(ENVELOPE)
                if value["metadata"]["record_kind"]
                    .as_str()
                    .is_some_and(is_report_record) =>
            {
                sources.skipped_reports.insert(key);
            }
            _ => {}
        },
        ("artifact" | "candidate", version)
            if version.starts_with(CANDIDATE_PREFIX) && version != CANDIDATE_V2 =>
        {
            unknown_candidate(sources, key, version);
        }
        _ => {}
    }
}

async fn collect(tx: &mut Transaction<'_, Sqlite>) -> Result<Sources> {
    let mut sources = Sources::default();
    let mut after = (String::new(), String::new(), String::new());
    loop {
        let rows = sqlx::query(
            "SELECT namespace,kind,id,body FROM objects
             WHERE (namespace,kind,id)>(?,?,?)
               AND kind IN ('artifact','candidate','release')
               AND (json_extract(body,'$.schema_version') IN (?,?,?,?,?,?)
                 OR instr(json_extract(body,'$.schema_version'),?)=1)
             ORDER BY namespace,kind,id LIMIT ?",
        )
        .bind(&after.0)
        .bind(&after.1)
        .bind(&after.2)
        .bind(CANDIDATE_V1)
        .bind(CANDIDATE_V2)
        .bind(ENVELOPE)
        .bind(RELEASE)
        .bind(REDACTED_SCHEMA)
        .bind(ENVIRONMENT_SIGNATURE)
        .bind(CANDIDATE_PREFIX)
        .bind(OBJECT_PAGE)
        .fetch_all(&mut **tx)
        .await
        .map_err(internal)?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            sources.scanned_object_rows += 1;
            let namespace: String = row.try_get("namespace").map_err(internal)?;
            let kind: String = row.try_get("kind").map_err(internal)?;
            let id: String = row.try_get("id").map_err(internal)?;
            let body: String = row.try_get("body").map_err(internal)?;
            after = (namespace.clone(), kind.clone(), id.clone());
            classify(&mut sources, namespace, &kind, id, &body);
        }
    }
    mark_revoked(tx, &mut sources).await?;
    Ok(sources)
}

/// A tombstone or a redaction anywhere upstream.
async fn upstream_revoked(
    tx: &mut Transaction<'_, Sqlite>,
    namespace: &str,
    roots: &[(String, String)],
) -> Result<bool> {
    let roots: Vec<(&str, &str)> = roots
        .iter()
        .map(|(kind, id)| (kind.as_str(), id.as_str()))
        .collect();
    let nodes = upstream_rows_in_tx(tx, namespace, &roots, CLOSURE_LIMIT, true)
        .await?
        .ok_or_else(|| Error::Conflict("projection source closure exceeds its limit".into()))?;
    Ok(nodes
        .iter()
        .any(|node| node.tombstone.is_some() || node.redacted))
}

async fn mark_revoked(tx: &mut Transaction<'_, Sqlite>, sources: &mut Sources) -> Result<()> {
    for ((namespace, id), candidate) in &mut sources.candidates {
        let mut roots = std::mem::take(&mut candidate.roots);
        roots.push(("artifact".into(), id.clone()));
        candidate.revoked = upstream_revoked(tx, namespace, &roots).await?;
    }
    let mut revoked = Vec::new();
    for (key, report) in &sources.reports {
        let ticket = fingerprint(&(TICKET_KIND, &report.ticket_id))?;
        let roots = [
            ("artifact".into(), report.physical_id.clone()),
            ("artifact".into(), format!("e05-{ticket}")),
        ];
        let mut gone = upstream_revoked(tx, &key.0, &roots).await?;
        // A redacted candidate is not among the sources, and nothing need
        // lead from the ticket to it.
        let named = sources
            .tickets
            .get(&(key.0.clone(), report.ticket_id.clone()));
        for id in named.into_iter().flatten() {
            let candidate = sources.candidates.get(&(key.0.clone(), id.clone()));
            let roots = [
                ("artifact".into(), id.clone()),
                ("candidate".into(), id.clone()),
            ];
            gone = gone
                || candidate.is_some_and(|candidate| candidate.revoked)
                || upstream_revoked(tx, &key.0, &roots).await?;
        }
        if gone {
            revoked.push(key.clone());
        }
    }
    for key in revoked {
        if let Some(report) = sources.reports.get_mut(&key) {
            report.revoked = true;
        }
    }
    for ((namespace, _), signature) in &mut sources.environment_signatures {
        let roots = [("artifact".into(), signature.physical_id.clone())];
        signature.revoked = upstream_revoked(tx, namespace, &roots).await?;
    }
    Ok(())
}

/// The time of the first audit row of each record, in one pass over the chain.
async fn read_audit_times(tx: &mut Transaction<'_, Sqlite>, sources: &mut Sources) -> Result<()> {
    // Content witnesses name a record in their operation, not in their entity.
    let mut witnesses = BTreeMap::new();
    for ((namespace, report_id), report) in &sources.reports {
        let object = fingerprint(&(namespace, "artifact", &report.physical_id))?;
        for role in ["admin", "host", "evaluator"] {
            witnesses.insert(
                format!("formal.{role}.content.v1.{object}"),
                (namespace.clone(), report_id.clone()),
            );
        }
    }
    let mut after = 0_i64;
    loop {
        let rows = sqlx::query(
            "SELECT seq,namespace,json_extract(payload,'$.operation') AS operation,
                    json_extract(payload,'$.entity') AS entity,
                    json_extract(payload,'$.timestamp') AS time
             FROM audit WHERE seq>? ORDER BY seq LIMIT ?",
        )
        .bind(after)
        .bind(AUDIT_PAGE)
        .fetch_all(&mut **tx)
        .await
        .map_err(internal)?;
        if rows.is_empty() {
            return Ok(());
        }
        for row in rows {
            sources.scanned_audit_rows += 1;
            after = row.try_get("seq").map_err(internal)?;
            let namespace: String = row.try_get("namespace").map_err(internal)?;
            let operation: Option<String> = row.try_get("operation").map_err(internal)?;
            let entity: Option<String> = row.try_get("entity").map_err(internal)?;
            let time: Option<i64> = row.try_get("time").map_err(internal)?;
            let (Some(operation), Some(entity), Some(time)) = (operation, entity, time) else {
                continue;
            };
            let key = (namespace, entity);
            if let Some(candidate) = sources.candidates.get_mut(&key) {
                candidate.created_at.get_or_insert(time);
            }
            // A report id is also its ticket's id, so only the completion names it.
            let report_key = if operation == FORMAL_COMPLETE_AUDIT {
                Some(&key)
            } else {
                witnesses.get(&operation)
            };
            if let Some(report) = report_key.and_then(|key| sources.reports.get_mut(key)) {
                report.created_at.get_or_insert(time);
                report.audit_seq.get_or_insert(after);
            }
        }
    }
}

async fn artifact_body(
    tx: &mut Transaction<'_, Sqlite>,
    namespace: &str,
    id: &str,
) -> Result<Option<String>> {
    sqlx::query_scalar("SELECT body FROM objects WHERE namespace=? AND kind='artifact' AND id=?")
        .bind(namespace)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(internal)
}

fn is_authority(body: &str, ticket_id: &str) -> bool {
    serde_json::from_str::<Value>(body).is_ok_and(|value| {
        matches!(
            value["schema_version"].as_str(),
            Some(AUTHORITY_V2 | AUTHORITY_V3)
        ) && value["report_id"] == ticket_id
    })
}

/// The engine's view of an external host's complete batch takes the digest of
/// the pair (report, issued authority record). Both are stored as the engine
/// serializes them, so the pair is their bytes as a JSON array.
async fn bind_authority_digests(
    tx: &mut Transaction<'_, Sqlite>,
    sources: &mut Sources,
) -> Result<()> {
    for ((namespace, _), report) in &mut sources.reports {
        if !(report.complete_batch && report.external_host) {
            continue;
        }
        let authority_id = format!("formal-authority-{}", report.ticket_id);
        let Some(authority) = artifact_body(tx, namespace, &authority_id).await? else {
            report.digest_fallback = Some("authority_missing");
            continue;
        };
        if !is_authority(&authority, &report.ticket_id) {
            report.digest_fallback = Some("authority_unreadable");
            continue;
        }
        let envelope = artifact_body(tx, namespace, &report.physical_id)
            .await?
            .ok_or(Error::Internal)?;
        let payload =
            payload_text(&report.physical_id, FORMAL_KIND, &envelope).ok_or(Error::Internal)?;
        report.digest = hash(format!("[{payload},{authority}]").as_bytes());
    }
    Ok(())
}

/// Per candidate, its complete batch report completed last: by completion time,
/// then by audit sequence, then by report id. Releases name no report here.
fn candidate_reports(sources: &Sources, migrated: i64) -> BTreeMap<&Key, (i64, i64, &Key)> {
    let mut latest = BTreeMap::new();
    for (key, report) in &sources.reports {
        if !report.complete_batch {
            continue;
        }
        let Some((candidate, _)) = sources.report_candidate(&key.0, &report.ticket_id) else {
            continue;
        };
        let this = (
            report.created_at.unwrap_or(migrated),
            report.audit_seq.unwrap_or(0),
            key,
        );
        let last = latest.entry(candidate).or_insert(this);
        *last = (*last).max(this);
    }
    latest
}

/// The first that holds: revoked, a release in force, releases none of which
/// is in force, no release. `rejected` is never written. A release's own
/// revoked state has no writer: a revocation reaches it through its sources.
fn candidate_state(revoked: bool, releases: &[String]) -> &'static str {
    let in_force = |state: &String| matches!(state.as_str(), "approved" | "canary" | "active");
    if revoked {
        "revoked"
    } else if releases.iter().any(in_force) {
        "approved"
    } else if releases.is_empty() {
        "pending"
    } else {
        "superseded"
    }
}

/// When the migration that creates the tables ran on this database.
async fn migration_time(tx: &mut Transaction<'_, Sqlite>) -> Result<i64> {
    let time: Option<i64> = sqlx::query_scalar(
        "SELECT CAST(strftime('%s',installed_on) AS INTEGER) FROM _sqlx_migrations
         WHERE version=?",
    )
    .bind(PROJECTION_MIGRATION)
    .fetch_one(&mut **tx)
    .await
    .map_err(internal)?;
    time.ok_or_else(|| Error::Conflict("projection migration time is unreadable".into()))
}

/// Keys in row order: (namespace, time, id), with whether the time is the
/// migration's.
fn ordered<T>(
    items: &BTreeMap<Key, T>,
    time: impl Fn(&T) -> Option<i64>,
    migrated: i64,
) -> Vec<(&Key, &T, i64, bool)> {
    let mut rows: Vec<_> = items
        .iter()
        .map(|(key, item)| {
            (
                key,
                item,
                time(item).unwrap_or(migrated),
                time(item).is_none(),
            )
        })
        .collect();
    rows.sort_by(|a, b| (&a.0.0, a.2, &a.0.1).cmp(&(&b.0.0, b.2, &b.0.1)));
    rows
}

async fn has_row(
    tx: &mut Transaction<'_, Sqlite>,
    sql: &'static str,
    (namespace, id): &Key,
) -> Result<bool> {
    let found: i64 = sqlx::query_scalar(sql)
        .bind(namespace)
        .bind(id)
        .fetch_one(&mut **tx)
        .await
        .map_err(internal)?;
    Ok(found != 0)
}

const HAS_CANDIDATE: &str =
    "SELECT COUNT(*) FROM view_candidate_index WHERE namespace=? AND candidate_id=?";
const HAS_REPORT: &str = "SELECT COUNT(*) FROM view_report_index WHERE namespace=? AND report_id=?";

/// The next free sequence number of one namespace of one table.
async fn next_seq(
    tx: &mut Transaction<'_, Sqlite>,
    seqs: &mut BTreeMap<String, i64>,
    sql: &'static str,
    namespace: &str,
) -> Result<i64> {
    let last = match seqs.get(namespace) {
        Some(last) => *last,
        None => sqlx::query_scalar(sql)
            .bind(namespace)
            .fetch_one(&mut **tx)
            .await
            .map_err(internal)?,
    };
    seqs.insert(namespace.to_owned(), last + 1);
    Ok(last + 1)
}

async fn insert_candidates(
    tx: &mut Transaction<'_, Sqlite>,
    sources: &Sources,
    migrated: i64,
    report: &mut BackfillReport,
) -> Result<()> {
    let mut seqs = BTreeMap::new();
    let latest = candidate_reports(sources, migrated);
    for (key, candidate, time, untimed) in ordered(&sources.candidates, |c| c.created_at, migrated)
    {
        if has_row(tx, HAS_CANDIDATE, key).await? {
            continue;
        }
        let seq = next_seq(
            tx,
            &mut seqs,
            "SELECT COALESCE(MAX(seq),0) FROM view_candidate_index WHERE namespace=?",
            &key.0,
        )
        .await?;
        let releases = sources.releases.get(key).map_or(&[][..], Vec::as_slice);
        let (report_id, report_digest) = latest
            .get(key)
            .and_then(|(_, _, id)| Some((id.1.as_str(), sources.reports.get(*id)?.digest.as_str())))
            .unzip();
        sqlx::query(
            "INSERT INTO view_candidate_index(namespace,seq,candidate_id,parent_digest,
             bundle_digest,edit_manifest_digest,report_id,report_digest,profile_id,
             proposer_actor,state,created_at_ms) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        )
        .bind(&key.0)
        .bind(seq)
        .bind(&key.1)
        .bind(&candidate.parent_digest)
        .bind(&candidate.bundle_digest)
        .bind(&candidate.edit_manifest_digest)
        .bind(report_id)
        .bind(report_digest)
        .bind(&candidate.profile_id)
        .bind(&candidate.proposer_actor)
        .bind(candidate_state(candidate.revoked, releases))
        .bind(time.saturating_mul(1000))
        .execute(&mut **tx)
        .await
        .map_err(internal)?;
        report.candidates.projected += 1;
        if untimed {
            report.untimed.push(ProjectedObject {
                namespace: key.0.clone(),
                class: "candidate",
                id: key.1.clone(),
            });
        }
    }
    Ok(())
}

async fn insert_reports(
    tx: &mut Transaction<'_, Sqlite>,
    sources: &Sources,
    migrated: i64,
    report: &mut BackfillReport,
) -> Result<()> {
    let mut seqs = BTreeMap::new();
    for (key, formal, time, untimed) in ordered(&sources.reports, |r| r.created_at, migrated) {
        if has_row(tx, HAS_REPORT, key).await? {
            continue;
        }
        let seq = next_seq(
            tx,
            &mut seqs,
            "SELECT COALESCE(MAX(seq),0) FROM view_report_index WHERE namespace=?",
            &key.0,
        )
        .await?;
        let env_sig = sources
            .environment_signatures
            .get(key)
            .filter(|sig| !sig.revoked && sig.subject_digest == formal.digest);
        let grader_isolation = env_sig.and_then(|sig| sig.grader_isolation.as_deref());
        let applicable_config_json =
            env_sig.map_or("null", |sig| sig.applicable_config_json.as_str());
        let model_unverified = i64::from(env_sig.is_some_and(|sig| sig.model_unverified));
        let created_at_ms =
            env_sig.map_or_else(|| time.saturating_mul(1000), |sig| sig.created_at_ms);
        sqlx::query(
            "INSERT INTO view_report_index(namespace,seq,report_id,report_digest,record_kind,
             report_kind,verdict,grader_isolation,applicable_config_json,model_unverified,state,created_at_ms)
             VALUES(?,?,?,?,?,'formal',?,?,?,?,?,?)",
        )
        .bind(&key.0)
        .bind(seq)
        .bind(&key.1)
        .bind(&formal.digest)
        .bind(FORMAL_KIND)
        .bind(formal.verdict)
        .bind(grader_isolation)
        .bind(applicable_config_json)
        .bind(model_unverified)
        .bind(if formal.revoked { "revoked" } else { "active" })
        .bind(created_at_ms)
        .execute(&mut **tx)
        .await
        .map_err(internal)?;
        report.reports.projected += 1;
        if let Some(reason) = formal.digest_fallback {
            report.report_only_digests.push(DigestFallback {
                namespace: key.0.clone(),
                report_id: key.1.clone(),
                reason,
            });
        }
        if untimed {
            report.untimed.push(ProjectedObject {
                namespace: key.0.clone(),
                class: "report",
                id: key.1.clone(),
            });
        }
    }
    Ok(())
}

async fn missing_rows(tx: &mut Transaction<'_, Sqlite>, sources: &Sources) -> Result<u64> {
    let mut missing = 0;
    for key in sources.candidates.keys() {
        missing += u64::from(!has_row(tx, HAS_CANDIDATE, key).await?);
    }
    for key in sources.reports.keys() {
        missing += u64::from(!has_row(tx, HAS_REPORT, key).await?);
    }
    Ok(missing)
}

impl Session {
    /// Atomically projects a newly staged candidate into `view_candidate_index`
    /// in the caller's write transaction (plan2:AM-40, plan2:D-74).
    /// Idempotent when a row for `(namespace, candidate_id)` already exists.
    pub async fn project_candidate_staged(
        &mut self,
        ctx: &Context,
        input: &CandidateProjectionInput<'_>,
    ) -> Result<()> {
        identifier(ctx.namespace())?;
        identifier(input.candidate_id)?;
        identifier(input.profile_id)?;
        identifier(input.proposer_actor)?;
        validate_hex64(input.parent_digest, "parent_digest")?;
        validate_hex64(input.bundle_digest, "bundle_digest")?;
        validate_hex64(input.edit_manifest_digest, "edit_manifest_digest")?;
        let key = (ctx.namespace().to_owned(), input.candidate_id.to_owned());
        if has_row(&mut self.tx, HAS_CANDIDATE, &key).await? {
            return Ok(());
        }
        let seq: i64 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(seq),0)+1 FROM view_candidate_index WHERE namespace=?",
        )
        .bind(ctx.namespace())
        .fetch_one(&mut *self.tx)
        .await
        .map_err(internal)?;
        let created_at_ms = self.now_millis()?;
        sqlx::query(
            "INSERT INTO view_candidate_index(namespace,seq,candidate_id,parent_digest,
             bundle_digest,edit_manifest_digest,report_id,report_digest,profile_id,
             proposer_actor,state,created_at_ms) VALUES(?,?,?,?,?,?,NULL,NULL,?,?,'pending',?)",
        )
        .bind(ctx.namespace())
        .bind(seq)
        .bind(input.candidate_id)
        .bind(input.parent_digest)
        .bind(input.bundle_digest)
        .bind(input.edit_manifest_digest)
        .bind(input.profile_id)
        .bind(input.proposer_actor)
        .bind(created_at_ms)
        .execute(&mut *self.tx)
        .await
        .map_err(internal)?;
        Ok(())
    }

    /// Verifies that an existing `view_candidate_index` row agrees with the
    /// candidate bundle's recomputed parent, bundle, and edit-manifest digests
    /// (plan2:AM-40, plan2:D-74). No-op when the row does not exist yet.
    pub async fn verify_candidate_projection_manifest(
        &mut self,
        ctx: &Context,
        candidate_id: &str,
        parent_digest: &str,
        bundle_digest: &str,
        edit_manifest_digest: &str,
    ) -> Result<()> {
        identifier(ctx.namespace())?;
        identifier(candidate_id)?;
        validate_hex64(parent_digest, "parent_digest")?;
        validate_hex64(bundle_digest, "bundle_digest")?;
        validate_hex64(edit_manifest_digest, "edit_manifest_digest")?;
        let row = sqlx::query(
            "SELECT parent_digest,bundle_digest,edit_manifest_digest
             FROM view_candidate_index WHERE namespace=? AND candidate_id=?",
        )
        .bind(ctx.namespace())
        .bind(candidate_id)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(internal)?;
        let Some(row) = row else {
            return Ok(());
        };
        let stored_parent: String = row.try_get("parent_digest").map_err(internal)?;
        let stored_bundle: String = row.try_get("bundle_digest").map_err(internal)?;
        let stored_manifest: String = row.try_get("edit_manifest_digest").map_err(internal)?;
        if stored_parent != parent_digest
            || stored_bundle != bundle_digest
            || stored_manifest != edit_manifest_digest
        {
            return Err(Error::Conflict(
                "candidate projection manifest mismatch".into(),
            ));
        }
        Ok(())
    }

    /// Attaches a completed formal report's id and digest to a candidate's
    /// projection row in the same write transaction (plan2:AM-40, plan2:D-74).
    pub async fn project_candidate_report(
        &mut self,
        ctx: &Context,
        candidate_id: &str,
        report_id: &str,
        report_digest: &str,
    ) -> Result<()> {
        identifier(ctx.namespace())?;
        identifier(candidate_id)?;
        identifier(report_id)?;
        validate_hex64(report_digest, "report_digest")?;
        sqlx::query(
            "UPDATE view_candidate_index SET report_id=?,report_digest=?
             WHERE namespace=? AND candidate_id=?",
        )
        .bind(report_id)
        .bind(report_digest)
        .bind(ctx.namespace())
        .bind(candidate_id)
        .execute(&mut *self.tx)
        .await
        .map_err(internal)?;
        Ok(())
    }

    /// Recomputes a candidate's `view_candidate_index.state` from all stored
    /// releases for that candidate using the same rule as backfill, never
    /// un-revoking a `revoked` row (plan2:AM-40, plan2:D-74).
    pub async fn sync_candidate_projection_state(
        &mut self,
        ctx: &Context,
        candidate_id: &str,
    ) -> Result<()> {
        identifier(ctx.namespace())?;
        identifier(candidate_id)?;
        let current: Option<String> = sqlx::query_scalar(
            "SELECT state FROM view_candidate_index WHERE namespace=? AND candidate_id=?",
        )
        .bind(ctx.namespace())
        .bind(candidate_id)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(internal)?;
        let Some(current) = current else {
            return Ok(());
        };
        if current == "revoked" {
            return Ok(());
        }
        let release_states: Vec<String> = sqlx::query_scalar(
            "SELECT json_extract(body,'$.state') FROM objects
             WHERE namespace=? AND kind='release'
               AND json_extract(body,'$.schema_version')=?
               AND json_extract(body,'$.candidate_id')=?
               AND json_type(body,'$.state')='text'",
        )
        .bind(ctx.namespace())
        .bind(RELEASE)
        .bind(candidate_id)
        .fetch_all(&mut *self.tx)
        .await
        .map_err(internal)?;
        let next = candidate_state(false, &release_states);
        sqlx::query(
            "UPDATE view_candidate_index SET state=?
             WHERE namespace=? AND candidate_id=? AND state <> 'revoked'",
        )
        .bind(next)
        .bind(ctx.namespace())
        .bind(candidate_id)
        .execute(&mut *self.tx)
        .await
        .map_err(internal)?;
        Ok(())
    }

    /// Atomically projects an evaluation report into `view_report_index` in
    /// the caller's write transaction (plan2:AM-40, plan2:D-74). If a row
    /// already exists (for example on late re-derivation of an early-stopped
    /// report), updates its digest and verdict while keeping `seq`,
    /// `created_at_ms`, and any existing `revoked` state intact.
    pub async fn project_report_recorded(
        &mut self,
        ctx: &Context,
        input: &ReportProjectionInput<'_>,
    ) -> Result<()> {
        self.project_report_recorded_inner(ctx, input, None).await
    }

    /// Projects a report with a caller-supplied transaction timestamp in
    /// milliseconds so a report row and its companion environment signature
    /// written inside the same transaction record the exact same clock sample.
    pub async fn project_report_recorded_at(
        &mut self,
        ctx: &Context,
        input: &ReportProjectionInput<'_>,
        created_at_ms: i64,
    ) -> Result<()> {
        if created_at_ms <= 0 {
            return Err(Error::Invalid("created_at_ms must be positive".into()));
        }
        self.project_report_recorded_inner(ctx, input, Some(created_at_ms))
            .await
    }

    async fn project_report_recorded_inner(
        &mut self,
        ctx: &Context,
        input: &ReportProjectionInput<'_>,
        explicit_created_at_ms: Option<i64>,
    ) -> Result<()> {
        identifier(ctx.namespace())?;
        identifier(input.report_id)?;
        validate_hex64(input.report_digest, "report_digest")?;
        if input.record_kind.is_empty() || input.record_kind.len() > 64 {
            return Err(Error::Invalid("record_kind out of bounds".into()));
        }
        if input.verdict.is_empty() || input.verdict.len() > 64 {
            return Err(Error::Invalid("verdict out of bounds".into()));
        }
        if let Some(isolation) = input.grader_isolation
            && isolation != "distinct_uid"
        {
            return Err(Error::Invalid("unsupported grader_isolation".into()));
        }
        if input.applicable_config_json.len() > 8192
            || serde_json::from_str::<Value>(input.applicable_config_json).is_err()
        {
            return Err(Error::Invalid("invalid applicable_config_json".into()));
        }
        let revoked = report_is_revoked_in_tx(
            &mut self.tx,
            ctx.namespace(),
            input.record_kind,
            input.report_id,
        )
        .await?;
        let key = (ctx.namespace().to_owned(), input.report_id.to_owned());
        if has_row(&mut self.tx, HAS_REPORT, &key).await? {
            sqlx::query(
                "UPDATE view_report_index
                 SET report_digest=?,record_kind=?,report_kind=?,verdict=?,
                     grader_isolation=?,applicable_config_json=?,model_unverified=?,
                     state=CASE WHEN state='revoked' OR ? THEN 'revoked' ELSE state END
                 WHERE namespace=? AND report_id=?",
            )
            .bind(input.report_digest)
            .bind(input.record_kind)
            .bind(input.report_kind.as_str())
            .bind(input.verdict)
            .bind(input.grader_isolation)
            .bind(input.applicable_config_json)
            .bind(i64::from(input.model_unverified))
            .bind(i64::from(revoked))
            .bind(ctx.namespace())
            .bind(input.report_id)
            .execute(&mut *self.tx)
            .await
            .map_err(internal)?;
            return Ok(());
        }
        let seq: i64 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(seq),0)+1 FROM view_report_index WHERE namespace=?",
        )
        .bind(ctx.namespace())
        .fetch_one(&mut *self.tx)
        .await
        .map_err(internal)?;
        let created_at_ms = match explicit_created_at_ms {
            Some(ts) => ts,
            None => self.now_millis()?,
        };
        sqlx::query(
            "INSERT INTO view_report_index(namespace,seq,report_id,report_digest,record_kind,
             report_kind,verdict,grader_isolation,applicable_config_json,model_unverified,
             state,created_at_ms) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        )
        .bind(ctx.namespace())
        .bind(seq)
        .bind(input.report_id)
        .bind(input.report_digest)
        .bind(input.record_kind)
        .bind(input.report_kind.as_str())
        .bind(input.verdict)
        .bind(input.grader_isolation)
        .bind(input.applicable_config_json)
        .bind(i64::from(input.model_unverified))
        .bind(if revoked { "revoked" } else { "active" })
        .bind(created_at_ms)
        .execute(&mut *self.tx)
        .await
        .map_err(internal)?;
        Ok(())
    }
}

/// Mirrors backfill's `mark_revoked` check inside the writer's transaction so
/// reports recorded after a tombstone or redaction still project as `revoked`.
async fn report_is_revoked_in_tx(
    tx: &mut Transaction<'_, Sqlite>,
    namespace: &str,
    record_kind: &str,
    report_id: &str,
) -> Result<bool> {
    if record_kind != FORMAL_KIND {
        return upstream_revoked(tx, namespace, &[("artifact".into(), report_id.to_owned())]).await;
    }
    let physical_id = format!("e05-{}", fingerprint(&(FORMAL_KIND, report_id))?);
    let ticket_id = match artifact_body(tx, namespace, &physical_id).await? {
        Some(body) => parse_report(&physical_id, &body)
            .map(|(_, report)| report.ticket_id)
            .unwrap_or_else(|| report_id.to_owned()),
        None => report_id.to_owned(),
    };
    let ticket_physical_id = format!("e05-{}", fingerprint(&(TICKET_KIND, &ticket_id))?);
    let mut roots = vec![
        ("artifact".into(), physical_id),
        ("artifact".into(), ticket_physical_id.clone()),
    ];
    if let Some(ticket_body) = artifact_body(tx, namespace, &ticket_physical_id).await?
        && let Ok(ticket_value) = serde_json::from_str::<Value>(&ticket_body)
        && ticket_value["schema_version"].as_str() == Some(ENVELOPE)
        && ticket_value["record_kind"].as_str() == Some(TICKET_KIND)
    {
        let payload = &ticket_value["payload"];
        let named: BTreeSet<String> = [
            &payload["candidate_digest"],
            &payload["candidate_dependency_binding"]["candidate_id"],
        ]
        .into_iter()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect();
        for cand_id in named {
            let state: Option<String> = sqlx::query_scalar(
                "SELECT state FROM view_candidate_index WHERE namespace=? AND candidate_id=?",
            )
            .bind(namespace)
            .bind(&cand_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(internal)?;
            if state.as_deref() == Some("revoked") {
                return Ok(true);
            }
            roots.push(("artifact".into(), cand_id.clone()));
            roots.push(("candidate".into(), cand_id.clone()));
            let cand_bodies: Vec<String> = sqlx::query_scalar(
                "SELECT body FROM objects WHERE namespace=? AND kind IN ('artifact','candidate') AND id=?",
            )
            .bind(namespace)
            .bind(&cand_id)
            .fetch_all(&mut **tx)
            .await
            .map_err(internal)?;
            for cand_body in cand_bodies {
                if let Ok(cand_value) = serde_json::from_str::<Value>(&cand_body)
                    && let Some(sources) = cand_value["sources"].as_array()
                {
                    for source in sources {
                        if let (Some(kind), Some(id)) =
                            (source["kind"].as_str(), source["id"].as_str())
                        {
                            roots.push((kind.to_owned(), id.to_owned()));
                        }
                    }
                }
            }
        }
    }
    upstream_revoked(tx, namespace, &roots).await
}

/// Extracts the logical `report_id` from a `rsia.typed_artifact_envelope.v1`
/// JSON object representing a formal report or evaluation ticket.
pub(crate) fn report_id_from_envelope(record_kind: &str, value: &Value) -> Option<String> {
    let payload = value.get("payload")?;
    match record_kind {
        FORMAL_KIND => match payload.get("schema_version").and_then(Value::as_str) {
            None => payload.get("ticket_id").and_then(Value::as_str),
            Some(FORMAL_V3) => payload
                .get("result")
                .and_then(|r| r.get("ticket_id"))
                .and_then(Value::as_str),
            Some(FORMAL_DERIVED) => payload.get("report_id").and_then(Value::as_str),
            Some(_) => None,
        }
        .map(str::to_owned),
        TICKET_KIND => payload.get("id").and_then(Value::as_str).map(str::to_owned),
        _ => None,
    }
}

/// Marks a candidate's projection row (and any report row attached to it) as
/// `revoked` inside the revocation cleanup transaction (plan2:AM-40, plan2:D-74).
///
/// Called only when the candidate node itself is cleaned (redacted or revisited
/// as already redacted), never when a preserved release enters the closure from
/// a non-candidate source (such as a holdout-only revocation), matching backfill
/// semantics (`plan2:A1-16`). Between `begin_revoke` (tombstone write) and
/// cleanup completion, `view_candidate_index.state` keeps its pre-revocation
/// value; `state` is a read-only projection column and is never a revocation
/// gate (authoritative revocation checks always read tombstones and upstream
/// closures).
pub(crate) async fn mark_candidate_projection_revoked(
    tx: &mut Transaction<'_, Sqlite>,
    namespace: &str,
    candidate_id: &str,
) -> Result<()> {
    let attached_report: Option<Option<String>> = sqlx::query_scalar(
        "SELECT report_id FROM view_candidate_index WHERE namespace=? AND candidate_id=?",
    )
    .bind(namespace)
    .bind(candidate_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(internal)?;
    sqlx::query(
        "UPDATE view_candidate_index SET state='revoked' WHERE namespace=? AND candidate_id=?",
    )
    .bind(namespace)
    .bind(candidate_id)
    .execute(&mut **tx)
    .await
    .map_err(internal)?;
    if let Some(Some(report_id)) = attached_report {
        mark_report_projection_revoked(tx, namespace, &report_id).await?;
    }
    Ok(())
}

/// Marks a report's projection row as `revoked` inside the revocation cleanup
/// transaction (plan2:AM-40, plan2:D-74).
pub(crate) async fn mark_report_projection_revoked(
    tx: &mut Transaction<'_, Sqlite>,
    namespace: &str,
    report_id: &str,
) -> Result<()> {
    sqlx::query("UPDATE view_report_index SET state='revoked' WHERE namespace=? AND report_id=?")
        .bind(namespace)
        .bind(report_id)
        .execute(&mut **tx)
        .await
        .map_err(internal)?;
    Ok(())
}
