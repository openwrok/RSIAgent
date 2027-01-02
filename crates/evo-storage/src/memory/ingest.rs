//! The write transaction of one trace ingest: identity, idempotency, the version
//! chain, edges and postings (plan2:D-63, plan2:D-64, plan2:A1-05, plan2:A1-13,
//! plan2:RV-47, plan2:RV-66). Extraction and redaction happen before it.
//!
//! It runs in the caller's session inside its own savepoint, so a refusal or a
//! failure of any step leaves every table as it was.
use super::banks::{CountDelta, DiffOp, MemoryBank, admit, is_session_scope};
use super::error::MemoryError;
use super::ids::{content_sha256, extracted_record_id, lineage_id, session_scope_id, thread_id};
use super::tokens::memory_tokens_v1;
use crate::memory::run_archive::{SERVICE_RUN_ARCHIVE_SCHEMA, service_run_archive_body};
use crate::revocation::{
    MAX_UPSTREAM_CLOSURE_NODES, ServiceRunIngress, registered_source_in_tx, service_run_body,
    valid_service_run_source,
};
use crate::{CLOSURE_FROM_ROOTS, Session, Store, internal};
use evo_core::capacity::{
    MAX_CODE_ROUND_PATCH_BYTES, MAX_CODE_ROUNDS, MAX_ECHO_SPANS_BYTES, MemoryLimit,
};
use evo_core::evidence::RevocableSourceKind;
use evo_core::extraction_permit::ExtractionPermit;
use evo_core::{Context, Error, Result, Role, identifier};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::Row;
use std::collections::{BTreeMap, BTreeSet};

type MemoryResult<T> = std::result::Result<T, MemoryError>;

const OPERATION: &str = "memory.ingest_trace";
const TOKENIZER_VERSION: &str = "memory_tokens_v1";
const MAX_CANDIDATES: usize = 16;
const MAX_GAP_REASONS: usize = 64;
const MAX_LABEL_BYTES: usize = 128;
const MAX_INHERITED_BYTES: usize = 1_200;
const MAX_RESPONSE_BYTES: usize = 65_536;
const MAX_STEP_KEY_CHARS: usize = 128;

// Each probe finds the row that would make the bank full.
const INGESTS_FULL: &str =
    "SELECT EXISTS(SELECT 1 FROM memory_ingests WHERE bank_id=? LIMIT 1 OFFSET ?)";
const THREADS_FULL: &str =
    "SELECT EXISTS(SELECT 1 FROM code_threads WHERE bank_id=? LIMIT 1 OFFSET ?)";
// No index of code_rounds starts with the bank, so its threads are walked.
const ROUNDS_FULL: &str = "SELECT EXISTS(SELECT 1 FROM code_threads t CROSS JOIN code_rounds r ON r.thread_id=t.thread_id WHERE t.bank_id=? LIMIT 1 OFFSET ?)";

/// One extracted candidate, already redacted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestCandidate {
    pub signal_sha256: String,
    pub narrative_summary: String,
    pub own_details: Option<String>,
}

/// The workspace diff of one step, its patch already stripped and redacted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeRoundInput {
    pub step_key: String,
    pub pre_tree_sha: String,
    pub post_tree_sha: String,
    /// `pre`, `post` or `none`.
    pub worktree_side: String,
    pub worktree_state_sha256: Option<String>,
    pub patch: String,
    pub original_patch_sha256: String,
    /// Only when the text changed.
    pub redacted_patch_sha256: Option<String>,
    pub exact_replayable: bool,
    pub gap_reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestInput {
    pub bank_id: String,
    pub bank_epoch_id: String,
    pub ingest_id: String,
    pub run_id: String,
    /// Resolved: a session scope already reads `sess:…`.
    pub scope_id: String,
    pub role_tag: String,
    pub payload_sha256: String,
    pub actor_host: String,
    pub actor_host_class: String,
    pub echo_spans_json: String,
    pub echo_spans_truncated: bool,
    pub redactions: BTreeMap<String, u64>,
    pub gap_reasons: Vec<String>,
    /// In priority order, one per signal.
    pub candidates: Vec<IngestCandidate>,
    pub code_round: Option<CodeRoundInput>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IngestStatus {
    Committed,
    NoCandidates,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngestedRecord {
    pub record_id: String,
    pub lineage_id: String,
    pub scope_id: String,
    pub state: String,
    pub supersedes: Option<String>,
    pub content_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngestResponse {
    pub status: IngestStatus,
    pub ingest_id: String,
    pub bank_epoch_id: String,
    pub commit_seq_range: Option<[u64; 2]>,
    pub records: Vec<IngestedRecord>,
    pub thread_id: Option<String>,
    pub round_seq: Option<u64>,
    pub redactions: BTreeMap<String, u64>,
    pub echo_spans_truncated: bool,
    pub gap_reasons: Vec<String>,
    pub replayed: bool,
}

/// The active version a candidate would follow.
struct Previous {
    record_id: String,
    human: bool,
    narrative_summary: Option<String>,
    own_details: Option<String>,
}

/// One record decided on before anything is written.
struct Planned<'a> {
    record_id: String,
    lineage_id: String,
    candidate: &'a IngestCandidate,
    own_details: Option<&'a str>,
    superseded: Option<String>,
    /// `previous: …`; absent for a new or a restarted lineage.
    inherited: Option<String>,
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')
}

fn valid_token(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_LABEL_BYTES && value.bytes().all(is_token_byte)
}

fn valid_ingest_gap_reason(reason: &str) -> bool {
    if reason.is_empty() || reason.len() > MAX_LABEL_BYTES {
        return false;
    }
    if let Some(rest) = reason.strip_prefix("echo_") {
        return match rest.split_once(':') {
            Some((kind, detail)) => {
                !kind.is_empty()
                    && kind.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
                    && valid_token(detail)
            }
            None => !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
        };
    }
    if let Some(rest) = reason
        .strip_prefix("orphan_tool_result:")
        .or_else(|| reason.strip_prefix("candidates_truncated:"))
    {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
    }
    if let Some(rest) = reason
        .strip_prefix("output_tripwire:")
        .or_else(|| reason.strip_prefix("fragment_budget_skipped:"))
    {
        return valid_token(rest);
    }
    false
}

fn valid_code_round_gap_reason(reason: &str) -> bool {
    if reason.is_empty() || reason.len() > MAX_LABEL_BYTES {
        return false;
    }
    match reason.split_once(':') {
        Some((head, tail)) => valid_token(head) && valid_token(tail),
        None => valid_token(reason),
    }
}

fn check_code_round(round: &CodeRoundInput) -> Result<()> {
    let digest =
        |d: &str| d.len() == 64 && d.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let digests = [
        Some(&round.original_patch_sha256),
        round.worktree_state_sha256.as_ref(),
        round.redacted_patch_sha256.as_ref(),
    ];
    let side = round.worktree_side.as_str();
    let valid = (1..=MAX_STEP_KEY_CHARS).contains(&round.step_key.chars().count())
        && matches!(side, "pre" | "post" | "none")
        && (side == "none") == round.worktree_state_sha256.is_none()
        && digests.into_iter().flatten().all(|d| digest(d))
        && !(round.exact_replayable && round.redacted_patch_sha256.is_some())
        && round.gap_reasons.len() <= MAX_GAP_REASONS
        && round
            .gap_reasons
            .iter()
            .all(|reason| valid_code_round_gap_reason(reason));
    if valid {
        Ok(())
    } else {
        Err(Error::Invalid("invalid code round".into()))
    }
}

/// Inputs to the read-only pre-extraction check for `POST /v1/host/memory/ingest_trace`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestPreflightRequest {
    pub bank_id: String,
    pub bank_epoch_id: String,
    pub ingest_id: String,
    pub run_id: String,
    pub scope_id: String,
    pub payload_sha256: String,
    pub actor_host_class: String,
}

/// Outcome of the read-only pre-extraction check (zero writes, no write lock held).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IngestPreflight {
    /// Already committed with the same payload digest; return immediately with `replayed = true`.
    Replayed(IngestResponse),
    /// Eligible for off-lock extraction and the subsequent short write transaction.
    Proceed { resolved_scope_id: String },
}

/// Valid archived service runs reach this check after `valid_service_run_source`
/// admits them; malformed archive-shaped rows are already refused with 404.
fn run_is_archived(run: &Value) -> bool {
    run["schema_version"] == SERVICE_RUN_ARCHIVE_SCHEMA
}

impl Store {
    /// Read-only preflight before off-lock extraction (plan2:D-38, plan2:D-64,
    /// plan2:RV-61, plan2:A1-05, plan2:A1-11). Acquires no SQLite write lock
    /// and closes its read transaction before returning.
    pub async fn preflight_memory_ingest(
        &self,
        ctx: &Context,
        request: &IngestPreflightRequest,
    ) -> MemoryResult<IngestPreflight> {
        ctx.require(&[Role::Host])?;
        identifier(&request.ingest_id)?;
        identifier(&request.run_id)?;
        let mut tx = self
            .pool
            .begin_with("BEGIN DEFERRED")
            .await
            .map_err(internal)?;
        let result = preflight_memory_ingest_in_tx(&mut tx, ctx, request).await;
        let _ = tx.rollback().await;
        result
    }
}

async fn preflight_memory_ingest_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    ctx: &Context,
    request: &IngestPreflightRequest,
) -> MemoryResult<IngestPreflight> {
    let run_body: Option<String> = sqlx::query_scalar(
        "SELECT body FROM objects WHERE namespace=? AND kind='artifact' AND id=?",
    )
    .bind(ctx.namespace())
    .bind(&request.run_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(internal)?;
    let Some(run_body) = run_body else {
        return Err(Error::NotFound.into());
    };
    let run_value: Value = serde_json::from_str(&run_body).map_err(internal)?;
    if !valid_service_run_source(tx, ctx.namespace(), &request.run_id, &run_value).await? {
        return Err(Error::NotFound.into());
    }
    let run_host_class = if let Some(run) = service_run_body(&run_value) {
        run.host_class
    } else if let Some(archived) = service_run_archive_body(&run_value) {
        archived.host_class
    } else {
        return Err(Error::NotFound.into());
    };
    if run_host_class.as_deref() != Some(request.actor_host_class.as_str()) {
        return Err(Error::NotFound.into());
    }
    let bank_row = sqlx::query(
        "SELECT bank_epoch_id, state, extraction_enabled FROM memory_banks WHERE bank_id=? AND namespace=?",
    )
    .bind(&request.bank_id)
    .bind(ctx.namespace())
    .fetch_optional(&mut **tx)
    .await
    .map_err(internal)?;
    let Some(bank_row) = bank_row else {
        return Err(Error::NotFound.into());
    };
    let bank_epoch_id: String = bank_row.try_get("bank_epoch_id").map_err(internal)?;
    let bank_state: String = bank_row.try_get("state").map_err(internal)?;
    let extraction_enabled: bool = bank_row.try_get("extraction_enabled").map_err(internal)?;
    if bank_epoch_id != request.bank_epoch_id {
        return Err(MemoryError::refused("epoch_mismatch"));
    }
    let existing: Option<(String, String)> = sqlx::query_as(
        "SELECT payload_sha256, first_response_json FROM memory_ingests WHERE bank_id=? AND bank_epoch_id=? AND ingest_id=?",
    )
    .bind(&request.bank_id)
    .bind(&request.bank_epoch_id)
    .bind(&request.ingest_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(internal)?;
    if let Some((payload_sha256, stored)) = existing {
        if payload_sha256 != request.payload_sha256 {
            return Err(MemoryError::refused("ingest_payload_mismatch"));
        }
        let mut first: IngestResponse = serde_json::from_str(&stored).map_err(internal)?;
        first.replayed = true;
        return Ok(IngestPreflight::Replayed(first));
    }
    if run_is_archived(&run_value) {
        return Err(MemoryError::refused("run_archived"));
    }
    if bank_state == "archived" {
        return Err(MemoryError::refused("bank_archived"));
    }
    if !extraction_enabled {
        return Err(MemoryError::refused("extraction_disabled"));
    }
    let resolved_scope_id = if request.scope_id == "@session" {
        let Some(owner) = run_value["owner"].as_str().filter(|s| !s.is_empty()) else {
            return Err(MemoryError::refused("session_scope_unavailable"));
        };
        let Some(session_id) = run_value["session_id"].as_str().filter(|s| !s.is_empty()) else {
            return Err(MemoryError::refused("session_scope_unavailable"));
        };
        session_scope_id(ctx.namespace(), owner, session_id)?
    } else {
        request.scope_id.clone()
    };
    Ok(IngestPreflight::Proceed { resolved_scope_id })
}

pub(super) fn has_indexable_tokens(texts: [Option<&str>; 3]) -> bool {
    let body = texts.into_iter().flatten().collect::<Vec<_>>().join("\n");
    memory_tokens_v1(&body).doc_len > 0
}

pub(super) fn inherited_block(previous_summary: &str) -> String {
    let mut block = format!("previous: {previous_summary}");
    let mut end = block.len().min(MAX_INHERITED_BYTES);
    while !block.is_char_boundary(end) {
        end -= 1;
    }
    block.truncate(end);
    block
}

/// Validates `echo_spans_json` as a JSON array and bounds it to
/// `MAX_ECHO_SPANS_BYTES` by dropping whole trailing elements deterministically
/// (plan2:A1-05, plan2:A1-13).
fn bound_echo_spans_json(raw: &str, already_truncated: bool) -> Result<(String, bool)> {
    let items: Vec<Value> = serde_json::from_str(raw)
        .map_err(|_| Error::Invalid("echo_spans_json: expected a JSON array".into()))?;
    if raw.len() <= MAX_ECHO_SPANS_BYTES {
        return Ok((raw.to_owned(), already_truncated));
    }
    let mut out = String::from("[");
    let mut truncated = already_truncated;
    for item in items {
        let element = serde_json::to_string(&item).map_err(internal)?;
        let comma = usize::from(out.len() > 1);
        if out.len() + comma + element.len() + 1 > MAX_ECHO_SPANS_BYTES {
            truncated = true;
            break;
        }
        if comma == 1 {
            out.push(',');
        }
        out.push_str(&element);
    }
    out.push(']');
    Ok((out, truncated))
}

impl Session {
    /// Persist extracted memory records in one short write transaction
    /// (`plan2:D-36`, `plan2:D-37`, `plan2:D-38`, `plan2:D-40`, `plan2:A1-08`).
    ///
    /// Consumes one [`ExtractionPermit`] by value so production callers can
    /// reach storage writes only when `EXTRACTION_RULES_FINAL` is `true`
    /// (`plan2:D-39`, `plan2:A1-07`).
    ///
    /// Calling contract (`plan2:D-38`): `Store::session` (`begin`),
    /// `ingest_memory_trace`, and `Session::commit` must run inside the same
    /// timeout future so a timeout drops the `Session` (rolling back the
    /// transaction) and never commits after the deadline expires.
    pub async fn ingest_memory_trace(
        &mut self,
        permit: ExtractionPermit,
        ctx: &Context,
        input: &IngestInput,
    ) -> MemoryResult<IngestResponse> {
        let _ = permit;
        self.savepoint("SAVEPOINT memory_ingest").await?;
        let outcome = self.ingest_steps(ctx, input).await;
        if outcome.is_err() {
            self.savepoint("ROLLBACK TO memory_ingest").await?;
        }
        self.savepoint("RELEASE memory_ingest").await?;
        outcome
    }

    pub(super) async fn savepoint(&mut self, statement: &'static str) -> Result<()> {
        sqlx::query(statement)
            .execute(&mut *self.tx)
            .await
            .map_err(internal)?;
        Ok(())
    }

    async fn ingest_steps(
        &mut self,
        ctx: &Context,
        input: &IngestInput,
    ) -> MemoryResult<IngestResponse> {
        ctx.require(&[Role::Host])?;
        identifier(&input.ingest_id)?;
        let signals: BTreeSet<&str> = input
            .candidates
            .iter()
            .map(|c| c.signal_sha256.as_str())
            .collect();
        if input.candidates.len() > MAX_CANDIDATES || signals.len() != input.candidates.len() {
            return Err(
                Error::Invalid("candidates: expected at most 16, one per signal".into()).into(),
            );
        }

        if input.gap_reasons.len() > MAX_GAP_REASONS
            || !input
                .gap_reasons
                .iter()
                .all(|reason| valid_ingest_gap_reason(reason))
        {
            return Err(Error::Invalid("invalid gap_reasons".into()).into());
        }
        if !input.redactions.keys().all(|key| valid_token(key)) {
            return Err(Error::Invalid("invalid redactions".into()).into());
        }
        if let Some(round) = &input.code_round {
            check_code_round(round)?;
        }
        let (echo_spans_json, echo_spans_truncated) =
            bound_echo_spans_json(&input.echo_spans_json, input.echo_spans_truncated)?;

        // Single-identity mode (runs without host_class) cannot write memory
        // until the actor_host_class contract is settled; keep returning 404.
        let run_value: Value = self.need(ctx, "artifact", &input.run_id).await?;
        if !valid_service_run_source(&mut self.tx, ctx.namespace(), &input.run_id, &run_value)
            .await?
        {
            return Err(Error::NotFound.into());
        }
        let (run_host_class, source_ingress) = if let Some(run) = service_run_body(&run_value) {
            (run.host_class, run.ingress.map(ServiceRunIngress::as_str))
        } else if let Some(archived) = service_run_archive_body(&run_value) {
            (
                archived.host_class,
                archived.ingress.map(ServiceRunIngress::as_str),
            )
        } else {
            return Err(Error::NotFound.into());
        };
        if run_host_class.as_deref() != Some(input.actor_host_class.as_str()) {
            return Err(Error::NotFound.into());
        }
        let bank = self.memory_bank(ctx, &input.bank_id).await?;
        if bank.bank_epoch_id != input.bank_epoch_id {
            return Err(MemoryError::refused("epoch_mismatch"));
        }
        if let Some(first) = self.first_ingest_response(input).await? {
            return Ok(first);
        }
        if run_is_archived(&run_value) {
            return Err(MemoryError::refused("run_archived"));
        }
        if bank.archived {
            return Err(MemoryError::refused("bank_archived"));
        }
        if !bank.extraction_enabled {
            return Err(MemoryError::refused("extraction_disabled"));
        }
        let run_root = ("artifact", input.run_id.as_str());
        // A closure too large to walk cannot be shown to be free of revocation.
        if !self
            .closure_below(ctx, &[run_root], MAX_UPSTREAM_CLOSURE_NODES as u64 + 1)
            .await?
        {
            return Err(MemoryError::refused("memory_closure_limit"));
        }
        self.require_unrevoked(ctx, run_root).await?;
        self.admit_ingest_row(&bank.bank_id).await?;

        let mut gap_reasons = input.gap_reasons.clone();
        let planned = self
            .plan_records(ctx, &bank, input, &mut gap_reasons)
            .await?;
        self.write_ingest(
            ctx,
            input,
            source_ingress,
            planned,
            gap_reasons,
            &echo_spans_json,
            echo_spans_truncated,
        )
        .await
    }

    async fn first_ingest_response(
        &mut self,
        input: &IngestInput,
    ) -> MemoryResult<Option<IngestResponse>> {
        let row: Option<(String, String)> = sqlx::query_as(
            "SELECT payload_sha256, first_response_json FROM memory_ingests WHERE bank_id=? AND bank_epoch_id=? AND ingest_id=?",
        )
        .bind(&input.bank_id)
        .bind(&input.bank_epoch_id)
        .bind(&input.ingest_id)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(internal)?;
        let Some((payload_sha256, stored)) = row else {
            return Ok(None);
        };
        if payload_sha256 != input.payload_sha256 {
            return Err(MemoryError::refused("ingest_payload_mismatch"));
        }
        let mut first: IngestResponse = serde_json::from_str(&stored).map_err(internal)?;
        first.replayed = true;
        Ok(Some(first))
    }

    /// No counter column holds these numbers: a probe steps over key indexes
    /// instead of counting the rows.
    async fn bank_holds(&mut self, probe: &'static str, bank_id: &str, bound: u64) -> Result<bool> {
        let Some(offset) = bound.checked_sub(1) else {
            return Ok(true);
        };
        sqlx::query_scalar(probe)
            .bind(bank_id)
            .bind(i64::try_from(offset).map_err(internal)?)
            .fetch_one(&mut *self.tx)
            .await
            .map_err(internal)
    }

    async fn admit_ingest_row(&mut self, bank_id: &str) -> MemoryResult<()> {
        let bound = MemoryLimit::Ingests.limit();
        if self.bank_holds(INGESTS_FULL, bank_id, bound).await? {
            admit(MemoryLimit::Ingests, bound, bound, 1)?;
        }
        Ok(())
    }

    /// Appends the round to the thread of its step and returns both, or `None`
    /// with nothing written when the patch or the bank is at a limit. An
    /// existing thread is left as it is.
    async fn write_code_round(
        &mut self,
        input: &IngestInput,
        round: &CodeRoundInput,
        record_id: Option<&str>,
        now: i64,
    ) -> Result<Option<(String, u64)>> {
        let bank_id = input.bank_id.as_str();
        if round.patch.len() > MAX_CODE_ROUND_PATCH_BYTES
            || self
                .bank_holds(ROUNDS_FULL, bank_id, MAX_CODE_ROUNDS)
                .await?
        {
            return Ok(None);
        }
        let existing: Option<String> = sqlx::query_scalar(
            "SELECT thread_id FROM code_threads WHERE bank_id=? AND run_id=? AND step_key=?",
        )
        .bind(bank_id)
        .bind(&input.run_id)
        .bind(&round.step_key)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(internal)?;
        let thread = match existing {
            Some(thread) => thread,
            None => {
                let bound = self.limits().code_threads;
                if self.bank_holds(THREADS_FULL, bank_id, bound).await? {
                    return Ok(None);
                }
                let thread = thread_id(bank_id, &input.run_id, &round.step_key)?;
                sqlx::query(
                    "INSERT INTO code_threads(thread_id,bank_id,run_id,step_key,scope_id,state,created_at_ms) VALUES(?,?,?,?,?,'open',?)",
                )
                .bind(&thread)
                .bind(bank_id)
                .bind(&input.run_id)
                .bind(&round.step_key)
                .bind(&input.scope_id)
                .bind(now)
                .execute(&mut *self.tx)
                .await
                .map_err(internal)?;
                thread
            }
        };
        let round_seq: i64 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(round_seq),0)+1 FROM code_rounds WHERE thread_id=?",
        )
        .bind(&thread)
        .fetch_one(&mut *self.tx)
        .await
        .map_err(internal)?;
        sqlx::query(
            "INSERT INTO code_rounds(thread_id,bank_id,round_seq,record_id,pre_tree_sha,post_tree_sha,worktree_side,worktree_state_sha256,original_patch_sha256,redacted_patch_sha256,patch_blob,exact_replayable,gap_reasons_json,recorded_at_ms) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        )
        .bind(&thread)
        .bind(bank_id)
        .bind(round_seq)
        .bind(record_id)
        .bind(&round.pre_tree_sha)
        .bind(&round.post_tree_sha)
        .bind(&round.worktree_side)
        .bind(&round.worktree_state_sha256)
        .bind(&round.original_patch_sha256)
        .bind(&round.redacted_patch_sha256)
        .bind(round.patch.as_bytes())
        .bind(round.exact_replayable)
        .bind(serde_json::to_string(&round.gap_reasons).map_err(internal)?)
        .bind(now)
        .execute(&mut *self.tx)
        .await
        .map_err(internal)?;
        Ok(Some((thread, u64::try_from(round_seq).map_err(internal)?)))
    }

    /// Whether the upstream closure of `roots` has fewer than `limit` nodes, so
    /// that a record depending on them stays within it.
    pub(super) async fn closure_below(
        &mut self,
        ctx: &Context,
        roots: &[(&str, &str)],
        limit: u64,
    ) -> Result<bool> {
        // Audited: the text interpolates only a constant; every value is bound.
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "{CLOSURE_FROM_ROOTS} SELECT id FROM closure"
        )))
        .bind(serde_json::to_string(roots).map_err(internal)?)
        .bind(ctx.namespace())
        .bind(i64::try_from(limit).map_err(internal)?)
        .fetch_all(&mut *self.tx)
        .await
        .map_err(internal)?;
        Ok((rows.len() as u64) < limit)
    }

    pub(super) async fn is_revoked(&mut self, ctx: &Context, root: (&str, &str)) -> Result<bool> {
        let roots = [(root.0.to_string(), root.1.to_string())];
        Ok(self
            .revocation_upstream(ctx, &roots, MAX_UPSTREAM_CLOSURE_NODES)
            .await?
            .is_some())
    }

    async fn require_unrevoked(&mut self, ctx: &Context, root: (&str, &str)) -> MemoryResult<()> {
        if self.is_revoked(ctx, root).await? {
            Err(MemoryError::refused("source_revoked"))
        } else {
            Ok(())
        }
    }

    /// A revocation tombstone is keyed by id alone: no record is written under
    /// the id of a tombstone, readable or not, or of another registered source
    /// (plan2:D-104).
    pub(super) async fn require_untaken_record_id(
        &mut self,
        ctx: &Context,
        id: &str,
    ) -> Result<()> {
        let taken = |by: &str| {
            Error::Conflict(format!(
                "memory record {id} cannot be written: {by} already has this id"
            ))
        };
        let tombstone: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM objects WHERE namespace=? AND kind='tombstone' AND id=?)",
        )
        .bind(ctx.namespace())
        .bind(id)
        .fetch_one(&mut *self.tx)
        .await
        .map_err(internal)?;
        if tombstone {
            return Err(taken("a revocation tombstone"));
        }
        for kind in [
            RevocableSourceKind::TrustedRun,
            RevocableSourceKind::ImportSource,
        ] {
            if registered_source_in_tx(&mut self.tx, ctx.namespace(), kind, id).await? {
                return Err(taken("a registered source"));
            }
        }
        Ok(())
    }

    async fn active_version(
        &mut self,
        bank_id: &str,
        lineage_id: &str,
    ) -> Result<Option<Previous>> {
        let row = sqlx::query(
            "SELECT record_id,origin,narrative_summary,own_details FROM memory_records WHERE bank_id=? AND lineage_id=? AND state='active'",
        )
        .bind(bank_id)
        .bind(lineage_id)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(internal)?;
        row.map(|row| {
            Ok(Previous {
                record_id: row.try_get("record_id").map_err(internal)?,
                human: row.try_get::<String, _>("origin").map_err(internal)? == "human",
                narrative_summary: row.try_get("narrative_summary").map_err(internal)?,
                own_details: row.try_get("own_details").map_err(internal)?,
            })
        })
        .transpose()
    }

    /// Decides every candidate and writes nothing, so that each refusal of the
    /// whole ingest comes before the first write.
    async fn plan_records<'a>(
        &mut self,
        ctx: &Context,
        bank: &MemoryBank,
        input: &'a IngestInput,
        gap_reasons: &mut Vec<String>,
    ) -> MemoryResult<Vec<Planned<'a>>> {
        let limits = self.limits();
        let (layer, active, bound) = if is_session_scope(&input.scope_id) {
            (
                MemoryLimit::ActiveRecordsSession,
                bank.session_active_count,
                limits.active_session_records,
            )
        } else {
            (
                MemoryLimit::ActiveRecordsShared,
                bank.active_count - bank.session_active_count,
                limits.active_shared_records,
            )
        };
        let run_root = ("artifact", input.run_id.as_str());
        let mut planned = Vec::new();
        let (mut new_lineages, mut over_capacity) = (0u64, 0u64);
        for candidate in &input.candidates {
            let signal = &candidate.signal_sha256;
            let lineage = lineage_id(&bank.bank_id, &input.scope_id, signal)?;
            let own_details = candidate.own_details.as_deref().filter(|d| !d.is_empty());
            let previous = self.active_version(&bank.bank_id, &lineage).await?;
            match &previous {
                Some(old)
                    if old.narrative_summary.as_deref()
                        == Some(candidate.narrative_summary.as_str())
                        && old.own_details.as_deref() == own_details =>
                {
                    continue;
                }
                Some(old) if old.human => {
                    gap_reasons.push(format!("human_record_protected:{}", old.record_id));
                    continue;
                }
                None if active + new_lineages >= bound => {
                    over_capacity += 1;
                    continue;
                }
                None => new_lineages += 1,
                Some(_) => {}
            }
            let mut inherited = None;
            if let Some(old) = &previous {
                let old_root = ("memory_record", old.record_id.as_str());
                if self
                    .closure_below(ctx, &[run_root, old_root], limits.record_upstream_nodes)
                    .await?
                    && !self.is_revoked(ctx, old_root).await?
                {
                    inherited = old.narrative_summary.as_deref().map(inherited_block);
                } else {
                    gap_reasons.push(format!("lineage_restarted:{lineage}"));
                }
            }
            if inherited.is_none()
                && !self
                    .closure_below(ctx, &[run_root], limits.record_upstream_nodes)
                    .await?
            {
                return Err(MemoryError::refused("memory_closure_limit"));
            }
            let record_id =
                extracted_record_id(&bank.bank_id, &bank.bank_epoch_id, &input.ingest_id, signal)?;
            self.require_untaken_record_id(ctx, &record_id).await?;
            planned.push(Planned {
                record_id,
                lineage_id: lineage,
                candidate,
                own_details,
                superseded: previous.map(|old| old.record_id),
                inherited,
            });
        }
        if over_capacity > 0 {
            if planned.is_empty() {
                admit(
                    layer,
                    active,
                    bound,
                    i64::try_from(over_capacity).map_err(internal)?,
                )?;
            }
            gap_reasons.push(format!("active_capacity_skipped:{over_capacity}"));
        }
        Ok(planned)
    }

    #[allow(clippy::too_many_arguments)]
    async fn write_ingest(
        &mut self,
        ctx: &Context,
        input: &IngestInput,
        source_ingress: Option<&str>,
        planned: Vec<Planned<'_>>,
        mut gap_reasons: Vec<String>,
        echo_spans_json: &str,
        echo_spans_truncated: bool,
    ) -> MemoryResult<IngestResponse> {
        let now = self.now_millis()?;
        let mut commit_seq_range = None;
        let mut records = Vec::with_capacity(planned.len());
        if !planned.is_empty() {
            let written = planned.len() as u64;
            let new_lineages = planned.iter().filter(|p| p.superseded.is_none()).count();
            let new_lineages = i64::try_from(new_lineages).map_err(internal)?;
            let delta = CountDelta {
                records: i64::try_from(written).map_err(internal)?,
                active: new_lineages,
                session_active: if is_session_scope(&input.scope_id) {
                    new_lineages
                } else {
                    0
                },
            };
            let sequence = self
                .advance_bank(ctx.namespace(), &input.bank_id, DiffOp::Add, written, delta)
                .await?;
            commit_seq_range = Some([*sequence.start(), *sequence.end()]);
            for (seq, record) in sequence.zip(&planned) {
                records.push(self.write_record(ctx, input, record, seq, now).await?);
            }
        }
        let mut attached = None;
        if let Some(round) = &input.code_round {
            let first = records.first().map(|r| r.record_id.as_str());
            attached = self.write_code_round(input, round, first, now).await?;
            if attached.is_none() {
                gap_reasons.push("code_round_skipped".into());
            }
        }
        let (thread_id, round_seq) = attached.unzip();
        let response = IngestResponse {
            status: if records.is_empty() {
                IngestStatus::NoCandidates
            } else {
                IngestStatus::Committed
            },
            ingest_id: input.ingest_id.clone(),
            bank_epoch_id: input.bank_epoch_id.clone(),
            commit_seq_range,
            records,
            thread_id,
            round_seq,
            redactions: input.redactions.clone(),
            echo_spans_truncated,
            gap_reasons,
            replayed: false,
        };
        let stored = serde_json::to_value(&response)
            .map_err(internal)?
            .to_string();
        if stored.len() > MAX_RESPONSE_BYTES {
            return Err(Error::Invalid("ingest response exceeds 65536 bytes".into()).into());
        }
        let written: Vec<&str> = response
            .records
            .iter()
            .map(|r| r.record_id.as_str())
            .collect();
        sqlx::query(
            "INSERT INTO memory_ingests(bank_id,bank_epoch_id,ingest_id,actor_host,actor_host_class,source_ingress,run_id,scope_id,role_tag,payload_sha256,candidate_ids_json,echo_spans_json,echo_spans_truncated,status,first_response_json,recorded_at_ms) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        )
        .bind(&input.bank_id)
        .bind(&input.bank_epoch_id)
        .bind(&input.ingest_id)
        .bind(&input.actor_host)
        .bind(&input.actor_host_class)
        .bind(source_ingress)
        .bind(&input.run_id)
        .bind(&input.scope_id)
        .bind(&input.role_tag)
        .bind(&input.payload_sha256)
        .bind(serde_json::to_string(&written).map_err(internal)?)
        .bind(echo_spans_json)
        .bind(echo_spans_truncated)
        .bind(if response.records.is_empty() {
            "no_candidates"
        } else {
            "committed"
        })
        .bind(&stored)
        .bind(now)
        .execute(&mut *self.tx)
        .await
        .map_err(internal)?;
        self.audit(ctx, OPERATION, &input.ingest_id).await?;
        Ok(response)
    }

    /// One posting row per term of the three texts of a record; returns how
    /// many.
    pub(super) async fn write_postings(
        &mut self,
        bank_id: &str,
        record_id: &str,
        texts: [Option<&str>; 3],
    ) -> Result<usize> {
        // A line break keeps a token from spanning two fields.
        let body = texts.into_iter().flatten().collect::<Vec<_>>().join("\n");
        let tokens = memory_tokens_v1(&body);
        for (token, term_freq) in &tokens.terms {
            sqlx::query(
                "INSERT INTO memory_token_postings(bank_id,token,record_id,term_freq,doc_len,tokenizer_version) VALUES(?,?,?,?,?,?)",
            )
            .bind(bank_id)
            .bind(token)
            .bind(record_id)
            .bind(term_freq)
            .bind(tokens.doc_len)
            .bind(TOKENIZER_VERSION)
            .execute(&mut *self.tx)
            .await
            .map_err(internal)?;
        }
        Ok(tokens.terms.len())
    }

    /// The old version leaves `active` before the new one is inserted.
    async fn write_record(
        &mut self,
        ctx: &Context,
        input: &IngestInput,
        record: &Planned<'_>,
        seq: u64,
        now: i64,
    ) -> MemoryResult<IngestedRecord> {
        let seq = i64::try_from(seq).map_err(internal)?;
        if let Some(old) = &record.superseded {
            let changed = sqlx::query(
                "UPDATE memory_records SET state='superseded', ended_seq=? WHERE bank_id=? AND record_id=? AND state='active'",
            )
            .bind(seq)
            .bind(&input.bank_id)
            .bind(old)
            .execute(&mut *self.tx)
            .await
            .map_err(internal)?
            .rows_affected();
            if changed != 1 {
                return Err(MemoryError::refused("memory_lineage_conflict"));
            }
        }
        let summary = record.candidate.narrative_summary.as_str();
        let inherited = record.inherited.as_deref();
        let digest = content_sha256(Some(summary), record.own_details, inherited)?;
        let parent = record.superseded.as_ref().filter(|_| inherited.is_some());
        sqlx::query(
            "INSERT INTO memory_records(record_id,bank_id,lineage_id,signal_sha256,parent_record_id,scope_id,kind,state,narrative_summary,own_details,inherited_details_block,content_sha256,run_id,ingest_id,commit_seq,created_at_ms) VALUES(?,?,?,?,?,?,'working_fact','active',?,?,?,?,?,?,?,?)",
        )
        .bind(&record.record_id)
        .bind(&input.bank_id)
        .bind(&record.lineage_id)
        .bind(&record.candidate.signal_sha256)
        .bind(parent)
        .bind(&input.scope_id)
        .bind(summary)
        .bind(record.own_details)
        .bind(inherited)
        .bind(&digest)
        .bind(&input.run_id)
        .bind(&input.ingest_id)
        .bind(seq)
        .bind(now)
        .execute(&mut *self.tx)
        .await
        .map_err(internal)?;
        sqlx::query(
            "INSERT INTO memory_diff_events(bank_id,commit_seq,op,record_id,actor,payload_sha256,occurred_at_ms) VALUES(?,?,?,?,?,?,?)",
        )
        .bind(&input.bank_id)
        .bind(seq)
        .bind(if record.superseded.is_some() {
            "update"
        } else {
            "add"
        })
        .bind(&record.record_id)
        .bind(&input.actor_host)
        .bind(&input.payload_sha256)
        .bind(now)
        .execute(&mut *self.tx)
        .await
        .map_err(internal)?;
        self.put_edge(
            ctx,
            "memory_record",
            &record.record_id,
            "artifact",
            &input.run_id,
        )
        .await?;
        if let Some(parent) = parent {
            self.put_edge(
                ctx,
                "memory_record",
                &record.record_id,
                "memory_record",
                parent,
            )
            .await?;
        }
        self.write_postings(
            &input.bank_id,
            &record.record_id,
            [Some(summary), record.own_details, inherited],
        )
        .await?;
        Ok(IngestedRecord {
            record_id: record.record_id.clone(),
            lineage_id: record.lineage_id.clone(),
            scope_id: input.scope_id.clone(),
            state: "active".into(),
            supersedes: record.superseded.clone(),
            content_sha256: digest,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;
    use crate::memory::banks::{CreateBankRequest, DataUse, InstanceKind};
    use evo_core::capacity::{MAX_CODE_THREADS, MAX_MEMORY_INGESTS};

    #[test]
    fn inherited_block_is_cut_at_a_character_boundary() {
        assert_eq!(inherited_block("a fact"), "previous: a fact");
        let long = inherited_block(&"中".repeat(500));
        assert_eq!(long.len(), 1_198);
        assert!(long.starts_with("previous: 中") && long.ends_with('中'));
    }

    /// The plan of each probe, and its time on a bank one row short of full.
    /// The time is printed, not judged.
    #[tokio::test]
    async fn limit_probes_search_key_indexes() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("rsia.sqlite3")).await.unwrap();
        let mut session = store.session().await.unwrap();
        let request = CreateBankRequest {
            request_key: "create".into(),
            repo_id: "repo".into(),
            bank_label: "main".into(),
            data_use: DataUse::Development,
        };
        let admin = Context::new("n", "admin", Role::Admin).unwrap();
        let bank = session
            .create_memory_bank(&admin, InstanceKind::PersistentDev, &request)
            .await
            .unwrap();
        let (id, epoch) = (&bank.bank_id, &bank.bank_epoch_id);
        let numbers = |last: u64| {
            format!("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<{last})")
        };
        let digest = "a".repeat(64);
        let seed = [
            format!(
                "{} INSERT INTO memory_ingests(bank_id,bank_epoch_id,ingest_id,actor_host,actor_host_class,run_id,scope_id,role_tag,payload_sha256,candidate_ids_json,status,first_response_json,recorded_at_ms) SELECT '{id}','{epoch}','i'||i,'h','claude','r','project','coder','{digest}','[]','no_candidates','{{}}',0 FROM n",
                numbers(MAX_MEMORY_INGESTS - 1)
            ),
            format!(
                "{} INSERT INTO code_threads(thread_id,bank_id,run_id,step_key,scope_id,state,created_at_ms) SELECT 'thr_'||printf('%032d',i),'{id}','r','s'||i,'project','open',0 FROM n",
                numbers(MAX_CODE_THREADS - 1)
            ),
            // One round per thread is the longest walk of the rounds probe.
            format!(
                "INSERT INTO code_rounds(thread_id,bank_id,round_seq,pre_tree_sha,post_tree_sha,original_patch_sha256,exact_replayable,gap_reasons_json,recorded_at_ms) SELECT thread_id,bank_id,1,'1','2','{digest}',1,'[]',0 FROM code_threads LIMIT {}",
                MAX_CODE_ROUNDS - 1
            ),
        ];
        for sql in seed {
            sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
                .execute(&mut *session.tx)
                .await
                .unwrap();
        }
        for (probe, bound, searches) in [
            (
                INGESTS_FULL,
                MAX_MEMORY_INGESTS,
                &["SEARCH memory_ingests USING COVERING INDEX"][..],
            ),
            (
                THREADS_FULL,
                MAX_CODE_THREADS,
                &["SEARCH code_threads USING COVERING INDEX"][..],
            ),
            // The bank's index of code_threads does not hold the thread id.
            (
                ROUNDS_FULL,
                MAX_CODE_ROUNDS,
                &["SEARCH t USING INDEX", "SEARCH r USING COVERING INDEX"][..],
            ),
        ] {
            let plan = sqlx::query(sqlx::AssertSqlSafe(format!("EXPLAIN QUERY PLAN {probe}")))
                .bind(id)
                .bind(1_i64)
                .fetch_all(&mut *session.tx)
                .await
                .unwrap();
            let plan: Vec<String> = plan.iter().map(|row| row.get("detail")).collect();
            for search in searches {
                assert!(plan.iter().any(|line| line.starts_with(search)), "{plan:?}");
            }
            assert!(
                !plan
                    .iter()
                    .any(|line| line.starts_with("SCAN") && !line.starts_with("SCAN CONSTANT")),
                "{plan:?}"
            );
            let started = std::time::Instant::now();
            assert!(!session.bank_holds(probe, id, bound).await.unwrap());
            println!(
                "probe over {} rows: {:?} {plan:?}",
                bound - 1,
                started.elapsed()
            );
            assert!(session.bank_holds(probe, id, bound - 1).await.unwrap());
        }
    }
}
