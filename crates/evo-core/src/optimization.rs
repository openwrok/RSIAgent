//! Pure G1 skill-optimization contracts. These records never approve or activate a skill.

use crate::contract::{AppliedReceipt, CapabilityLevel, SkillSnapshot};
use crate::evidence::{EvidenceSet, ExecutionAttestation, Purpose, TaskOrigin};
use crate::skill_edit::{
    EvidenceClosure, EvidenceRef, ExactAnchor, SkillTextEdit, SkillTextField, TextEditOperation,
};
use crate::{Error, Result, fingerprint, hash, identifier, text};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_REFLECTION_BATCHES: usize = 2;
pub const MAX_TRACES_PER_BATCH: usize = 8;
pub const MAX_SUGGESTIONS: usize = 8;
pub const MAX_FINAL_EDITS: usize = 4;

pub const FAILURE_BATCH_ID: &str = "reflection-failure";
pub const SUCCESS_BATCH_ID: &str = "reflection-success";

/// What the model may use of an identifier's 128 bytes: the engine prefixes
/// each suggestion id with its batch id and a `:`.
pub const MAX_MODEL_SUGGESTION_ID_BYTES: usize = {
    let longest = if FAILURE_BATCH_ID.len() > SUCCESS_BATCH_ID.len() {
        FAILURE_BATCH_ID.len()
    } else {
        SUCCESS_BATCH_ID.len()
    };
    128 - longest - 1
};
// The output contract sent to the model states this number.
const _: () = assert!(MAX_MODEL_SUGGESTION_ID_BYTES == 109);

fn validate_digest(value: &str, name: &str) -> Result<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(Error::Invalid(format!("{name} must be a lowercase sha256")));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkillFailureKind {
    NotSelected,
    NotAttached,
    ContextMismatch,
    ExecutionLapse,
    SkillDefect,
    EnvironmentOrCapability,
    Uncertain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectionEvidence {
    Selected,
    NotSelected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleHypothesisKind {
    Missing,
    Incorrect,
    Ambiguous,
    NotFollowed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleHypothesis {
    pub kind: RuleHypothesisKind,
    pub rule_id: String,
    pub behavior_evidence_digest: String,
    pub support: Vec<EvidenceRef>,
    pub counterexamples: Vec<EvidenceRef>,
}

#[derive(Debug, Clone)]
pub struct ApplicationObservation<'a> {
    pub skill_id: &'a str,
    pub expected_bundle_digest: &'a str,
    pub expected_request_digest: &'a str,
    pub selection: SelectionEvidence,
    pub receipt: Option<&'a AppliedReceipt>,
    pub request_attestation: Option<ExecutionAttestation>,
    pub context_matches: bool,
    pub environment_or_capability_failure: bool,
    pub hypothesis: Option<&'a RuleHypothesis>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillFailureDiagnosis {
    pub kind: SkillFailureKind,
    pub skill_id: String,
    pub bundle_digest: String,
    pub request_digest: String,
    pub rule_id: Option<String>,
    pub support: Vec<EvidenceRef>,
    pub counterexamples: Vec<EvidenceRef>,
    pub reason: String,
}

pub fn diagnose_application(
    observation: ApplicationObservation<'_>,
) -> Result<SkillFailureDiagnosis> {
    identifier(observation.skill_id)?;
    validate_digest(observation.expected_bundle_digest, "bundle digest")?;
    validate_digest(observation.expected_request_digest, "request digest")?;
    if observation.selection == SelectionEvidence::NotSelected {
        return diagnosis(
            observation,
            SkillFailureKind::NotSelected,
            "skill was not selected",
        );
    }
    let Some(receipt) = observation.receipt else {
        return diagnosis(
            observation,
            SkillFailureKind::Uncertain,
            "trusted application receipt missing",
        );
    };
    receipt.validate()?;
    if receipt.bundle_digest != observation.expected_bundle_digest
        || receipt.request_digest != observation.expected_request_digest
        || !observation.context_matches
        || receipt.truncated
    {
        return diagnosis(
            observation,
            SkillFailureKind::ContextMismatch,
            "request or context does not match",
        );
    }
    if receipt.capability_level == CapabilityLevel::ToolOnly
        || !receipt.attached.iter().any(|id| id == observation.skill_id)
    {
        return diagnosis(
            observation,
            SkillFailureKind::NotAttached,
            "selected skill was not attached",
        );
    }
    if observation.environment_or_capability_failure {
        return diagnosis(
            observation,
            SkillFailureKind::EnvironmentOrCapability,
            "environment or capability failure",
        );
    }
    let Some(hypothesis) = observation.hypothesis else {
        return diagnosis(
            observation,
            SkillFailureKind::Uncertain,
            "no localized rule hypothesis",
        );
    };
    validate_hypothesis(hypothesis)?;
    match hypothesis.kind {
        RuleHypothesisKind::NotFollowed
            if observation.request_attestation == Some(ExecutionAttestation::TrustedHost) =>
        {
            diagnosis(
                observation,
                SkillFailureKind::ExecutionLapse,
                "localized rule was not followed",
            )
        }
        RuleHypothesisKind::NotFollowed => diagnosis(
            observation,
            SkillFailureKind::Uncertain,
            "execution lapse lacks a trusted request attestation",
        ),
        RuleHypothesisKind::Missing
        | RuleHypothesisKind::Incorrect
        | RuleHypothesisKind::Ambiguous => diagnosis(
            observation,
            SkillFailureKind::SkillDefect,
            "localized skill defect hypothesis",
        ),
    }
}

fn diagnosis(
    observation: ApplicationObservation<'_>,
    kind: SkillFailureKind,
    reason: &str,
) -> Result<SkillFailureDiagnosis> {
    if let Some(hypothesis) = observation.hypothesis {
        validate_hypothesis(hypothesis)?;
    }
    let (rule_id, support, counterexamples) = observation
        .hypothesis
        .map(|hypothesis| {
            (
                Some(hypothesis.rule_id.clone()),
                hypothesis.support.clone(),
                hypothesis.counterexamples.clone(),
            )
        })
        .unwrap_or_default();
    Ok(SkillFailureDiagnosis {
        kind,
        skill_id: observation.skill_id.into(),
        bundle_digest: observation.expected_bundle_digest.into(),
        request_digest: observation.expected_request_digest.into(),
        rule_id,
        support,
        counterexamples,
        reason: reason.into(),
    })
}

fn validate_hypothesis(hypothesis: &RuleHypothesis) -> Result<()> {
    identifier(&hypothesis.rule_id)?;
    validate_digest(
        &hypothesis.behavior_evidence_digest,
        "behavior evidence digest",
    )?;
    if hypothesis.support.is_empty() {
        return Err(Error::Invalid(
            "rule hypothesis lacks supporting evidence".into(),
        ));
    }
    validate_evidence_refs(hypothesis.support.iter().chain(&hypothesis.counterexamples))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceOutcome {
    Success,
    TaskFailure,
    EnvironmentFailure,
    Invalid,
    Incomplete,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OptimizationTrace {
    pub run_id: String,
    pub parent_family: String,
    pub source_digest: String,
    pub purpose: Purpose,
    pub outcome: TraceOutcome,
    pub diagnosis: Option<SkillFailureDiagnosis>,
    pub excerpt: String,
    pub seed: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReflectionBatchKind {
    Failure,
    Success,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReflectionBatch {
    pub id: String,
    pub kind: ReflectionBatchKind,
    pub traces: Vec<OptimizationTrace>,
    pub independent_parent_families: BTreeSet<String>,
    pub source_closure: Vec<EvidenceRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReflectionBuild {
    pub batches: Vec<ReflectionBatch>,
    pub excluded_run_ids: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct TrustedSourceBinding {
    pub source_id: String,
    pub source_digest: String,
    pub parent_family: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReflectionSlot {
    Failure,
    Success,
    Excluded,
}

/// A batch holding more than [`MAX_TRACES_PER_BATCH`] traces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReflectionBatchOverflow {
    pub batch: ReflectionBatchKind,
    pub actual: usize,
}

/// The one rule for which batch a run enters, with the per-batch cap; the
/// slots follow the input order. When both batches are over, the failure
/// batch is reported.
pub fn reflection_slots(
    runs: impl IntoIterator<Item = (TraceOutcome, Option<SkillFailureKind>)>,
) -> std::result::Result<Vec<ReflectionSlot>, ReflectionBatchOverflow> {
    let slots: Vec<_> = runs
        .into_iter()
        .map(|(outcome, kind)| match (outcome, kind) {
            (TraceOutcome::Success, _) => ReflectionSlot::Success,
            (
                TraceOutcome::TaskFailure,
                Some(SkillFailureKind::ExecutionLapse | SkillFailureKind::SkillDefect),
            ) => ReflectionSlot::Failure,
            _ => ReflectionSlot::Excluded,
        })
        .collect();
    for (batch, slot) in [
        (ReflectionBatchKind::Failure, ReflectionSlot::Failure),
        (ReflectionBatchKind::Success, ReflectionSlot::Success),
    ] {
        let actual = slots.iter().filter(|entry| **entry == slot).count();
        if actual > MAX_TRACES_PER_BATCH {
            return Err(ReflectionBatchOverflow { batch, actual });
        }
    }
    Ok(slots)
}

pub fn build_reflection_batches(
    evidence: &EvidenceSet,
    bindings: &[TrustedSourceBinding],
    traces: Vec<OptimizationTrace>,
) -> Result<ReflectionBuild> {
    evidence.validate_current()?;
    let members: BTreeMap<&str, _> = evidence
        .members
        .iter()
        .map(|member| (member.source_id.as_str(), member))
        .collect();
    let binding_by_source: BTreeMap<&str, &TrustedSourceBinding> = bindings
        .iter()
        .map(|binding| (binding.source_id.as_str(), binding))
        .collect();
    if binding_by_source.len() != evidence.members.len() {
        return Err(Error::Invalid(
            "trusted source binding set is incomplete".into(),
        ));
    }
    let mut checked = Vec::new();
    let mut seen_runs = BTreeSet::new();
    for trace in traces {
        identifier(&trace.run_id)?;
        if !seen_runs.insert(trace.run_id.clone()) {
            return Err(Error::Conflict("duplicate optimization trace run".into()));
        }
        identifier(&trace.parent_family)?;
        validate_digest(&trace.source_digest, "trace source digest")?;
        text(&trace.excerpt, "trace excerpt", 16 * 1024)?;
        if trace.purpose != Purpose::Development {
            return Err(Error::Forbidden);
        }
        let member = members.get(trace.run_id.as_str()).ok_or(Error::Forbidden)?;
        let binding = binding_by_source
            .get(trace.run_id.as_str())
            .ok_or(Error::Forbidden)?;
        if member.content_digest != trace.source_digest
            || member.task_origin != TaskOrigin::TrustedRun
            || member.execution_attestation != ExecutionAttestation::TrustedHost
            || member.purpose != trace.purpose
            || binding.source_id != trace.run_id
            || binding.source_digest != trace.source_digest
            || binding.parent_family != trace.parent_family
            || !evidence
                .independent_clusters
                .contains(&binding.parent_family)
        {
            return Err(Error::Forbidden);
        }
        checked.push(trace);
    }
    let slots = reflection_slots(checked.iter().map(|trace| {
        (
            trace.outcome,
            trace.diagnosis.as_ref().map(|value| value.kind),
        )
    }))
    .map_err(|_| Error::Invalid("reflection batch exceeds eight traces".into()))?;
    let mut failures = Vec::new();
    let mut successes = Vec::new();
    let mut excluded = Vec::new();
    for (trace, slot) in checked.into_iter().zip(slots) {
        match slot {
            ReflectionSlot::Failure => failures.push(trace),
            ReflectionSlot::Success => successes.push(trace),
            ReflectionSlot::Excluded => excluded.push(trace.run_id),
        }
    }
    failures.sort_by(|left, right| left.run_id.cmp(&right.run_id));
    successes.sort_by(|left, right| left.run_id.cmp(&right.run_id));
    let mut batches = Vec::new();
    if !failures.is_empty() {
        batches.push(reflection_batch(
            FAILURE_BATCH_ID,
            ReflectionBatchKind::Failure,
            failures,
        ));
    }
    if !successes.is_empty() {
        batches.push(reflection_batch(
            SUCCESS_BATCH_ID,
            ReflectionBatchKind::Success,
            successes,
        ));
    }
    if batches.len() > MAX_REFLECTION_BATCHES {
        return Err(Error::Internal);
    }
    Ok(ReflectionBuild {
        batches,
        excluded_run_ids: excluded,
    })
}

fn reflection_batch(
    id: &str,
    kind: ReflectionBatchKind,
    traces: Vec<OptimizationTrace>,
) -> ReflectionBatch {
    let independent_parent_families = traces
        .iter()
        .map(|trace| trace.parent_family.clone())
        .collect();
    let source_closure = traces
        .iter()
        .map(|trace| EvidenceRef {
            id: trace.run_id.clone(),
            digest: trace.source_digest.clone(),
        })
        .collect();
    ReflectionBatch {
        id: id.into(),
        kind,
        traces,
        independent_parent_families,
        source_closure,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditSuggestion {
    pub id: String,
    pub hypothesis: String,
    pub batch_ids: Vec<String>,
    pub support: Vec<EvidenceRef>,
    pub counterexamples: Vec<EvidenceRef>,
    pub dependencies: Vec<EvidenceRef>,
    pub edit: SkillTextEdit,
}

/// One suggestion as the model writes it (plan2:D-120). [`Self::into_edit_suggestion`]
/// turns it into the engine's [`EditSuggestion`].
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelEditSuggestion {
    pub id: String,
    pub hypothesis: String,
    pub batch_ids: Vec<String>,
    pub support: Vec<EvidenceRef>,
    pub counterexamples: Vec<EvidenceRef>,
    pub dependencies: Vec<EvidenceRef>,
    pub edit: ModelTextEdit,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelTextEdit {
    pub field: SkillTextField,
    pub operation: ModelEditOperation,
}

// Every variant has named fields: a unit variant would let extra keys through.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum ModelEditOperation {
    Replace { find: String, text: String },
    Delete { find: String },
    Insert { at: ModelInsertAt, text: String },
    InsertBefore { find: String, text: String },
    InsertAfter { find: String, text: String },
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelInsertAt {
    Start,
    End,
}

/// Parses a candidate-generation answer. Every object must be written as an
/// object: the derived readers alone would also take an array of its values, and
/// `{"name": null}` where the contract has a string.
pub fn parse_model_suggestions(output: &str) -> Result<Vec<ModelEditSuggestion>> {
    let refused = || Error::Invalid("not a model suggestion list".into());
    // The typed reading comes first: it is the one that refuses duplicate keys.
    let parsed: Vec<ModelEditSuggestion> = serde_json::from_str(output).map_err(|_| refused())?;
    let value: serde_json::Value = serde_json::from_str(output).map_err(|_| refused())?;
    let objects = value.as_array().is_some_and(|items| {
        items.iter().all(|item| {
            item.is_object()
                && item["edit"].is_object()
                && item["edit"]["field"].is_string()
                && item["edit"]["operation"].is_object()
                && item["edit"]["operation"]
                    .get("at")
                    .is_none_or(serde_json::Value::is_string)
                && ["support", "counterexamples", "dependencies"]
                    .iter()
                    .all(|key| {
                        item[*key]
                            .as_array()
                            .is_some_and(|refs| refs.iter().all(serde_json::Value::is_object))
                    })
        })
    });
    if objects { Ok(parsed) } else { Err(refused()) }
}

impl ModelEditSuggestion {
    /// Converts against the text of the parent skill. Only what one suggestion
    /// shows by itself is refused here; conflicts and byte limits are the
    /// compiler's.
    pub fn into_edit_suggestion(
        self,
        batch_id: &str,
        parent: &SkillSnapshot,
    ) -> Result<EditSuggestion> {
        identifier(&self.id)?;
        if self.id.len() > MAX_MODEL_SUGGESTION_ID_BYTES {
            return Err(Error::Invalid("suggestion id is too long".into()));
        }
        let id = format!("{batch_id}:{}", self.id);
        identifier(&id)?;
        Ok(EditSuggestion {
            id,
            hypothesis: self.hypothesis,
            batch_ids: self.batch_ids,
            support: self.support,
            counterexamples: self.counterexamples,
            dependencies: self.dependencies,
            edit: self.edit.into_skill_edit(parent)?,
        })
    }
}

impl ModelTextEdit {
    pub fn into_skill_edit(self, parent: &SkillSnapshot) -> Result<SkillTextEdit> {
        let source = match self.field {
            SkillTextField::Content => &parent.content,
            SkillTextField::Applicability => &parent.applicability,
            SkillTextField::Counterexample => &parent.counterexample,
        };
        let inserted = |text: String| {
            if text.is_empty() || text.contains('\0') {
                Err(Error::Invalid("invalid edit text".into()))
            } else {
                Ok(text)
            }
        };
        let (start, end, find, operation) = match self.operation {
            ModelEditOperation::Replace { find, text } => {
                let start = only_occurrence(source, &find)?;
                let text = inserted(text)?;
                let end = start + find.len();
                (start, end, Some(find), TextEditOperation::Replace { text })
            }
            ModelEditOperation::Delete { find } => {
                let start = only_occurrence(source, &find)?;
                let end = start + find.len();
                (start, end, Some(find), TextEditOperation::Delete)
            }
            ModelEditOperation::Insert { at, text } => {
                let position = match at {
                    ModelInsertAt::Start => 0,
                    ModelInsertAt::End => source.len(),
                };
                let text = inserted(text)?;
                (position, position, None, TextEditOperation::Insert { text })
            }
            ModelEditOperation::InsertBefore { find, text } => {
                let start = only_occurrence(source, &find)?;
                let text = inserted(text)?;
                (start, start, Some(find), TextEditOperation::Insert { text })
            }
            ModelEditOperation::InsertAfter { find, text } => {
                let end = only_occurrence(source, &find)? + find.len();
                let text = inserted(text)?;
                (end, end, Some(find), TextEditOperation::Insert { text })
            }
        };
        Ok(SkillTextEdit {
            field: self.field,
            start,
            end,
            expected_text_digest: hash(&source.as_bytes()[start..end]),
            exact_anchor: find.map(|text| ExactAnchor { text }),
            operation,
        })
    }
}

/// Byte position of the single occurrence; overlapping occurrences count.
fn only_occurrence(source: &str, find: &str) -> Result<usize> {
    if !find.is_empty() {
        let mut found = source
            .as_bytes()
            .windows(find.len())
            .enumerate()
            .filter(|(_, window)| *window == find.as_bytes());
        if let (Some((position, _)), None) = (found.next(), found.next()) {
            return Ok(position);
        }
    }
    Err(Error::Invalid("find must occur exactly once".into()))
}

/// Closed per-edit hypothesis annotation from probe execution observation
/// (plan §2.9 HS03, §6.7.5.c Q-27/Q-45). Hypotheses only: never written into
/// `DevelopmentRunReport` or `DevelopmentSelection` scores, and `NoObservedEffect`
/// edits are never auto-deleted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EditProbeVerdict {
    Helped,
    Hurt,
    NoObservedEffect,
    Confounded,
}

/// Uncertainty marker carried on `EditProbeObservationV1` for HS04 provenance
/// and uncertainty binding inside `OptimizationHistoryEntry` without adding
/// `cue`/`lesson` fields (plan §2.9 HS04, §5.8 Q-45).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExperienceUncertainty {
    Low,
    Medium,
    High,
    Unverified,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditProbeObservationV1 {
    pub suggestion_id: String,
    pub verdict: EditProbeVerdict,
    pub evidence_refs: Vec<EvidenceRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uncertainty: Option<ExperienceUncertainty>,
    pub note: String,
}

impl EditProbeObservationV1 {
    pub fn validate(&self) -> Result<()> {
        identifier(&self.suggestion_id)?;
        text(&self.note, "probe observation note", 512)?;
        if self.evidence_refs.is_empty() || self.evidence_refs.len() > 32 {
            return Err(Error::Invalid(
                "probe observation must carry 1..=32 evidence_refs".into(),
            ));
        }
        if self.verdict == EditProbeVerdict::Confounded
            && self.uncertainty == Some(ExperienceUncertainty::Low)
        {
            return Err(Error::Invalid(
                "confounded probe observation cannot claim low uncertainty".into(),
            ));
        }
        validate_evidence_refs(&self.evidence_refs)
    }

    /// Stricter validation applied when persisting `probe_observations` on an
    /// `OptimizationHistoryEntry` (HS04: requires explicit uncertainty binding
    /// alongside provenance `evidence_refs`).
    pub fn validate_for_history(&self) -> Result<()> {
        self.validate()?;
        if self.uncertainty.is_none() {
            return Err(Error::Invalid(
                "history probe observation must declare explicit uncertainty".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeRecord {
    pub input_suggestion_ids: Vec<String>,
    pub selected_suggestion_ids: Vec<String>,
    pub read_dependencies: Vec<EvidenceRef>,
    pub evidence: EvidenceClosure,
    pub edits: Vec<SkillTextEdit>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub probe_observations: Vec<EditProbeObservationV1>,
}

pub fn merge_suggestions(
    batches: &[ReflectionBatch],
    suggestions: &[EditSuggestion],
    selected_ids: &[String],
) -> Result<MergeRecord> {
    merge_suggestions_with_observations(batches, suggestions, selected_ids, Vec::new())
}

/// Merge suggestions while optionally attaching validated per-edit probe
/// observations (plan §6.7.5.c, HS03). `NoObservedEffect` observations never
/// delete or strip edits from `selected_ids`.
pub fn merge_suggestions_with_observations(
    batches: &[ReflectionBatch],
    suggestions: &[EditSuggestion],
    selected_ids: &[String],
    probe_observations: Vec<EditProbeObservationV1>,
) -> Result<MergeRecord> {
    validate_suggestion_pool(batches, suggestions)?;
    let by_id: BTreeMap<&str, &EditSuggestion> = suggestions
        .iter()
        .map(|suggestion| (suggestion.id.as_str(), suggestion))
        .collect();
    let mut support = BTreeSet::new();
    let mut counterexamples = BTreeSet::new();
    let mut dependencies = BTreeSet::new();
    for suggestion in suggestions {
        support.extend(suggestion.support.iter().cloned());
        counterexamples.extend(suggestion.counterexamples.iter().cloned());
        dependencies.extend(suggestion.dependencies.iter().cloned());
    }
    let allowed: BTreeSet<EvidenceRef> = batches
        .iter()
        .flat_map(|batch| batch.source_closure.iter().cloned())
        .collect();
    let mut observed_ids = BTreeSet::new();
    for obs in &probe_observations {
        obs.validate()?;
        if !by_id.contains_key(obs.suggestion_id.as_str()) {
            return Err(Error::Invalid(
                "probe observation references unknown suggestion_id".into(),
            ));
        }
        if !observed_ids.insert(obs.suggestion_id.as_str()) {
            return Err(Error::Conflict(
                "duplicate probe observation for suggestion_id".into(),
            ));
        }
        if !obs
            .evidence_refs
            .iter()
            .all(|reference| allowed.contains(reference))
        {
            return Err(Error::Forbidden);
        }
        dependencies.extend(obs.evidence_refs.iter().cloned());
    }
    let selected: BTreeSet<&str> = selected_ids.iter().map(String::as_str).collect();
    if selected.len() != selected_ids.len() || !selected.iter().all(|id| by_id.contains_key(id)) {
        return Err(Error::Invalid("invalid selected suggestion ids".into()));
    }
    if selected_ids.is_empty() || selected_ids.len() > MAX_FINAL_EDITS {
        return Err(Error::Invalid(
            "final edit selection must contain one to four items".into(),
        ));
    }
    let edits = selected_ids
        .iter()
        .map(|id| by_id[id.as_str()].edit.clone())
        .collect();
    Ok(MergeRecord {
        input_suggestion_ids: suggestions.iter().map(|item| item.id.clone()).collect(),
        selected_suggestion_ids: selected_ids.to_vec(),
        read_dependencies: dependencies.iter().cloned().collect(),
        evidence: EvidenceClosure {
            support: support.into_iter().collect(),
            counterexamples: counterexamples.into_iter().collect(),
            dependencies: dependencies.into_iter().collect(),
        },
        edits,
        probe_observations,
    })
}

pub fn validate_suggestion_pool(
    batches: &[ReflectionBatch],
    suggestions: &[EditSuggestion],
) -> Result<()> {
    if suggestions.is_empty() || suggestions.len() > MAX_SUGGESTIONS {
        return Err(Error::Invalid(
            "suggestion pool must contain one to eight items".into(),
        ));
    }
    let batch_ids: BTreeSet<&str> = batches.iter().map(|batch| batch.id.as_str()).collect();
    let allowed: BTreeSet<EvidenceRef> = batches
        .iter()
        .flat_map(|batch| batch.source_closure.iter().cloned())
        .collect();
    let mut by_id = BTreeMap::new();
    for suggestion in suggestions {
        identifier(&suggestion.id)?;
        text(&suggestion.hypothesis, "edit hypothesis", 4096)?;
        if by_id.insert(suggestion.id.as_str(), suggestion).is_some()
            || suggestion.batch_ids.is_empty()
            || !suggestion
                .batch_ids
                .iter()
                .all(|id| batch_ids.contains(id.as_str()))
        {
            return Err(Error::Invalid("invalid suggestion provenance".into()));
        }
        validate_evidence_refs(
            suggestion
                .support
                .iter()
                .chain(&suggestion.counterexamples)
                .chain(&suggestion.dependencies),
        )?;
        if suggestion.support.is_empty()
            || !suggestion
                .support
                .iter()
                .chain(&suggestion.counterexamples)
                .chain(&suggestion.dependencies)
                .all(|reference| allowed.contains(reference))
        {
            return Err(Error::Forbidden);
        }
        let declared: BTreeSet<_> = suggestion.dependencies.iter().collect();
        if !suggestion
            .support
            .iter()
            .chain(&suggestion.counterexamples)
            .all(|reference| declared.contains(reference))
        {
            return Err(Error::Invalid(
                "suggestion omitted a read dependency".into(),
            ));
        }
    }
    Ok(())
}

/// The optimizer stage a model request is made under. The serialized snake_case
/// label is part of the request's `cache_key_digest`, so a variant's label is
/// frozen once issued; a new variant only adds a label and never changes an
/// existing request's digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelStage {
    ReflectFailure,
    ReflectSuccess,
    Merge,
    Rank,
    /// Every model call of a cross-cycle consolidation step (plan §11.5). It is
    /// metered under its own `Consolidation` budget stage, still inside the
    /// claim's root budget (plan §3.6). Serialized as `"consolidate"`.
    Consolidate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelInputRole {
    System,
    User,
    Evidence,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelInputPart {
    pub role: ModelInputRole,
    pub label: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelRequestContext {
    pub request_id: String,
    pub namespace: String,
    pub purpose: Purpose,
    pub stage: ModelStage,
    pub episode_id: String,
    pub step: u32,
    pub attempt: u32,
    pub parent_skill_digest: String,
    /// The digest of the authorization compiled against, as is the edit context's
    /// parent bundle digest; never compared with an evaluation request's
    /// `parent_bundle_digest`.
    pub bundle_digest: String,
    pub source_closure: Vec<EvidenceRef>,
    pub model_digest: String,
    pub tools_digest: String,
    pub rules_digest: String,
    pub sampling_digest: String,
    pub revoke_watermark: u64,
    pub max_suggestions: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelRequest {
    pub request_id: String,
    pub namespace: String,
    pub purpose: Purpose,
    pub stage: ModelStage,
    pub episode_id: String,
    pub step: u32,
    pub attempt: u32,
    pub parent_skill_digest: String,
    pub bundle_digest: String,
    pub source_closure: Vec<EvidenceRef>,
    pub model_digest: String,
    pub tools_digest: String,
    pub rules_digest: String,
    pub sampling_digest: String,
    pub revoke_watermark: u64,
    pub max_suggestions: usize,
    pub input: Vec<ModelInputPart>,
    pub input_digest: String,
    pub cache_key_digest: String,
}

impl ModelRequest {
    pub fn build(context: ModelRequestContext, input: Vec<ModelInputPart>) -> Result<Self> {
        if context.purpose != Purpose::Development || input.is_empty() {
            return Err(Error::Forbidden);
        }
        for value in [
            &context.request_id,
            &context.namespace,
            &context.episode_id,
            &context.parent_skill_digest,
            &context.bundle_digest,
            &context.model_digest,
            &context.tools_digest,
            &context.rules_digest,
            &context.sampling_digest,
        ] {
            if value == &context.request_id
                || value == &context.namespace
                || value == &context.episode_id
            {
                identifier(value)?;
            } else {
                validate_digest(value, "model request digest")?;
            }
        }
        if context.source_closure.is_empty()
            || context.max_suggestions == 0
            || context.max_suggestions > MAX_SUGGESTIONS
        {
            return Err(Error::Invalid("invalid model request bounds".into()));
        }
        validate_evidence_refs(&context.source_closure)?;
        for part in &input {
            identifier(&part.label)?;
            text(&part.content, "model input", 128 * 1024)?;
        }
        let input_digest = fingerprint(&(input.as_slice(), context.source_closure.as_slice()))?;
        let cache_key_digest = fingerprint(&(
            &context.namespace,
            context.purpose,
            context.stage,
            &context.episode_id,
            context.step,
            context.attempt,
            &context.parent_skill_digest,
            &context.bundle_digest,
            &context.source_closure,
            &context.model_digest,
            &context.tools_digest,
            &context.rules_digest,
            &context.sampling_digest,
            context.revoke_watermark,
            &input_digest,
        ))?;
        Ok(Self {
            request_id: context.request_id,
            namespace: context.namespace,
            purpose: context.purpose,
            stage: context.stage,
            episode_id: context.episode_id,
            step: context.step,
            attempt: context.attempt,
            parent_skill_digest: context.parent_skill_digest,
            bundle_digest: context.bundle_digest,
            source_closure: context.source_closure,
            model_digest: context.model_digest,
            tools_digest: context.tools_digest,
            rules_digest: context.rules_digest,
            sampling_digest: context.sampling_digest,
            revoke_watermark: context.revoke_watermark,
            max_suggestions: context.max_suggestions,
            input,
            input_digest,
            cache_key_digest,
        })
    }

    pub fn validate(&self) -> Result<()> {
        let rebuilt = Self::build(
            ModelRequestContext {
                request_id: self.request_id.clone(),
                namespace: self.namespace.clone(),
                purpose: self.purpose,
                stage: self.stage,
                episode_id: self.episode_id.clone(),
                step: self.step,
                attempt: self.attempt,
                parent_skill_digest: self.parent_skill_digest.clone(),
                bundle_digest: self.bundle_digest.clone(),
                source_closure: self.source_closure.clone(),
                model_digest: self.model_digest.clone(),
                tools_digest: self.tools_digest.clone(),
                rules_digest: self.rules_digest.clone(),
                sampling_digest: self.sampling_digest.clone(),
                revoke_watermark: self.revoke_watermark,
                max_suggestions: self.max_suggestions,
            },
            self.input.clone(),
        )?;
        if rebuilt.input_digest != self.input_digest
            || rebuilt.cache_key_digest != self.cache_key_digest
        {
            return Err(Error::Conflict("model request digest mismatch".into()));
        }
        Ok(())
    }
}

pub(crate) fn validate_evidence_refs<'a>(
    refs: impl IntoIterator<Item = &'a EvidenceRef>,
) -> Result<()> {
    let mut identities = BTreeMap::new();
    for reference in refs {
        identifier(&reference.id)?;
        validate_digest(&reference.digest, "evidence digest")?;
        if let Some(previous) = identities.insert(reference.id.as_str(), reference.digest.as_str())
            && previous != reference.digest
        {
            return Err(Error::Conflict(
                "evidence id has conflicting digests".into(),
            ));
        }
    }
    Ok(())
}
