//! Ingested events and the diff attachment, stripped of echoes and redacted
//! (plan2:AM-11, plan2:D-38, plan2:D-64). Detection sees the original bytes.
//! Field names are those of the `rsia.memory_ingest.v1` request.
use super::echo::{EchoField, EchoSpan, diff_removed, strip_diff, strip_event};
use super::tripwire::{Hit, detect, redact};
use evo_core::{Result, hash};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::ops::Range;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Message,
    ToolCall,
    ToolResult,
    FileChange,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolClass {
    Exec,
    Read,
    Search,
    Edit,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Ok,
    Error,
}

/// One element of `trace_events`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TraceEvent {
    pub event_index: u64,
    pub kind: EventKind,
    pub role: Option<String>,
    pub tool_class: Option<ToolClass>,
    pub call_id: Option<String>,
    pub command: Option<String>,
    pub path: Option<String>,
    pub outcome: Option<Outcome>,
    pub exit_code: Option<i64>,
    pub content: Option<String>,
}

/// Leaves out every string: before preparation they may hold credentials.
impl fmt::Debug for TraceEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TraceEvent")
            .field("event_index", &self.event_index)
            .field("kind", &self.kind)
            .field("tool_class", &self.tool_class)
            .field("outcome", &self.outcome)
            .field("exit_code", &self.exit_code)
            .finish_non_exhaustive()
    }
}

/// The parts of `workspace_diff_attachment` that preparation reads.
#[derive(Clone, Copy)]
pub struct DiffInput<'a> {
    pub diff: &'a str,
    pub exact_replayable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedDiff {
    pub text: String,
    /// False once any byte was removed or replaced.
    pub exact_replayable: bool,
    pub original_patch_sha256: String,
    /// Only when the text changed.
    pub redacted_patch_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prepared {
    pub events: Vec<TraceEvent>,
    pub echo_spans: Vec<EchoSpan>,
    pub gap_reasons: Vec<String>,
    /// Hits in the original bytes, counted by rule.
    pub tripwire_hits: BTreeMap<&'static str, u32>,
    pub diff: Option<PreparedDiff>,
}

fn count(hits: &mut BTreeMap<&'static str, u32>, found: &[Hit]) {
    for hit in found {
        let n = hits.entry(hit.rule_id).or_default();
        *n = n.saturating_add(1);
    }
}

pub fn prepare(events: &[TraceEvent], diff: Option<DiffInput<'_>>) -> Result<Prepared> {
    let mut out = Prepared {
        events: Vec::with_capacity(events.len()),
        echo_spans: Vec::new(),
        gap_reasons: Vec::new(),
        tripwire_hits: BTreeMap::new(),
        diff: None,
    };
    for event in events {
        // In the order `EchoField` sorts.
        let fields: Vec<(EchoField, &str)> = [
            (EchoField::Command, &event.command),
            (EchoField::Content, &event.content),
            (EchoField::Path, &event.path),
        ]
        .into_iter()
        .filter_map(|(field, text)| Some((field, text.as_deref()?)))
        .collect();
        let stripped = strip_event(event.event_index, &fields);
        let mut prepared = event.clone();
        for (&(field, original), (_, kept)) in fields.iter().zip(&stripped.fields) {
            let raw = detect(original)?;
            count(&mut out.tripwire_hits, &raw);
            let removed: Vec<Range<usize>> = stripped
                .spans
                .iter()
                .filter(|span| span.field == field)
                .map(|span| span.offset..span.offset + span.length)
                .collect();
            let text = Some(redact(kept, &raw, &removed)?);
            match field {
                EchoField::Command => prepared.command = text,
                EchoField::Content => prepared.content = text,
                EchoField::Path => prepared.path = text,
            }
        }
        out.events.push(prepared);
        out.echo_spans.extend(stripped.spans);
        out.gap_reasons.extend(stripped.gap_reasons);
    }
    if let Some(input) = diff {
        let raw = detect(input.diff)?;
        count(&mut out.tripwire_hits, &raw);
        let kept = strip_diff(input.diff).text;
        let text = redact(&kept, &raw, &diff_removed(input.diff))?;
        let changed = text != input.diff;
        out.diff = Some(PreparedDiff {
            exact_replayable: input.exact_replayable && !changed,
            original_patch_sha256: hash(input.diff.as_bytes()),
            redacted_patch_sha256: changed.then(|| hash(text.as_bytes())),
            text,
        });
    }
    Ok(out)
}
