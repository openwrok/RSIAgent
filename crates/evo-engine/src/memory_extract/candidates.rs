//! The three candidate families, derived without a model (plan2:AM-11,
//! plan2:D-64, plan2:RV-69, plan2:D-121, plan2:A1-05). Every text comes from
//! prepared events that passed the gate and from the redacted diff.
use super::gate::gate;
use super::lines::{Line, Structured, cut, structured};
use super::prepare::{DiffInput, EventKind, Outcome, Prepared, ToolClass, TraceEvent, prepare};
use super::tripwire::detect;
use evo_core::Result;
use evo_storage::memory::signal::{MemorySignal, SignalFamily, clean, normalize_path};
use std::collections::{BTreeMap, BTreeSet};

pub const CANDIDATES_MAX: usize = 16;
const SUMMARY_MAX_BYTES: usize = 512;
const OWN_DETAILS_MAX_BYTES: usize = 4000;
const FIX_DETAILS_MAX_BYTES: usize = 2000;
const PATCH_PREFIX_MAX_BYTES: usize = 2000;
const CHANGED_PATHS_MAX: usize = 3;
const HUNKS_MAX: usize = 3;
const SECTION_START: &str = "diff --git ";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub signal: MemorySignal,
    pub signal_sha256: String,
    pub family: SignalFamily,
    /// Only a command candidate says whether its execution failed.
    pub failed: Option<bool>,
    pub narrative_summary: String,
    pub own_details: Option<String>,
    pub basis_event_index: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extraction {
    /// At most `CANDIDATES_MAX`, in priority order.
    pub candidates: Vec<Candidate>,
    /// Of preparation, the gate and the candidates, in that order.
    pub gap_reasons: Vec<String>,
    pub prepared: Prepared,
}

pub fn extract(events: &[TraceEvent], diff: Option<DiffInput<'_>>) -> Result<Extraction> {
    let prepared = prepare(events, diff)?;
    let gated = gate(&prepared.events);
    let mut gap_reasons = prepared.gap_reasons.clone();
    gap_reasons.extend(gated.gap_reasons);
    let (executions, changes) = observed(&prepared.events, &gated.passed_event_indexes)?;
    let sections = prepared
        .diff
        .as_ref()
        .map(|diff| sections(&diff.text))
        .unwrap_or_default();
    let mut drafts = Vec::new();
    command_and_fix(&executions, &changes, &sections, &mut drafts)?;
    path_drafts(&changes, &sections, &mut drafts)?;
    let candidates = select(drafts, &mut gap_reasons)?;
    Ok(Extraction {
        candidates,
        gap_reasons,
        prepared,
    })
}

/// A command result that passed the gate.
struct Execution {
    at: u64,
    /// Cleaned, before it is normalized into a subject.
    command: String,
    subject: String,
    failed: bool,
    exit_code: Option<i64>,
    output: Structured,
}

/// A passed change of one file.
struct Change {
    at: u64,
    /// Normalized.
    path: String,
}

/// Executions and changes, each ordered by `event_index`.
fn observed(events: &[TraceEvent], passed: &[u64]) -> Result<(Vec<Execution>, Vec<Change>)> {
    let passed: BTreeSet<u64> = passed.iter().copied().collect();
    let mut ordered: Vec<&TraceEvent> = events.iter().collect();
    ordered.sort_by_key(|event| event.event_index);
    let mut calls: BTreeMap<&str, &TraceEvent> = BTreeMap::new();
    let (mut executions, mut changes) = (Vec::new(), Vec::new());
    for event in ordered {
        if event.kind == EventKind::ToolCall {
            if let Some(id) = event.call_id.as_deref() {
                calls.insert(id, event);
            }
            continue;
        }
        if event.kind == EventKind::Message || !passed.contains(&event.event_index) {
            continue;
        }
        let call = (event.kind == EventKind::ToolResult)
            .then(|| event.call_id.as_deref().and_then(|id| calls.get(id)))
            .flatten();
        let exec = |e: &TraceEvent| e.tool_class == Some(ToolClass::Exec);
        if event.kind == EventKind::ToolResult && (exec(event) || call.is_some_and(|c| exec(c))) {
            let command = call
                .and_then(|call| call.command.as_deref())
                .or(event.command.as_deref());
            let (Some(command), Some(outcome)) = (command, event.outcome) else {
                continue;
            };
            let Some(signal) = MemorySignal::command(command) else {
                continue;
            };
            executions.push(Execution {
                at: event.event_index,
                command: clean(command),
                subject: signal.subject().to_owned(),
                failed: outcome == Outcome::Error,
                exit_code: event.exit_code,
                output: structured(event.content.as_deref().unwrap_or(""))?,
            });
        } else {
            let path = event
                .path
                .as_deref()
                .or_else(|| call.and_then(|call| call.path.as_deref()));
            if let Some(path) = path.and_then(normalize_path) {
                changes.push(Change {
                    at: event.event_index,
                    path,
                });
            }
        }
    }
    Ok((executions, changes))
}

/// A candidate before the recheck.
struct Draft {
    signal: MemorySignal,
    failed: Option<bool>,
    summary: String,
    own_details: Option<String>,
    at: u64,
    /// The first rule that matched a whole line or command this is built from.
    hit: Option<&'static str>,
}

fn joined(lines: &[Line]) -> String {
    let texts: Vec<&str> = lines.iter().map(|line| line.text.as_str()).collect();
    texts.join("\n")
}

fn first_hit<'a>(
    source: &str,
    lines: impl IntoIterator<Item = &'a Line>,
) -> Result<Option<&'static str>> {
    Ok(match detect(source)?.first() {
        Some(hit) => Some(hit.rule_id),
        None => lines.into_iter().find_map(|line| line.hit),
    })
}

fn command_and_fix(
    executions: &[Execution],
    changes: &[Change],
    sections: &Sections<'_>,
    drafts: &mut Vec<Draft>,
) -> Result<()> {
    // The execution before, of each command.
    let mut previous: BTreeMap<&str, &Execution> = BTreeMap::new();
    for run in executions {
        if let Some(failed) = previous.insert(&run.subject, run)
            && failed.failed
            && !run.failed
        {
            let from = changes.partition_point(|change| change.at <= failed.at);
            let to = changes.partition_point(|change| change.at < run.at);
            if from < to {
                fix(failed, run.at, &changes[from..to], sections, drafts)?;
            }
        }
    }
    for run in previous.values() {
        let Some(exit_code) = run.exit_code else {
            continue;
        };
        let Some(signal) = MemorySignal::command(&run.command) else {
            continue;
        };
        let mut summary = format!("command: {} -> exit {exit_code}", signal.subject());
        let diagnostic = run.output.first_diagnostic.as_ref().filter(|_| run.failed);
        if let Some(line) = diagnostic {
            summary.push_str(" | ");
            summary.push_str(&line.text);
        }
        let lines = &run.output.lines;
        drafts.push(Draft {
            signal,
            failed: Some(run.failed),
            summary,
            own_details: (!lines.is_empty()).then(|| joined(lines)),
            at: run.at,
            hit: first_hit(&run.command, lines.iter().chain(diagnostic))?,
        });
    }
    Ok(())
}

fn fix(
    failed: &Execution,
    succeeded_at: u64,
    between: &[Change],
    sections: &Sections<'_>,
    drafts: &mut Vec<Draft>,
) -> Result<()> {
    let output = &failed.output;
    let Some(line) = output.first_diagnostic.as_ref().or(output.last.as_ref()) else {
        return Ok(());
    };
    let Some(signal) = MemorySignal::fix(&failed.command, &line.text) else {
        return Ok(());
    };
    // Distinct paths in the order of their last change.
    let mut seen = BTreeSet::new();
    let mut paths: Vec<&str> = between
        .iter()
        .rev()
        .map(|change| change.path.as_str())
        .filter(|path| seen.insert(*path))
        .collect();
    paths.reverse();
    let shown = &paths[..paths.len().min(CHANGED_PATHS_MAX)];
    let summary = format!(
        "fix: {} | was: {} | changed: {}",
        signal.subject(),
        signal.qualifier().unwrap_or(""),
        shown.join(", ")
    );
    let mut details = joined(&output.lines);
    details.push('\n');
    for section in paths
        .iter()
        .filter_map(|path| sections.get(*path))
        .flatten()
    {
        details.push_str(cut(section, FIX_DETAILS_MAX_BYTES));
        if details.len() >= FIX_DETAILS_MAX_BYTES {
            break;
        }
    }
    details.truncate(cut(&details, FIX_DETAILS_MAX_BYTES).len());
    drafts.push(Draft {
        signal,
        failed: None,
        summary,
        own_details: Some(details),
        at: succeeded_at,
        hit: first_hit(&failed.command, output.lines.iter().chain([line]))?,
    });
    Ok(())
}

fn path_drafts(changes: &[Change], sections: &Sections<'_>, drafts: &mut Vec<Draft>) -> Result<()> {
    let last: BTreeMap<&str, u64> = changes
        .iter()
        .map(|change| (change.path.as_str(), change.at))
        .collect();
    for (path, at) in last {
        let (Some(parts), Some(signal)) = (sections.get(path), MemorySignal::path(path)) else {
            continue;
        };
        let hunks: Vec<&str> = parts
            .iter()
            .flat_map(|part| part.lines())
            .filter_map(|line| line.strip_prefix("@@ "))
            .filter_map(|header| header.split(' ').find(|word| word.starts_with('+')))
            .take(HUNKS_MAX)
            .collect();
        let mut details = String::new();
        for part in parts {
            details.push_str(cut(part, PATCH_PREFIX_MAX_BYTES));
            if details.len() >= PATCH_PREFIX_MAX_BYTES {
                break;
            }
        }
        details.truncate(cut(&details, PATCH_PREFIX_MAX_BYTES).len());
        drafts.push(Draft {
            summary: format!("edit: {} | hunks: {}", signal.subject(), hunks.join(", ")),
            signal,
            failed: None,
            own_details: Some(details),
            at,
            hit: None,
        });
    }
    Ok(())
}

fn priority(candidate: &Candidate) -> u8 {
    match (candidate.family, candidate.failed) {
        (SignalFamily::Fix, _) => 0,
        (SignalFamily::Command, Some(true)) => 1,
        (SignalFamily::Command, _) => 2,
        (SignalFamily::Path, _) => 3,
    }
}

/// The last of each signal, then the tripwire recheck, then the cap.
fn select(drafts: Vec<Draft>, gap_reasons: &mut Vec<String>) -> Result<Vec<Candidate>> {
    let mut latest: BTreeMap<String, Draft> = BTreeMap::new();
    for mut draft in drafts {
        // The cut of a summary could shorten a match below what a rule needs.
        draft.hit = draft
            .hit
            .or(detect(&draft.summary)?.first().map(|hit| hit.rule_id));
        let sha256 = draft.signal.sha256()?;
        if latest.get(&sha256).is_none_or(|kept| kept.at <= draft.at) {
            latest.insert(sha256, draft);
        }
    }
    let mut ordered: Vec<(Candidate, Option<&'static str>)> = latest
        .into_iter()
        .map(|(signal_sha256, draft)| {
            let candidate = Candidate {
                family: draft.signal.family(),
                signal: draft.signal,
                signal_sha256,
                failed: draft.failed,
                narrative_summary: cut(&draft.summary, SUMMARY_MAX_BYTES).to_owned(),
                own_details: draft
                    .own_details
                    .map(|text| cut(&text, OWN_DETAILS_MAX_BYTES).to_owned()),
                basis_event_index: draft.at,
            };
            (candidate, draft.hit)
        })
        .collect();
    ordered.sort_by(|(a, _), (b, _)| {
        (priority(a), a.basis_event_index, &a.signal_sha256).cmp(&(
            priority(b),
            b.basis_event_index,
            &b.signal_sha256,
        ))
    });
    let mut kept = Vec::new();
    let mut truncated = 0usize;
    for (candidate, hit) in ordered {
        let mut rule = None;
        for text in [
            Some(candidate.narrative_summary.as_str()),
            candidate.own_details.as_deref(),
            Some(candidate.signal.subject()),
            candidate.signal.qualifier(),
        ]
        .into_iter()
        .flatten()
        {
            rule = rule.or(detect(text)?.first().map(|hit| hit.rule_id));
        }
        if let Some(rule) = rule.or(hit) {
            gap_reasons.push(format!("output_tripwire:{rule}"));
        } else if kept.len() < CANDIDATES_MAX {
            kept.push(candidate);
        } else {
            truncated += 1;
        }
    }
    if truncated > 0 {
        gap_reasons.push(format!("candidates_truncated:{truncated}"));
    }
    Ok(kept)
}

/// The file sections of a diff, by normalized path.
type Sections<'a> = BTreeMap<String, Vec<&'a str>>;

fn sections(diff: &str) -> Sections<'_> {
    let mut starts: Vec<usize> = diff
        .match_indices(SECTION_START)
        .map(|(at, _)| at)
        .filter(|&at| at == 0 || diff.as_bytes()[at - 1] == b'\n')
        .collect();
    starts.push(diff.len());
    let mut out = Sections::new();
    for pair in starts.windows(2) {
        let section = &diff[pair[0]..pair[1]];
        if let Some(path) = section_path(section).and_then(|path| normalize_path(&path)) {
            out.entry(path).or_default().push(section);
        }
    }
    out
}

/// The new path of a section, the old one for a deletion. `None` when it cannot
/// be read.
fn section_path(section: &str) -> Option<String> {
    let mut lines = section.lines();
    let header = lines.next()?.strip_prefix(SECTION_START)?;
    let (mut old, mut new) = (None, None);
    for line in lines.take_while(|line| !line.starts_with("@@")) {
        if let Some(name) = line
            .strip_prefix("rename to ")
            .or_else(|| line.strip_prefix("copy to "))
        {
            return file_name(name, "");
        }
        old = old.or(line.strip_prefix("--- "));
        new = new.or(line.strip_prefix("+++ "));
    }
    match (new, old) {
        (Some("/dev/null"), Some(old)) => file_name(old, "a/"),
        (Some(new), _) => file_name(new, "b/"),
        _ => header_path(header),
    }
}

/// One name as git writes it, without its prefix.
fn file_name(written: &str, prefix: &str) -> Option<String> {
    // Git ends a name that holds a space with a tab.
    let written = written.strip_suffix('\t').unwrap_or(written);
    let name = if written.starts_with('"') {
        unquote(written)?
    } else {
        written.to_owned()
    };
    name.strip_prefix(prefix).map(str::to_owned)
}

/// The new path of `a/X b/Y`, for a section that has no other line naming it.
fn header_path(header: &str) -> Option<String> {
    if header.ends_with('"') {
        // Quotes inside a quoted name are escaped, so this is where it opens.
        return file_name(&header[header.rfind(" \"")? + 1..], "b/");
    }
    // `a/P b/P`, where P may hold spaces.
    let half = header.len().checked_sub(5)? / 2;
    let same = header.get(2..2 + half);
    if same.is_some_and(|p| header == format!("a/{p} b/{p}")) {
        return same.map(str::to_owned);
    }
    let mut splits = header.match_indices(" b/");
    match (splits.next(), splits.next()) {
        (Some((at, _)), None) => Some(header[at + 3..].to_owned()),
        _ => None,
    }
}

/// A C-style quoted name, whole.
fn unquote(written: &str) -> Option<String> {
    let inner = written.strip_prefix('"')?.strip_suffix('"')?;
    let mut bytes = inner.bytes();
    let mut out = Vec::with_capacity(inner.len());
    while let Some(byte) = bytes.next() {
        match byte {
            b'"' => return None,
            b'\\' => out.push(match bytes.next()? {
                b'a' => 7,
                b'b' => 8,
                b't' => b'\t',
                b'n' => b'\n',
                b'v' => 11,
                b'f' => 12,
                b'r' => b'\r',
                c @ (b'"' | b'\\') => c,
                first @ b'0'..=b'3' => {
                    let mut value = first - b'0';
                    for _ in 0..2 {
                        let digit = bytes.next().filter(|d| (b'0'..=b'7').contains(d))?;
                        value = value * 8 + (digit - b'0');
                    }
                    value
                }
                _ => return None,
            }),
            byte => out.push(byte),
        }
    }
    String::from_utf8(out).ok()
}
