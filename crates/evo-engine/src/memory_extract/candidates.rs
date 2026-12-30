//! The three candidate families, derived without a model (plan2:AM-11,
//! plan2:D-64, plan2:RV-69, plan2:D-121, plan2:A1-05). Every text comes from
//! prepared events that passed the gate and from the redacted diff, and every
//! byte stored in a candidate passes through the single admission gate in
//! `admit.rs`. Pre-admission `MemorySignal` values are used only to compute
//! `signal_sha256` and are discarded immediately.
use super::admit::{
    AdmitPolicy, AdmittedCandidateContent, AdmittedCommand, AdmittedLine, AdmittedPatch,
    AdmittedPath, AdmittedText, admit_command_with_policy, admit_patch_section_with_policy,
    admit_path_with_policy, compose_command_candidate, compose_fix_candidate,
    compose_path_candidate,
};
use super::gate::gate;
use super::lines::{AdmittedStructured, AdmittedStructuredLine, structured_admitted};
use super::prepare::{DiffInput, EventKind, Outcome, Prepared, ToolClass, TraceEvent, prepare};
use super::tripwire::{Class, Rule, detect, detect_corroborated_rubric, rules};
use evo_core::{Error, Result};
use evo_storage::memory::signal::{MemorySignal, SignalFamily, clean, normalize_path};
use std::cell::{Cell, OnceCell};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::rc::Rc;

pub const CANDIDATES_MAX: usize = 16;
const CHANGED_PATHS_MAX: usize = 3;
const HUNKS_MAX: usize = 3;
const SECTION_START: &str = "diff --git ";

thread_local!(static WORK: Cell<u64> = const { Cell::new(0) });

/// Bytes read and changes walked by extraction on this thread. For tests, which
/// bound the work of an input rather than the time it takes.
#[doc(hidden)]
pub fn work_done() -> u64 {
    WORK.get()
}

fn work(steps: usize) {
    WORK.set(WORK.get() + steps as u64);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub signal_sha256: String,
    pub family: SignalFamily,
    pub subject: AdmittedText,
    pub qualifier: Option<AdmittedText>,
    /// Only a command candidate says whether its execution failed.
    pub failed: Option<bool>,
    pub narrative_summary: AdmittedText,
    pub own_details: Option<AdmittedText>,
    pub basis_event_index: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extraction {
    /// At most `CANDIDATES_MAX`, in priority order.
    pub candidates: Vec<Candidate>,
    /// Of preparation, the gate, tainted executions, and the candidates, in that
    /// order.
    pub gap_reasons: Vec<String>,
    pub prepared: Prepared,
}

/// Master kill-switch for deterministic memory extraction (plan2:D-39, plan2:A1-07).
/// Must remain `false` until the sealed `plan2:A1-07` check passes and enabling
/// extraction is explicitly approved.
pub const EXTRACTION_RULES_FINAL: bool = false;

/// Gate extraction behind both `EXTRACTION_RULES_FINAL` and the bank's
/// `extraction_enabled` switch (plan2:D-39, plan2:A1-07). When either is
/// `false`, returns `Conflict("extraction_disabled")` immediately with zero
/// work and zero candidates.
pub fn extract_if_enabled(
    extraction_enabled: bool,
    events: &[TraceEvent],
    diff: Option<DiffInput<'_>>,
) -> Result<Extraction> {
    if !EXTRACTION_RULES_FINAL || !extraction_enabled {
        let _ = (events, diff);
        return Err(Error::Conflict("extraction_disabled".into()));
    }
    extract_inner(events, diff, AdmitPolicy::STRICT)
}

#[cfg(feature = "test-admit-policy")]
#[doc(hidden)]
pub fn extract(events: &[TraceEvent], diff: Option<DiffInput<'_>>) -> Result<Extraction> {
    extract_with_policy(events, diff, AdmitPolicy::STRICT)
}

#[cfg(all(not(feature = "test-admit-policy"), test))]
pub(super) fn extract(events: &[TraceEvent], diff: Option<DiffInput<'_>>) -> Result<Extraction> {
    extract_with_policy(events, diff, AdmitPolicy::STRICT)
}

#[cfg(feature = "test-admit-policy")]
#[doc(hidden)]
pub fn extract_with_policy(
    events: &[TraceEvent],
    diff: Option<DiffInput<'_>>,
    policy: AdmitPolicy,
) -> Result<Extraction> {
    extract_inner(events, diff, policy)
}

#[cfg(all(not(feature = "test-admit-policy"), test))]
pub(super) fn extract_with_policy(
    events: &[TraceEvent],
    diff: Option<DiffInput<'_>>,
    policy: AdmitPolicy,
) -> Result<Extraction> {
    extract_inner(events, diff, policy)
}

fn extract_inner(
    events: &[TraceEvent],
    diff: Option<DiffInput<'_>>,
    policy: AdmitPolicy,
) -> Result<Extraction> {
    let prepared = prepare(events, diff)?;
    let gated = gate(&prepared.events);
    work(gated.bytes_read as usize);
    let mut gap_reasons = prepared.gap_reasons.clone();
    gap_reasons.extend(gated.gap_reasons);
    let mut hidden = Hidden::new()?;
    let (sections, graded) = prepared
        .diff
        .as_ref()
        .map(|diff| sections(&diff.text, &mut hidden, policy))
        .unwrap_or_default();
    let (executions, changes) = observed(
        &prepared.events,
        &gated.passed_event_indexes,
        &hidden,
        policy,
        &mut gap_reasons,
    )?;
    let mut drafts = Vec::new();
    command_and_fix(&executions, &changes, &sections, graded, &mut drafts)?;
    path_drafts(&changes, &sections, &mut drafts)?;
    let candidates = select(drafts, &mut gap_reasons)?;
    Ok(Extraction {
        candidates,
        gap_reasons,
        prepared,
    })
}

/// A command, worked out once for all the results that share it. Pre-admission
/// signal text is kept only as a digest and an internal adjacency key; it never
/// enters a `Candidate`.
struct Command {
    /// Cleaned raw text for whole-command tripwire recheck.
    text: String,
    /// Pre-admission normalized subject, used only to group executions of the
    /// same command and derive fix digests.
    raw_subject: String,
    /// Pre-admission `rsia.memory_signal.v1` SHA-256 of the command family.
    command_sha256: String,
    /// Admitted command subject from the single admission gate.
    admitted: Option<AdmittedCommand>,
    hit: OnceCell<Option<&'static str>>,
}

impl Command {
    fn new(raw: &str, policy: AdmitPolicy) -> Result<Option<Rc<Self>>> {
        work(raw.len());
        let Some(signal) = MemorySignal::command(raw) else {
            return Ok(None);
        };
        let raw_subject = signal.subject().to_owned();
        let command_sha256 = signal.sha256()?;
        drop(signal);
        let text = clean(raw);
        let admitted = admit_command_with_policy(raw, policy);
        Ok(Some(Rc::new(Self {
            text,
            raw_subject,
            command_sha256,
            admitted,
            hit: OnceCell::new(),
        })))
    }

    /// Pre-admission `signal_sha256` for a `fix` of this command and `error_line`.
    /// Uses the already-normalized command subject so many fixes of one long
    /// command do not re-normalize it; the `MemorySignal` is discarded immediately.
    fn fix_sha256(&self, error_line: &str) -> Result<Option<String>> {
        MemorySignal::fix_sha256_for_subject(&self.raw_subject, error_line)
    }

    /// The first non-rubric tripwire rule that matches the whole command.
    fn hit(&self) -> Result<Option<&'static str>> {
        if let Some(hit) = self.hit.get() {
            return Ok(*hit);
        }
        work(self.text.len());
        let hit = detect(&self.text)?.first().map(|hit| hit.rule_id);
        Ok(*self.hit.get_or_init(|| hit))
    }
}

/// The latest call of an id, and what its results take from it.
struct Call<'a> {
    event: &'a TraceEvent,
    command: OnceCell<Option<Rc<Command>>>,
    path: OnceCell<Option<Changed>>,
    rubric_hits: OnceCell<Vec<usize>>,
    corroborated_rubric_hits: OnceCell<Vec<usize>>,
}

/// A command result that passed the gate.
struct Execution {
    at: u64,
    command: Rc<Command>,
    failed: bool,
    exit_code: Option<i64>,
    output: AdmittedStructured,
    /// True when any `rubric_*` rule matched this execution's command, result,
    /// or path: emits no command candidate and cannot serve as either side of a
    /// fix (and breaks adjacency in `previous`).
    tainted: bool,
}

/// A passed change of one file.
struct Change {
    at: u64,
    file: Changed,
}

#[derive(Clone)]
struct Changed {
    /// Pre-admission normalized path (for diff section lookup and `signal_sha256`).
    /// `None` for a hidden path.
    raw_path: Option<Rc<str>>,
    /// Admitted path that passed the Point 6 gate; `None` if hidden or rejected.
    admitted: Option<AdmittedPath>,
    /// The first rule that replaced something in the path, or that hides it, by
    /// its place in the rule file. A fix does not name such a path.
    taken: Option<usize>,
    /// First tripwire rule matched after cleaning joined a split secret in the path.
    cleaned_hit: Option<&'static str>,
}

/// Grader material that no candidate may name or show.
struct Hidden {
    /// What redaction leaves of a match of each rule, in the order of the rule
    /// file, and whether the rule is a rubric one.
    markers: Vec<(String, bool)>,
    /// Every path of a diff section that names a marked one, with the first
    /// rule that marks it there.
    paths: BTreeMap<String, usize>,
}

impl Hidden {
    fn new() -> Result<Self> {
        let marker = |rule: &Rule| {
            let marker = format!("[REDACTED:{}]", rule.rule_id);
            (marker, rule.class == Class::Rubric)
        };
        Ok(Self {
            markers: rules()?.iter().map(marker).collect(),
            paths: BTreeMap::new(),
        })
    }

    /// The first rule of the file whose marker is in `text`.
    fn replaced(&self, text: &str) -> Option<usize> {
        let holds = |(marker, _): &(String, bool)| text.contains(marker);
        self.markers.iter().position(holds)
    }

    /// Whether `text` holds the marker of a rubric rule.
    fn marked(&self, text: &str) -> bool {
        let holds = |(marker, rubric): &(String, bool)| *rubric && text.contains(marker);
        self.markers.iter().any(holds)
    }

    /// Collect the indexes of every rubric rule whose marker appears in `text`,
    /// or that matches `clean(text)` directly.
    fn collect_rubric_rules(&self, text: &str, out: &mut BTreeSet<usize>) -> Result<()> {
        for (idx, (marker, rubric)) in self.markers.iter().enumerate() {
            if *rubric && text.contains(marker) {
                out.insert(idx);
            }
        }
        let cleaned = clean(text);
        let all_rules = rules()?;
        for hit in detect(&cleaned)? {
            if hit.class == Class::Rubric
                && let Some(idx) = all_rules.iter().position(|r| r.rule_id == hit.rule_id)
            {
                out.insert(idx);
            }
        }
        Ok(())
    }

    /// Collect the indexes of every contextual corroborated rubric marker in `text`.
    fn collect_corroborated_rubric_rules(
        &self,
        text: &str,
        out: &mut BTreeSet<usize>,
    ) -> Result<()> {
        let cleaned = clean(text);
        let all_rules = rules()?;
        for hit in detect_corroborated_rubric(&cleaned)? {
            if let Some(idx) = all_rules.iter().position(|r| r.rule_id == hit.rule_id) {
                out.insert(idx);
            }
        }
        Ok(())
    }

    /// What a change event of `path` changed; `None` when it names no file.
    fn change(&self, path: &str, policy: AdmitPolicy) -> Result<Option<Changed>> {
        let taken = self.replaced(path);
        if self.marked(path) {
            return Ok(Some(Changed {
                raw_path: None,
                admitted: None,
                taken,
                cleaned_hit: None,
            }));
        }
        let Some(normalized) = normalize_path(path) else {
            return Ok(None);
        };
        let cleaned_hit = detect(&normalized)?.first().map(|h| h.rule_id);
        Ok(Some(match self.paths.get(&normalized) {
            // Its section names it, so `rule` is not after a rule of its own.
            Some(&rule) => Changed {
                raw_path: None,
                admitted: None,
                taken: Some(rule),
                cleaned_hit,
            },
            None => Changed {
                admitted: admit_path_with_policy(&normalized, policy),
                raw_path: Some(normalized.into()),
                taken,
                cleaned_hit,
            },
        }))
    }
}

/// Executions and changes, each ordered by `event_index`.
fn observed(
    events: &[TraceEvent],
    passed: &[u64],
    hidden: &Hidden,
    policy: AdmitPolicy,
    gap_reasons: &mut Vec<String>,
) -> Result<(Vec<Execution>, Vec<Change>)> {
    let passed: BTreeSet<u64> = passed.iter().copied().collect();
    let mut ordered: Vec<&TraceEvent> = events.iter().collect();
    ordered.sort_by_key(|event| event.event_index);
    let mut calls: BTreeMap<&str, Call<'_>> = BTreeMap::new();
    let (mut executions, mut changes) = (Vec::new(), Vec::new());
    let all_rules = rules()?;
    for event in ordered {
        if event.kind == EventKind::ToolCall {
            if let Some(id) = event.call_id.as_deref() {
                let call = Call {
                    event,
                    command: OnceCell::new(),
                    path: OnceCell::new(),
                    rubric_hits: OnceCell::new(),
                    corroborated_rubric_hits: OnceCell::new(),
                };
                calls.insert(id, call);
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
        if event.kind == EventKind::ToolResult
            && (exec(event) || call.is_some_and(|c| exec(c.event)))
        {
            let Some(outcome) = event.outcome else {
                continue;
            };
            let command = match call.and_then(|call| Some((call, call.event.command.as_deref()?))) {
                Some((call, text)) => {
                    if let Some(cached) = call.command.get() {
                        cached.clone()
                    } else {
                        let built = Command::new(text, policy)?;
                        let _ = call.command.set(built.clone());
                        built
                    }
                }
                None => match event.command.as_deref() {
                    Some(text) => Command::new(text, policy)?,
                    None => None,
                },
            };
            let Some(command) = command else {
                continue;
            };
            let failed = outcome == Outcome::Error;

            // Point 10: Check every field of the call (cached once per call) and
            // result for standalone `rubric_*` hits and contextual corroborated
            // rubric markers. Standalone hits always taint the execution;
            // contextual markers (`hidden_check`, `Hidden*Test*`,
            // `grading/answer*`) require at least one other distinct grader
            // marker in the same execution before voiding it.
            let mut rubric_hits = BTreeSet::new();
            let mut corroborated_hits = BTreeSet::new();
            if let Some(call) = call {
                let call_hits = if let Some(cached) = call.rubric_hits.get() {
                    cached.as_slice()
                } else {
                    let mut found = BTreeSet::new();
                    for field in [
                        call.event.command.as_deref(),
                        call.event.path.as_deref(),
                        call.event.content.as_deref(),
                    ]
                    .into_iter()
                    .flatten()
                    {
                        hidden.collect_rubric_rules(field, &mut found)?;
                    }
                    let vec: Vec<usize> = found.into_iter().collect();
                    let _ = call.rubric_hits.set(vec);
                    call.rubric_hits.get().map(Vec::as_slice).unwrap_or(&[])
                };
                rubric_hits.extend(call_hits.iter().copied());
                let call_corr = if let Some(cached) = call.corroborated_rubric_hits.get() {
                    cached.as_slice()
                } else {
                    let mut found = BTreeSet::new();
                    for field in [
                        call.event.command.as_deref(),
                        call.event.path.as_deref(),
                        call.event.content.as_deref(),
                    ]
                    .into_iter()
                    .flatten()
                    {
                        hidden.collect_corroborated_rubric_rules(field, &mut found)?;
                    }
                    let vec: Vec<usize> = found.into_iter().collect();
                    let _ = call.corroborated_rubric_hits.set(vec);
                    call.corroborated_rubric_hits
                        .get()
                        .map(Vec::as_slice)
                        .unwrap_or(&[])
                };
                corroborated_hits.extend(call_corr.iter().copied());
            }
            for field in [
                event.command.as_deref(),
                event.path.as_deref(),
                event.content.as_deref(),
            ]
            .into_iter()
            .flatten()
            {
                hidden.collect_rubric_rules(field, &mut rubric_hits)?;
                hidden.collect_corroborated_rubric_rules(field, &mut corroborated_hits)?;
            }
            let content = event.content.as_deref().unwrap_or("");
            work(content.len());
            let already_tainted = !rubric_hits.is_empty() || corroborated_hits.len() >= 2;
            let output = if !already_tainted {
                let parsed = structured_admitted(content, failed, policy)?;
                rubric_hits.extend(&parsed.rubric_hits);
                corroborated_hits.extend(&parsed.corroborated_rubric_hits);
                parsed
            } else {
                AdmittedStructured::default()
            };
            let tainted = !rubric_hits.is_empty() || corroborated_hits.len() >= 2;
            if tainted {
                let emitted = if !rubric_hits.is_empty() {
                    rubric_hits
                } else {
                    corroborated_hits
                };
                for rule_idx in emitted {
                    if let Some(rule) = all_rules.get(rule_idx) {
                        gap_reasons.push(format!("output_tripwire:{}", rule.rule_id));
                    }
                }
            }
            executions.push(Execution {
                at: event.event_index,
                command,
                failed,
                exit_code: event.exit_code,
                output: if tainted {
                    AdmittedStructured::default()
                } else {
                    output
                },
                tainted,
            });
        } else if event.outcome != Some(Outcome::Error) {
            // A failed edit changed nothing.
            let path = match event.path.as_deref() {
                Some(path) => hidden.change(path, policy)?,
                None => match call {
                    Some(call) => {
                        if let Some(cached) = call.path.get() {
                            cached.clone()
                        } else {
                            let built = match call.event.path.as_deref() {
                                Some(path) => hidden.change(path, policy)?,
                                None => None,
                            };
                            let _ = call.path.set(built.clone());
                            built
                        }
                    }
                    None => None,
                },
            };
            if let Some(file) = path {
                changes.push(Change {
                    at: event.event_index,
                    file,
                });
            }
        }
    }
    Ok((executions, changes))
}

/// A candidate before the recheck.
struct Draft {
    family: SignalFamily,
    signal_sha256: String,
    failed: Option<bool>,
    content: Option<AdmittedCandidateContent>,
    at: u64,
    /// The first rule that matched a whole line or command this is built from.
    hit: Option<&'static str>,
    /// Set on a fix that has no path to name: the rule it is dropped for.
    withheld: Option<&'static str>,
}

fn first_hit<'a>(
    command: &Command,
    output_hit: Option<&'static str>,
    lines: impl IntoIterator<Item = &'a AdmittedStructuredLine>,
) -> Result<Option<&'static str>> {
    Ok(command
        .hit()?
        .or(output_hit)
        .or_else(|| lines.into_iter().find_map(|line| line.hit)))
}

/// The changes before a position: each path that may be named at its last
/// change, and each rule that took one away at its last. It only moves forward,
/// so that many fixes do not each walk every change between.
#[derive(Default)]
struct LastChanges<'a> {
    next: usize,
    last: BTreeMap<&'a str, usize>,
    /// The positions of `last`, and those of them whose path has a section.
    all: BTreeSet<usize>,
    patched: BTreeSet<usize>,
    taken: BTreeMap<usize, usize>,
}

impl<'a> LastChanges<'a> {
    fn advance(&mut self, changes: &'a [Change], to: usize, sections: &Sections) {
        for (at, change) in changes.iter().enumerate().take(to).skip(self.next) {
            work(1);
            if let Some(rule) = change.file.taken {
                self.taken.insert(rule, at);
                continue;
            }
            let Some(path) = change.file.raw_path.as_deref() else {
                continue;
            };
            if change.file.admitted.is_none() {
                continue;
            }
            if let Some(before) = self.last.insert(path, at) {
                self.all.remove(&before);
                self.patched.remove(&before);
            }
            self.all.insert(at);
            if sections.contains_key(path) {
                self.patched.insert(at);
            }
        }
        self.next = self.next.max(to);
    }

    /// The first rule of the file that took away a path changed since `from`.
    fn first_taken(&self, from: usize) -> Option<usize> {
        let mut since = self.taken.iter().filter(|&(_, &at)| at >= from);
        since.next().map(|(&rule, _)| rule)
    }
}

fn command_and_fix(
    executions: &[Execution],
    changes: &[Change],
    sections: &Sections,
    graded: Option<usize>,
    drafts: &mut Vec<Draft>,
) -> Result<()> {
    let rule_id = |at: usize| rules().map(|r| r.get(at).map(|rule| rule.rule_id.as_str()));
    let graded = graded.map(rule_id).transpose()?.flatten();
    // The execution before, of each command (keyed by pre-admission raw_subject).
    let mut previous: BTreeMap<&str, &Execution> = BTreeMap::new();
    let mut latest = LastChanges::default();
    for run in executions {
        if let Some(failed) = previous.insert(&run.command.raw_subject, run)
            && !failed.tainted
            && !run.tainted
            && failed.failed
            && !run.failed
        {
            let from = changes.partition_point(|change| change.at <= failed.at);
            let to = changes.partition_point(|change| change.at < run.at);
            if from < to {
                latest.advance(changes, to, sections);
                // Of the paths changed between, in the order of their last change.
                let admitted_paths = latest.all.range(from..).filter_map(|&at| {
                    work(1);
                    changes[at].file.admitted.as_ref()
                });
                let patched = latest.patched.range(from..).filter_map(|&at| {
                    work(1);
                    changes[at].file.raw_path.as_deref()
                });
                let taken = latest.first_taken(from).map(rule_id).transpose()?.flatten();
                let cleaned_path_hit = changes[from..to].iter().find_map(|c| c.file.cleaned_hit);
                let dropped = (graded, taken, cleaned_path_hit);
                fix(
                    failed,
                    run.at,
                    admitted_paths,
                    patched,
                    dropped,
                    sections,
                    drafts,
                )?;
            }
        }
    }
    for run in previous.values() {
        if run.tainted {
            continue;
        }
        let Some(exit_code) = run.exit_code else {
            continue;
        };
        let diagnostic = run.output.first_diagnostic.as_ref().filter(|_| run.failed);
        let hit = first_hit(
            &run.command,
            run.output.secret_hit,
            run.output.lines.iter().chain(diagnostic),
        )?;
        let Some(admitted_cmd) = run.command.admitted.as_ref() else {
            if let Some(rule) = hit {
                drafts.push(Draft {
                    family: SignalFamily::Command,
                    signal_sha256: run.command.command_sha256.clone(),
                    failed: Some(run.failed),
                    content: None,
                    at: run.at,
                    hit: None,
                    withheld: Some(rule),
                });
            }
            continue;
        };
        let lines: Vec<&AdmittedLine> = run.output.lines.iter().map(|l| &l.text).collect();
        let content =
            compose_command_candidate(admitted_cmd, exit_code, diagnostic.map(|d| &d.text), &lines);
        drafts.push(Draft {
            family: SignalFamily::Command,
            signal_sha256: run.command.command_sha256.clone(),
            failed: Some(run.failed),
            content: Some(content),
            at: run.at,
            hit,
            withheld: None,
        });
    }
    Ok(())
}

fn fix<'a>(
    failed: &Execution,
    succeeded_at: u64,
    paths: impl Iterator<Item = &'a AdmittedPath>,
    patched: impl Iterator<Item = &'a str>,
    // Why there is none: always, when no path is left to name, or a cleaned path hit.
    (graded, taken, cleaned_path_hit): (
        Option<&'static str>,
        Option<&'static str>,
        Option<&'static str>,
    ),
    sections: &Sections,
    drafts: &mut Vec<Draft>,
) -> Result<()> {
    let output = &failed.output;
    let Some(line) = output.first_diagnostic.as_ref().or(output.last.as_ref()) else {
        return Ok(());
    };
    let text = output.fix_text.as_deref().unwrap_or("");
    let Some(signal_sha256) = failed.command.fix_sha256(text)? else {
        return Ok(());
    };
    let shown: Vec<&AdmittedPath> = paths.take(CHANGED_PATHS_MAX).collect();
    if let Some(rule) = graded
        .or(cleaned_path_hit)
        .or(taken.filter(|_| shown.is_empty()))
    {
        drafts.push(Draft {
            family: SignalFamily::Fix,
            signal_sha256,
            failed: None,
            content: None,
            at: succeeded_at,
            hit: None,
            withheld: Some(rule),
        });
        return Ok(());
    }
    let hit = first_hit(
        &failed.command,
        output.secret_hit,
        output.lines.iter().chain([line]),
    )?;
    let (Some(admitted_cmd), Some(qualifier)) = (
        failed.command.admitted.as_ref(),
        output.fix_qualifier.as_ref(),
    ) else {
        if let Some(rule) = hit {
            drafts.push(Draft {
                family: SignalFamily::Fix,
                signal_sha256,
                failed: None,
                content: None,
                at: succeeded_at,
                hit: None,
                withheld: Some(rule),
            });
        }
        return Ok(());
    };
    let lines: Vec<&AdmittedLine> = output.lines.iter().map(|l| &l.text).collect();
    let patch_refs: Vec<&AdmittedPatch> = patched
        .filter_map(|path| sections.get(path))
        .flatten()
        .collect();
    let content = compose_fix_candidate(admitted_cmd, qualifier, &shown, &lines, &patch_refs);
    drafts.push(Draft {
        family: SignalFamily::Fix,
        signal_sha256,
        failed: None,
        content: Some(content),
        at: succeeded_at,
        hit,
        withheld: None,
    });
    Ok(())
}

fn path_drafts(changes: &[Change], sections: &Sections, drafts: &mut Vec<Draft>) -> Result<()> {
    let mut last: BTreeMap<&str, (u64, Option<&AdmittedPath>, Option<&'static str>)> =
        BTreeMap::new();
    for change in changes {
        if let Some(raw) = change.file.raw_path.as_deref() {
            last.insert(
                raw,
                (
                    change.at,
                    change.file.admitted.as_ref(),
                    change.file.cleaned_hit,
                ),
            );
        }
    }
    for (raw_path, (at, admitted_path, cleaned_hit)) in last {
        let Some(parts) = sections.get(raw_path) else {
            continue;
        };
        let Some(signal) = MemorySignal::path(raw_path) else {
            continue;
        };
        let signal_sha256 = signal.sha256()?;
        drop(signal);
        if let Some(rule) = cleaned_hit {
            drafts.push(Draft {
                family: SignalFamily::Path,
                signal_sha256,
                failed: None,
                content: None,
                at,
                hit: None,
                withheld: Some(rule),
            });
            continue;
        }
        let Some(admitted_path) = admitted_path else {
            continue;
        };
        parts.iter().for_each(|part| work(part.as_str().len()));
        let hunks: Vec<&str> = parts
            .iter()
            .flat_map(|part| part.as_str().lines())
            .filter_map(|line| line.strip_prefix("@@ "))
            .filter_map(|header| header.split(' ').find(|word| word.starts_with('+')))
            .take(HUNKS_MAX)
            .collect();
        let patch_refs: Vec<&AdmittedPatch> = parts.iter().collect();
        let content = compose_path_candidate(admitted_path, &hunks, &patch_refs);
        drafts.push(Draft {
            family: SignalFamily::Path,
            signal_sha256,
            failed: None,
            content: Some(content),
            at,
            hit: None,
            withheld: None,
        });
    }
    Ok(())
}

fn priority(family: SignalFamily, failed: Option<bool>) -> u8 {
    match (family, failed) {
        (SignalFamily::Fix, _) => 0,
        (SignalFamily::Command, Some(true)) => 1,
        (SignalFamily::Command, _) => 2,
        (SignalFamily::Path, _) => 3,
    }
}

/// The last of each signal, then the withheld and the tripwire recheck, then the
/// cap.
fn select(drafts: Vec<Draft>, gap_reasons: &mut Vec<String>) -> Result<Vec<Candidate>> {
    let mut latest: BTreeMap<String, Draft> = BTreeMap::new();
    for mut draft in drafts {
        if let Some(content) = &draft.content {
            work(content.whole_summary.len());
            // The cut of a summary could shorten a match below what a rule needs.
            draft.hit = draft.hit.or(detect(&content.whole_summary)?
                .first()
                .map(|hit| hit.rule_id));
        }
        let sha256 = draft.signal_sha256.clone();
        if latest.get(&sha256).is_none_or(|kept| kept.at <= draft.at) {
            latest.insert(sha256, draft);
        }
    }
    let mut ordered: Vec<Draft> = latest.into_values().collect();
    ordered.sort_by(|a, b| {
        (priority(a.family, a.failed), a.at, &a.signal_sha256).cmp(&(
            priority(b.family, b.failed),
            b.at,
            &b.signal_sha256,
        ))
    });
    let mut kept = Vec::new();
    let mut truncated = 0usize;
    for draft in ordered {
        let Some(content) = draft.content else {
            if let Some(rule) = draft.withheld {
                gap_reasons.push(format!("output_tripwire:{rule}"));
            }
            continue;
        };
        let mut rule = None;
        for text in [
            Some(content.narrative_summary.as_str()),
            content.own_details.as_deref(),
            Some(content.subject.as_str()),
            content.qualifier.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            work(text.len());
            rule = rule.or(detect(text)?.first().map(|hit| hit.rule_id));
        }
        if let Some(rule) = draft.withheld.or(rule).or(draft.hit) {
            gap_reasons.push(format!("output_tripwire:{rule}"));
        } else if kept.len() < CANDIDATES_MAX {
            kept.push(Candidate {
                signal_sha256: draft.signal_sha256,
                family: draft.family,
                subject: content.subject,
                qualifier: content.qualifier,
                failed: draft.failed,
                narrative_summary: content.narrative_summary,
                own_details: content.own_details,
                basis_event_index: draft.at,
            });
        } else {
            truncated += 1;
        }
    }
    if truncated > 0 {
        gap_reasons.push(format!("candidates_truncated:{truncated}"));
    }
    Ok(kept)
}

/// The admitted file sections of a diff, by normalized path.
type Sections = BTreeMap<String, Vec<AdmittedPatch>>;

/// Sections that name a hidden path are left out, and their paths noted. Of the
/// others, what is certainly of their file is admitted and kept. With them, the
/// first rule of a rubric line anywhere in the diff but inside a hunk of such a
/// section.
fn sections(diff: &str, hidden: &mut Hidden, policy: AdmitPolicy) -> (Sections, Option<usize>) {
    let mut starts: Vec<usize> = diff
        .match_indices(SECTION_START)
        .map(|(at, _)| at)
        .filter(|&at| at == 0 || diff.as_bytes()[at - 1] == b'\n')
        .collect();
    starts.push(diff.len());
    let mut out = Sections::new();
    let mut graded: Option<usize> = None;
    let mut note = |hidden: &Hidden, text: &str| {
        let marked = text.lines().filter(|line| hidden.marked(line));
        let rules = marked.filter_map(|line| hidden.replaced(line));
        graded = rules.chain(graded).min();
    };
    work(diff.len());
    note(hidden, &diff[..starts[0]]);
    for pair in starts.windows(2) {
        let section = &diff[pair[0]..pair[1]];
        let (end, hunks) = certain(section);
        let mut at = 0;
        for hunk in hunks {
            note(hidden, &section[at..hunk.start]);
            at = hunk.end;
        }
        note(hidden, &section[at..]);
        if named_lines(section).any(|line| hidden.marked(line)) {
            let marks = named_lines(section).filter_map(|line| hidden.replaced(line));
            if let Some(rule) = marks.min() {
                for path in section_names(section).filter_map(|path| normalize_path(&path)) {
                    let kept = hidden.paths.entry(path).or_insert(rule);
                    *kept = rule.min(*kept);
                }
            }
        } else if let Some(path) =
            section_path(&section[..end]).and_then(|path| normalize_path(&path))
            && let Some(admitted) = admit_patch_section_with_policy(&section[..end], policy)
        {
            out.entry(path).or_default().push(admitted);
        }
    }
    (out, graded)
}

/// What git writes between the first line of a section and its names.
const EXTENDED: [&str; 12] = [
    "old mode ",
    "new mode ",
    "deleted file mode ",
    "new file mode ",
    "copy from ",
    "copy to ",
    "rename from ",
    "rename to ",
    "similarity index ",
    "dissimilarity index ",
    "index ",
    "Binary files ",
];

/// How far a section is certainly of one file: header lines that agree with its
/// first, then hunks as long as their counts say. With where those hunks are,
/// whose lines are the text of the file.
fn certain(section: &str) -> (usize, Vec<Range<usize>>) {
    fn bare(line: &str) -> &str {
        line.strip_suffix('\n').unwrap_or(line)
    }
    let mut hunks = Vec::new();
    let mut lines = section.split_inclusive('\n').peekable();
    let first = lines.next().unwrap_or("");
    let header = match bare(first).strip_prefix(SECTION_START) {
        Some(header) if !header.ends_with('\r') => header,
        _ => return (0, hunks),
    };
    let mut end = first.len();
    let (mut old, mut new) = (false, false);
    while let Some(raw) = lines.next_if(|line| !line.starts_with("@@")) {
        let line = bare(raw);
        let agrees = if line.ends_with('\r') {
            false
        } else if let Some(written) = line.strip_prefix("--- ").map(untabbed) {
            let ours = written == "/dev/null" || header.starts_with(&format!("{written} "));
            !std::mem::replace(&mut old, true) && !new && ours
        } else if let Some(written) = line.strip_prefix("+++ ").map(untabbed) {
            let ours = written == "/dev/null" || header.ends_with(&format!(" {written}"));
            !std::mem::replace(&mut new, true) && old && ours
        } else {
            EXTENDED.iter().any(|start| line.starts_with(start)) || line == "GIT binary patch"
        };
        if !agrees {
            return (end, hunks);
        }
        end += raw.len();
    }
    if !(old && new) {
        return (end, hunks);
    }
    while let Some(raw) = lines.next() {
        let Some((mut before, mut after)) = hunk_counts(bare(raw)) else {
            break;
        };
        let mut length = raw.len();
        while before > 0 || after > 0 {
            let Some(raw) = lines.next() else {
                return (end, hunks);
            };
            match raw.as_bytes().first() {
                Some(b' ') if before > 0 && after > 0 => (before, after) = (before - 1, after - 1),
                Some(b'-') if before > 0 => before -= 1,
                Some(b'+') if after > 0 => after -= 1,
                Some(b'\\') => {}
                _ => return (end, hunks),
            }
            length += raw.len();
        }
        while let Some(raw) = lines.next_if(|line| line.starts_with('\\')) {
            length += raw.len();
        }
        hunks.push(end..end + length);
        end += length;
    }
    (end, hunks)
}

/// The lines ahead of the hunks that can name a file, and their prefix.
const NAMING: [(&str, &str); 6] = [
    ("--- ", "a/"),
    ("+++ ", "b/"),
    ("rename from ", ""),
    ("rename to ", ""),
    ("copy from ", ""),
    ("copy to ", ""),
];

/// The header of a section and its `NAMING` lines.
fn named_lines(section: &str) -> impl Iterator<Item = &str> {
    let head = section.lines().take_while(|line| !line.starts_with("@@"));
    head.enumerate()
        .filter(|(i, line)| *i == 0 || NAMING.iter().any(|(start, _)| line.starts_with(start)))
        .map(|(_, line)| line)
}

/// Every path a section names, old and new.
fn section_names(section: &str) -> impl Iterator<Item = String> + '_ {
    named_lines(section).filter_map(|line| {
        if let Some(header) = line.strip_prefix(SECTION_START) {
            return header_path(header);
        }
        NAMING.iter().find_map(|(start, prefix)| {
            line.strip_prefix(start)
                .and_then(|name| file_name(name, prefix))
        })
    })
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

/// Git ends a name that holds a space with a tab.
fn untabbed(written: &str) -> &str {
    written.strip_suffix('\t').unwrap_or(written)
}

/// How many lines a hunk header says it holds of each side.
fn hunk_counts(line: &str) -> Option<(u64, u64)> {
    let number = |text: &str| {
        let digits = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
        digits.then(|| text.parse::<u64>().ok()).flatten()
    };
    let count = |range: &str| {
        let (start, count) = range.split_once(',').unwrap_or((range, "1"));
        number(start)?;
        number(count)
    };
    let (old, rest) = line.strip_prefix("@@ -")?.split_once(" +")?;
    let (new, _) = rest.split_once(" @@")?;
    Some((count(old)?, count(new)?))
}

/// One name as git writes it, without its prefix.
fn file_name(written: &str, prefix: &str) -> Option<String> {
    let written = untabbed(written);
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn internal_locator_ablation_works_without_public_policy_feature() {
        let events: Vec<TraceEvent> = vec![
            serde_json::from_value(json!({
                "event_index": 1,
                "kind": "tool_call",
                "role": null,
                "tool_class": "exec",
                "call_id": "c1",
                "command": "make",
                "path": null,
                "outcome": null,
                "exit_code": null,
                "content": null,
            }))
            .unwrap(),
            serde_json::from_value(json!({
                "event_index": 2,
                "kind": "tool_result",
                "role": null,
                "tool_class": "exec",
                "call_id": "c1",
                "command": null,
                "path": null,
                "outcome": "error",
                "exit_code": 1,
                "content": "util.c:8:2: error: fetch config from hooks-f459xz8.example.com",
            }))
            .unwrap(),
        ];
        let strict = extract(&events, None).unwrap();
        assert!(!format!("{:?}", strict.candidates).contains("example.com"));
        let relaxed = extract_with_policy(
            &events,
            None,
            AdmitPolicy {
                reject_locators: false,
                reject_instructions: true,
            },
        )
        .unwrap();
        assert!(format!("{:?}", relaxed.candidates).contains("example.com"));
    }
}
