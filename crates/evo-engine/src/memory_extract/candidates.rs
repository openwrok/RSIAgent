//! The three candidate families, derived without a model (plan2:AM-11,
//! plan2:D-64, plan2:RV-69, plan2:D-121, plan2:A1-05). Every text comes from
//! prepared events that passed the gate and from the redacted diff. A fix all
//! of whose changed paths the tripwire replaced is only a gap reason, as is
//! every fix when the diff names grader material.
use super::gate::gate;
use super::lines::{Line, Structured, cut, structured};
use super::prepare::{DiffInput, EventKind, Outcome, Prepared, ToolClass, TraceEvent, prepare};
use super::tripwire::{Class, Rule, detect, rules};
use evo_core::Result;
use evo_storage::memory::signal::{MemorySignal, SignalFamily, clean, normalize_path};
use std::cell::{Cell, OnceCell};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::rc::Rc;

pub const CANDIDATES_MAX: usize = 16;
const SUMMARY_MAX_BYTES: usize = 512;
const OWN_DETAILS_MAX_BYTES: usize = 4000;
const FIX_DETAILS_MAX_BYTES: usize = 2000;
const PATCH_PREFIX_MAX_BYTES: usize = 2000;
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
    work(gated.bytes_read as usize);
    let mut gap_reasons = prepared.gap_reasons.clone();
    gap_reasons.extend(gated.gap_reasons);
    let mut hidden = Hidden::new()?;
    let (sections, graded) = prepared
        .diff
        .as_ref()
        .map(|diff| sections(&diff.text, &mut hidden))
        .unwrap_or_default();
    let (executions, changes) = observed(&prepared.events, &gated.passed_event_indexes, &hidden)?;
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

/// A command, worked out once for all the results that share it.
struct Command {
    /// Cleaned, before it is normalized into a subject.
    text: String,
    subject: String,
    /// Of `text`; its subject is what candidates show.
    signal: Option<MemorySignal>,
    hit: OnceCell<Option<&'static str>>,
}

impl Command {
    fn new(raw: &str) -> Option<Rc<Self>> {
        work(raw.len());
        let subject = MemorySignal::command(raw)?.subject().to_owned();
        let text = clean(raw);
        Some(Rc::new(Self {
            signal: MemorySignal::command(&text),
            text,
            subject,
            hit: OnceCell::new(),
        }))
    }

    /// The first tripwire rule that matches the whole command.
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
}

/// A command result that passed the gate.
struct Execution {
    at: u64,
    command: Rc<Command>,
    failed: bool,
    exit_code: Option<i64>,
    output: Structured,
}

/// A passed change of one file.
struct Change {
    at: u64,
    file: Changed,
}

#[derive(Clone)]
struct Changed {
    /// Normalized; `None` for a hidden file, which only counts as a change.
    path: Option<Rc<str>>,
    /// The first rule that replaced something in the path, or that hides it, by
    /// its place in the rule file. A fix does not name such a path.
    taken: Option<usize>,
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

    /// What a change event of `path` changed; `None` when it names no file.
    fn change(&self, path: &str) -> Option<Changed> {
        let taken = self.replaced(path);
        if self.marked(path) {
            return Some(Changed { path: None, taken });
        }
        let path = normalize_path(path)?;
        Some(match self.paths.get(&path) {
            // Its section names it, so `rule` is not after a rule of its own.
            Some(&rule) => Changed {
                path: None,
                taken: Some(rule),
            },
            None => Changed {
                path: Some(path.into()),
                taken,
            },
        })
    }
}

/// Executions and changes, each ordered by `event_index`.
fn observed(
    events: &[TraceEvent],
    passed: &[u64],
    hidden: &Hidden,
) -> Result<(Vec<Execution>, Vec<Change>)> {
    let passed: BTreeSet<u64> = passed.iter().copied().collect();
    let mut ordered: Vec<&TraceEvent> = events.iter().collect();
    ordered.sort_by_key(|event| event.event_index);
    let mut calls: BTreeMap<&str, Call<'_>> = BTreeMap::new();
    let (mut executions, mut changes) = (Vec::new(), Vec::new());
    for event in ordered {
        if event.kind == EventKind::ToolCall {
            if let Some(id) = event.call_id.as_deref() {
                let call = Call {
                    event,
                    command: OnceCell::new(),
                    path: OnceCell::new(),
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
                Some((call, text)) => call.command.get_or_init(|| Command::new(text)).clone(),
                None => event.command.as_deref().and_then(Command::new),
            };
            let Some(command) = command else {
                continue;
            };
            executions.push(Execution {
                at: event.event_index,
                command,
                failed: outcome == Outcome::Error,
                exit_code: event.exit_code,
                output: {
                    let content = event.content.as_deref().unwrap_or("");
                    work(content.len());
                    structured(content)?
                },
            });
        } else if event.outcome != Some(Outcome::Error) {
            // A failed edit changed nothing.
            let path = match event.path.as_deref() {
                Some(path) => hidden.change(path),
                None => call.and_then(|call| {
                    let path = call.event.path.as_deref();
                    let change = || path.and_then(|path| hidden.change(path));
                    call.path.get_or_init(change).clone()
                }),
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
    signal: MemorySignal,
    failed: Option<bool>,
    /// As it reads with no byte limit, for the tripwire.
    whole: String,
    /// Within `SUMMARY_MAX_BYTES`.
    summary: String,
    own_details: Option<String>,
    at: u64,
    /// The first rule that matched a whole line or command this is built from.
    hit: Option<&'static str>,
    /// Set on a fix that has no path to name: the rule it is dropped for.
    withheld: Option<&'static str>,
}

fn joined(lines: &[Line]) -> String {
    let texts: Vec<&str> = lines.iter().map(|line| line.text.as_str()).collect();
    texts.join("\n")
}

fn first_hit<'a>(
    command: &Command,
    lines: impl IntoIterator<Item = &'a Line>,
) -> Result<Option<&'static str>> {
    Ok(command
        .hit()?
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
    fn advance(&mut self, changes: &'a [Change], to: usize, sections: &Sections<'_>) {
        for (at, change) in changes.iter().enumerate().take(to).skip(self.next) {
            work(1);
            if let Some(rule) = change.file.taken {
                self.taken.insert(rule, at);
                continue;
            }
            let Some(path) = change.file.path.as_deref() else {
                continue;
            };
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

/// `label`, the subject cut to leave room for `tail`, then `tail`.
fn summary_head(label: &str, subject: &str, tail: &str) -> String {
    let room = SUMMARY_MAX_BYTES - label.len() - tail.len();
    format!("{label}{}{tail}", cut(subject, room))
}

/// Free text takes the room left; nothing of it, no label.
fn push_text(summary: &mut String, label: &str, text: &str) {
    let text = cut(
        text,
        SUMMARY_MAX_BYTES.saturating_sub(summary.len() + label.len()),
    );
    if !text.is_empty() {
        summary.push_str(label);
        summary.push_str(text);
    }
}

/// Each item whole or not at all; with no item, no label.
fn push_items(summary: &mut String, label: &str, items: &[&str]) {
    let mut separator = label;
    for item in items {
        if summary.len() + separator.len() + item.len() <= SUMMARY_MAX_BYTES {
            summary.push_str(separator);
            summary.push_str(item);
            separator = ", ";
        }
    }
}

fn command_and_fix(
    executions: &[Execution],
    changes: &[Change],
    sections: &Sections<'_>,
    graded: Option<usize>,
    drafts: &mut Vec<Draft>,
) -> Result<()> {
    let rule_id = |at: usize| rules().map(|r| r.get(at).map(|rule| rule.rule_id.as_str()));
    let graded = graded.map(rule_id).transpose()?.flatten();
    // The execution before, of each command.
    let mut previous: BTreeMap<&str, &Execution> = BTreeMap::new();
    let mut latest = LastChanges::default();
    for run in executions {
        if let Some(failed) = previous.insert(&run.command.subject, run)
            && failed.failed
            && !run.failed
        {
            let from = changes.partition_point(|change| change.at <= failed.at);
            let to = changes.partition_point(|change| change.at < run.at);
            if from < to {
                latest.advance(changes, to, sections);
                // Of the paths changed between, in the order of their last change.
                let path = |&at: &usize| {
                    work(1);
                    changes[at].file.path.as_deref()
                };
                let paths = latest.all.range(from..).filter_map(path);
                let patched = latest.patched.range(from..).filter_map(path);
                let taken = latest.first_taken(from).map(rule_id).transpose()?.flatten();
                let dropped = (graded, taken);
                fix(failed, run.at, paths, patched, dropped, sections, drafts)?;
            }
        }
    }
    for run in previous.values() {
        let Some(exit_code) = run.exit_code else {
            continue;
        };
        let Some(signal) = run.command.signal.clone() else {
            continue;
        };
        let tail = format!(" -> exit {exit_code}");
        let mut whole = format!("command: {}{tail}", signal.subject());
        let mut summary = summary_head("command: ", signal.subject(), &tail);
        let diagnostic = run.output.first_diagnostic.as_ref().filter(|_| run.failed);
        if let Some(line) = diagnostic {
            whole.push_str(" | ");
            whole.push_str(&line.text);
            push_text(&mut summary, " | ", &line.text);
        }
        let lines = &run.output.lines;
        drafts.push(Draft {
            signal,
            failed: Some(run.failed),
            whole,
            summary,
            own_details: (!lines.is_empty()).then(|| joined(lines)),
            at: run.at,
            hit: first_hit(&run.command, lines.iter().chain(diagnostic))?,
            withheld: None,
        });
    }
    Ok(())
}

fn fix<'a>(
    failed: &Execution,
    succeeded_at: u64,
    paths: impl Iterator<Item = &'a str>,
    patched: impl Iterator<Item = &'a str>,
    // Why there is none: always, or when no path is left to name.
    (graded, taken): (Option<&'static str>, Option<&'static str>),
    sections: &Sections<'_>,
    drafts: &mut Vec<Draft>,
) -> Result<()> {
    let output = &failed.output;
    let Some(line) = output.first_diagnostic.as_ref().or(output.last.as_ref()) else {
        return Ok(());
    };
    let command = failed.command.signal.as_ref();
    let text = output.fix_text.as_deref().unwrap_or("");
    let Some(signal) = command.and_then(|command| command.fix_of(text)) else {
        return Ok(());
    };
    let shown: Vec<&str> = paths.take(CHANGED_PATHS_MAX).collect();
    if let Some(rule) = graded.or(taken.filter(|_| shown.is_empty())) {
        drafts.push(Draft {
            signal,
            failed: None,
            whole: String::new(),
            summary: String::new(),
            own_details: None,
            at: succeeded_at,
            hit: None,
            withheld: Some(rule),
        });
        return Ok(());
    }
    let qualifier = signal.qualifier().unwrap_or("");
    let whole = format!(
        "fix: {} | was: {qualifier} | changed: {}",
        signal.subject(),
        shown.join(", ")
    );
    let mut summary = summary_head("fix: ", signal.subject(), "");
    push_text(&mut summary, " | was: ", qualifier);
    push_items(&mut summary, " | changed: ", &shown);
    let mut details = joined(&output.lines);
    details.push('\n');
    for section in patched.filter_map(|path| sections.get(path)).flatten() {
        details.push_str(cut(section, FIX_DETAILS_MAX_BYTES));
        if details.len() >= FIX_DETAILS_MAX_BYTES {
            break;
        }
    }
    details.truncate(cut(&details, FIX_DETAILS_MAX_BYTES).len());
    drafts.push(Draft {
        signal,
        failed: None,
        whole,
        summary,
        own_details: Some(details),
        at: succeeded_at,
        hit: first_hit(&failed.command, output.lines.iter().chain([line]))?,
        withheld: None,
    });
    Ok(())
}

fn path_drafts(changes: &[Change], sections: &Sections<'_>, drafts: &mut Vec<Draft>) -> Result<()> {
    let last: BTreeMap<&str, u64> = changes
        .iter()
        .filter_map(|change| Some((change.file.path.as_deref()?, change.at)))
        .collect();
    for (path, at) in last {
        let (Some(parts), Some(signal)) = (sections.get(path), MemorySignal::path(path)) else {
            continue;
        };
        parts.iter().for_each(|part| work(part.len()));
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
        let whole = format!("edit: {} | hunks: {}", signal.subject(), hunks.join(", "));
        let mut summary = summary_head("edit: ", signal.subject(), "");
        if hunks.is_empty() {
            // A section without hunks keeps the bare label.
            push_items(&mut summary, "", &[" | hunks: "]);
        } else {
            push_items(&mut summary, " | hunks: ", &hunks);
        }
        drafts.push(Draft {
            whole,
            summary,
            signal,
            failed: None,
            own_details: Some(details),
            at,
            hit: None,
            withheld: None,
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

/// The last of each signal, then the withheld and the tripwire recheck, then the
/// cap.
fn select(drafts: Vec<Draft>, gap_reasons: &mut Vec<String>) -> Result<Vec<Candidate>> {
    let mut latest: BTreeMap<String, Draft> = BTreeMap::new();
    for mut draft in drafts {
        work(draft.whole.len());
        // The cut of a summary could shorten a match below what a rule needs.
        draft.hit = draft
            .hit
            .or(detect(&draft.whole)?.first().map(|hit| hit.rule_id));
        let sha256 = draft.signal.sha256()?;
        if latest.get(&sha256).is_none_or(|kept| kept.at <= draft.at) {
            latest.insert(sha256, draft);
        }
    }
    let mut ordered: Vec<(Candidate, Option<&'static str>, Option<&'static str>)> = latest
        .into_iter()
        .map(|(signal_sha256, draft)| {
            let candidate = Candidate {
                family: draft.signal.family(),
                signal: draft.signal,
                signal_sha256,
                failed: draft.failed,
                narrative_summary: draft.summary,
                own_details: draft
                    .own_details
                    .map(|text| cut(&text, OWN_DETAILS_MAX_BYTES).to_owned()),
                basis_event_index: draft.at,
            };
            (candidate, draft.hit, draft.withheld)
        })
        .collect();
    ordered.sort_by(|(a, ..), (b, ..)| {
        (priority(a), a.basis_event_index, &a.signal_sha256).cmp(&(
            priority(b),
            b.basis_event_index,
            &b.signal_sha256,
        ))
    });
    let mut kept = Vec::new();
    let mut truncated = 0usize;
    for (candidate, hit, withheld) in ordered {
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
            work(text.len());
            rule = rule.or(detect(text)?.first().map(|hit| hit.rule_id));
        }
        if let Some(rule) = withheld.or(rule).or(hit) {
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

/// Sections that name a hidden path are left out, and their paths noted. Of the
/// others, what is certainly of their file is kept. With them, the first rule of
/// a rubric line anywhere in the diff but inside a hunk of such a section.
fn sections<'a>(diff: &'a str, hidden: &mut Hidden) -> (Sections<'a>, Option<usize>) {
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
        {
            out.entry(path).or_default().push(&section[..end]);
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
