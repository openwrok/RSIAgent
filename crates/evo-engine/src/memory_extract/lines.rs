//! The structured lines of tool output (plan2:AM-11, plan2:D-121). Everything
//! else is dropped. The patterns are data: `[[structured_line]]` tables at the
//! end of `governance/memory-extractor.toml`.
use super::admit::{
    AdmitPolicy, AdmittedLine, AdmittedQualifier, admit_line_with_policy,
    admit_qualifier_with_policy,
};
use super::tripwire::{
    Class, detect, detect_corroborated_rubric, quoted, read_tables, regex_builder, rules,
};
use evo_core::{Error, Result};
use evo_storage::memory::signal::{clean, normalize_error_line};
use regex_automata::{Anchored, Input, meta};
use std::collections::BTreeSet;
use std::sync::OnceLock;

const RULES: &str = include_str!("../../../../governance/memory-extractor.toml");
const HEADER: &str = "[[structured_line]]";
pub const LINE_MAX_BYTES: usize = 240;
pub const LINES_MAX: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineClass {
    Diagnostic,
    FileLineLocation,
    TestCaseResult,
    Summary,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub class: LineClass,
    /// Cleaned and at most `LINE_MAX_BYTES`.
    pub text: String,
    /// The tripwire rule that matches the line before it was cut.
    pub hit: Option<&'static str>,
}

/// What candidates take from one output.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Structured {
    /// The first `LINES_MAX`, in output order.
    pub lines: Vec<Line>,
    /// Of the whole output, as is `last`.
    pub first_diagnostic: Option<Line>,
    pub last: Option<Line>,
    /// The first diagnostic, else the last line, cleaned and not cut: what a
    /// fix is qualified by.
    pub fix_text: Option<String>,
}

struct Patterns {
    regex: meta::Regex,
    /// By pattern index.
    classes: Vec<LineClass>,
}

fn parse(text: &str) -> Result<Patterns> {
    let bad = |what: &str| Error::Invalid(format!("structured lines: {what}"));
    let start = text
        .find(&format!("\n{HEADER}\n"))
        .ok_or_else(|| bad("none"))?;
    let tables = read_tables(&text[start..], HEADER).map_err(|_| bad("line"))?;
    let mut classes = Vec::with_capacity(tables.len());
    let mut patterns = Vec::with_capacity(tables.len());
    for table in tables {
        let (mut class, mut pattern) = (None, None);
        for (_, key, value) in table {
            let value = quoted(value).ok_or_else(|| bad("value"))?;
            let repeated = match key {
                "class" => class.replace(value).is_some(),
                "pattern" => pattern.replace(value).is_some(),
                _ => return Err(bad("key")),
            };
            if repeated {
                return Err(bad("repeated key"));
            }
        }
        classes.push(match class {
            Some("diagnostic") => LineClass::Diagnostic,
            Some("file_line_location") => LineClass::FileLineLocation,
            Some("test_case_result") => LineClass::TestCaseResult,
            Some("summary") => LineClass::Summary,
            _ => return Err(bad("class")),
        });
        // Free prose must not match further into a line.
        patterns.push(
            pattern
                .filter(|p| p.starts_with('^'))
                .ok_or_else(|| bad("pattern"))?,
        );
    }
    let regex = regex_builder()
        .build_many(&patterns)
        .map_err(|_| bad("pattern"))?;
    Ok(Patterns { regex, classes })
}

fn patterns() -> Result<&'static Patterns> {
    static PARSED: OnceLock<Option<Patterns>> = OnceLock::new();
    PARSED
        .get_or_init(|| parse(RULES).ok())
        .as_ref()
        .ok_or(Error::Internal)
}

/// Cut at a character boundary.
pub(super) fn cut(text: &str, max_bytes: usize) -> &str {
    let mut end = max_bytes.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn line(class: LineClass, full: &str) -> Result<Line> {
    Ok(Line {
        class,
        text: cut(full, LINE_MAX_BYTES).to_owned(),
        hit: detect(full)?.first().map(|hit| hit.rule_id),
    })
}

/// An admitted structured line paired with any pre-admission secret tripwire
/// hit on the cleaned full line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct AdmittedStructuredLine {
    pub text: AdmittedLine,
    pub hit: Option<&'static str>,
}

/// Admitted lines extracted from one execution's output, plus pre-admission
/// `fix_text` used solely to derive `signal_sha256`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct AdmittedStructured {
    pub lines: Vec<AdmittedStructuredLine>,
    pub first_diagnostic: Option<AdmittedStructuredLine>,
    pub last: Option<AdmittedStructuredLine>,
    /// Pre-admission cleaned line of `first_diagnostic`, else `last`, used only
    /// to compute the fix signal digest and immediately discarded.
    pub fix_text: Option<String>,
    pub fix_qualifier: Option<AdmittedQualifier>,
    /// First `Class::Secret` tripwire rule that matched any structured line
    /// after cleaning (even if admission masked or dropped that line).
    pub secret_hit: Option<&'static str>,
    /// Indexes in `tripwire::rules()` of any standalone rubric rule that hit
    /// any line of the output after cleaning.
    pub rubric_hits: BTreeSet<usize>,
    /// Indexes in `tripwire::rules()` of any contextual corroborated rubric
    /// marker that hit any line of the output after cleaning.
    pub corroborated_rubric_hits: BTreeSet<usize>,
}

fn error_word_regex() -> &'static meta::Regex {
    static RE: OnceLock<meta::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex_builder()
            .build(
                r"(?i:\b(?:error|errors|failed|failure|fatal|panic|panicked|exception|undefined|unresolved|cannot|can't|could not|not found|no such|permission denied|denied|refused|invalid|unexpected|missing|mismatch|mismatched|syntax|traceback|abort|aborted|segfault|timeout|timed out|nil pointer|null pointer|out of bounds|index out of range|does not exist|not assignable|multiple definition|unrecognized|conflict|corrupt|violation|forbidden|unauthorized|rejected|crashed|killed)\b|[A-Za-z_][A-Za-z0-9_]*(?:Error|Exception)\b)",
            )
            .expect("error word regex must compile")
    })
}

fn contains_error_word(line: &str) -> bool {
    error_word_regex().is_match(line)
}

/// Extract and admit structured lines from one execution's output. When
/// `failed` is true, any line containing an error word is also treated as a
/// diagnostic candidate (plan2:AM-11, plan2:D-121).
pub(super) fn structured_admitted(
    content: &str,
    failed: bool,
    policy: AdmitPolicy,
) -> Result<AdmittedStructured> {
    let patterns = patterns()?;
    let all_rules = rules()?;
    let mut out = AdmittedStructured::default();
    let mut last_full: Option<String> = None;
    let mut diag_full: Option<String> = None;
    for raw in content.lines() {
        let full = clean(raw);
        if full.is_empty() {
            continue;
        }
        let hits = detect(&full)?;
        let mut secret_hit = None;
        for hit in &hits {
            if hit.class == Class::Rubric {
                if let Some(pos) = all_rules.iter().position(|r| r.rule_id == hit.rule_id) {
                    out.rubric_hits.insert(pos);
                }
            } else if secret_hit.is_none() {
                secret_hit = Some(hit.rule_id);
            }
        }
        for hit in detect_corroborated_rubric(&full)? {
            if let Some(pos) = all_rules.iter().position(|r| r.rule_id == hit.rule_id) {
                out.corroborated_rubric_hits.insert(pos);
            }
        }
        let input = Input::new(&full).anchored(Anchored::Yes);
        let class = match patterns.regex.search(&input) {
            Some(found) => {
                let matched = patterns.classes[found.pattern().as_usize()];
                if failed && matched == LineClass::FileLineLocation && contains_error_word(&full) {
                    LineClass::Diagnostic
                } else {
                    matched
                }
            }
            None if failed && contains_error_word(&full) && !full.ends_with(['?', '？']) => {
                LineClass::Diagnostic
            }
            None => continue,
        };
        if out.secret_hit.is_none() {
            out.secret_hit = secret_hit;
        }
        let Some(admitted) = admit_line_with_policy(&full, policy) else {
            continue;
        };
        let item = AdmittedStructuredLine {
            text: admitted,
            hit: secret_hit,
        };
        if out.lines.len() < LINES_MAX {
            out.lines.push(item.clone());
        }
        if class == LineClass::Diagnostic && out.first_diagnostic.is_none() {
            out.first_diagnostic = Some(item.clone());
            diag_full = Some(full.clone());
        }
        out.last = Some(item);
        last_full = Some(full);
    }
    if let Some(fix_raw) = diag_full.or(last_full) {
        out.fix_qualifier =
            normalize_error_line(&fix_raw).and_then(|q| admit_qualifier_with_policy(&q, policy));
        out.fix_text = Some(fix_raw);
    }
    Ok(out)
}

pub fn structured(content: &str) -> Result<Structured> {
    let patterns = patterns()?;
    let mut out = Structured::default();
    let mut last = None;
    let mut diagnostic = None;
    for raw in content.lines() {
        let full = clean(raw);
        let input = Input::new(&full).anchored(Anchored::Yes);
        let Some(found) = patterns.regex.search(&input) else {
            continue;
        };
        let class = patterns.classes[found.pattern().as_usize()];
        if out.lines.len() < LINES_MAX {
            out.lines.push(line(class, &full)?);
        }
        if class == LineClass::Diagnostic && out.first_diagnostic.is_none() {
            out.first_diagnostic = Some(line(class, &full)?);
            diagnostic = Some(full.clone());
        }
        last = Some((class, full));
    }
    if let Some((class, full)) = last {
        out.last = Some(line(class, &full)?);
        out.fix_text = diagnostic.or(Some(full));
    }
    Ok(out)
}
