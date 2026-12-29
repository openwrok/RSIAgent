//! The structured lines of tool output (plan2:AM-11, plan2:D-121). Everything
//! else is dropped. The patterns are data: `[[structured_line]]` tables at the
//! end of `governance/memory-extractor.toml`.
use super::tripwire::{detect, quoted, read_tables, regex_builder};
use evo_core::{Error, Result};
use evo_storage::memory::signal::clean;
use regex_automata::{Anchored, Input, meta};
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
