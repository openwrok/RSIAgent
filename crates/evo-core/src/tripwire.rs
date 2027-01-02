//! Credentials and grader material in ingested text (plan2:AM-11, plan2:D-64).
//! The rules are data in `governance/memory-tripwire.toml`. Nothing here keeps or
//! prints the text a rule matched.
use crate::{Error, Result};
use regex_automata::{meta, util::syntax};
use std::collections::BTreeSet;
use std::ops::Range;
use std::sync::OnceLock;

const RULES: &str = include_str!("../../../governance/memory-tripwire.toml");
/// Replacing can put new text next to a key name. A text still matching after
/// this many passes is replaced whole.
const PASSES: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Secret,
    Rubric,
}

#[derive(Debug)]
pub struct Rule {
    pub rule_id: String,
    pub class: Class,
    pub min_entropy: Option<f64>,
    pub strong_value_gate: bool,
    /// When true, this rubric marker is contextual and does not redact or void
    /// an execution alone; it requires another distinct grader marker in the
    /// same execution.
    pub corroborated: bool,
    regex: meta::Regex,
    /// What these rules cannot say in one pattern without look-around.
    value_needs: Option<meta::Regex>,
    unless: Option<meta::Regex>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub rule_id: &'static str,
    pub class: Class,
    /// Bytes of the scanned text, on character boundaries.
    pub range: Range<usize>,
}

pub fn rules() -> Result<&'static [Rule]> {
    static PARSED: OnceLock<Option<Vec<Rule>>> = OnceLock::new();
    PARSED
        .get_or_init(|| parse_rules(RULES).ok())
        .as_deref()
        .ok_or(Error::Internal)
}

#[derive(Default)]
struct Draft<'a> {
    rule_id: Option<&'a str>,
    class: Option<&'a str>,
    pattern: Option<&'a str>,
    min_entropy: Option<f64>,
    value_needs: Option<&'a str>,
    unless: Option<&'a str>,
    value_gate: Option<&'a str>,
    corroboration: Option<&'a str>,
}

/// The `key = value` lines of one table, each with its line number.
#[doc(hidden)]
pub type Table<'a> = Vec<(usize, &'a str, &'a str)>;

/// Read tables that all open with `header`; comments and blank lines are the
/// only other lines. The error is the number of the refused line.
#[doc(hidden)]
pub fn read_tables<'a>(text: &'a str, header: &str) -> std::result::Result<Vec<Table<'a>>, usize> {
    let mut tables: Vec<Table<'a>> = Vec::new();
    for (number, line) in text.lines().enumerate() {
        let (number, line) = (number + 1, line.trim());
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == header {
            tables.push(Table::new());
            continue;
        }
        let table = tables.last_mut().ok_or(number)?;
        let (key, value) = line.split_once('=').ok_or(number)?;
        table.push((number, key.trim_end(), value.trim_start()));
    }
    Ok(tables)
}

/// A single-quoted string, taken as it stands.
#[doc(hidden)]
pub fn quoted(value: &str) -> Option<&str> {
    value
        .strip_prefix('\'')
        .and_then(|v| v.strip_suffix('\''))
        .filter(|v| !v.contains('\''))
}

/// The regex setup of every rule file: ASCII semantics over bytes.
#[doc(hidden)]
pub fn regex_builder() -> meta::Builder {
    let mut builder = meta::Regex::builder();
    builder
        .syntax(syntax::Config::new().unicode(false).utf8(false))
        .configure(meta::Config::new().utf8_empty(false));
    builder
}

/// Read `[[rule]]` tables: single-quoted strings, and a number for
/// `min_entropy`. `value_needs` is a pattern the value must match; `unless` one
/// that, matching the whole match, makes it no hit. Anything else is refused.
pub fn parse_rules(text: &str) -> Result<Vec<Rule>> {
    let bad = |line: usize| Error::Invalid(format!("tripwire rules: line {line}"));
    let mut drafts: Vec<Draft<'_>> = Vec::new();
    for table in read_tables(text, "[[rule]]").map_err(bad)? {
        let mut draft = Draft::default();
        for (number, key, value) in table {
            let string = || quoted(value).ok_or_else(|| bad(number));
            let repeated = match key {
                "rule_id" => draft.rule_id.replace(string()?).is_some(),
                "class" => draft.class.replace(string()?).is_some(),
                "pattern" => draft.pattern.replace(string()?).is_some(),
                "value_needs" => draft.value_needs.replace(string()?).is_some(),
                "unless" => draft.unless.replace(string()?).is_some(),
                "value_gate" => draft.value_gate.replace(string()?).is_some(),
                "corroboration" => draft.corroboration.replace(string()?).is_some(),
                "min_entropy" => {
                    let bits: f64 = value.parse().map_err(|_| bad(number))?;
                    if !(0.0..=8.0).contains(&bits) {
                        return Err(bad(number));
                    }
                    draft.min_entropy.replace(bits).is_some()
                }
                _ => return Err(bad(number)),
            };
            if repeated {
                return Err(bad(number));
            }
        }
        drafts.push(draft);
    }
    let mut seen = BTreeSet::new();
    let mut rules = Vec::with_capacity(drafts.len());
    for draft in drafts {
        let (Some(id), Some(class), Some(pattern)) = (draft.rule_id, draft.class, draft.pattern)
        else {
            return Err(Error::Invalid("tripwire rules: missing key".into()));
        };
        let invalid = || Error::Invalid(format!("tripwire rules: rule {id}"));
        let id_byte = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_';
        if id.is_empty() || !id.bytes().all(id_byte) || !seen.insert(id) {
            return Err(invalid());
        }
        let class = match class {
            "secret" => Class::Secret,
            "rubric" => Class::Rubric,
            _ => return Err(invalid()),
        };
        let strong_value_gate = match draft.value_gate {
            None => false,
            Some("strong") => true,
            Some(_) => return Err(invalid()),
        };
        let corroborated = match (class, draft.corroboration) {
            (_, None) => false,
            (Class::Rubric, Some("pair")) => true,
            _ => return Err(invalid()),
        };
        let build = |p| regex_builder().build(p).map_err(|_| invalid());
        rules.push(Rule {
            rule_id: id.to_owned(),
            class,
            min_entropy: draft.min_entropy,
            strong_value_gate,
            corroborated,
            regex: build(pattern)?,
            value_needs: draft.value_needs.map(build).transpose()?,
            unless: draft.unless.map(build).transpose()?,
        });
    }
    if rules.is_empty() {
        return Err(Error::Invalid("tripwire rules: none".into()));
    }
    Ok(rules)
}

/// Shannon entropy in bits per byte.
fn entropy(value: &[u8]) -> f64 {
    let mut counts = [0usize; 256];
    for &b in value {
        counts[usize::from(b)] += 1;
    }
    let total = value.len() as f64;
    counts
        .iter()
        .filter(|&&n| n > 0)
        .map(|&n| {
            let p = n as f64 / total;
            -p * p.log2()
        })
        .sum()
}

/// Input-side value-strength gate for assignment, CLI option, and URL password
/// rules (plan2:AM-11, plan2:D-64). Rejects template/placeholder syntax, short
/// pure-digit values (<= 8 digits), and values made solely of plain-case
/// alphabetical words.
#[doc(hidden)]
pub fn value_passes_strength_gate(raw: &str) -> bool {
    let v = raw.trim();
    if v.is_empty() {
        return false;
    }
    if is_placeholder_value(v) {
        return false;
    }
    if v.len() <= 8 && v.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if is_plain_alpha_words(v) {
        return false;
    }
    true
}

#[doc(hidden)]
pub fn is_placeholder_value(v: &str) -> bool {
    if v.starts_with('$')
        || v.contains("${")
        || v.contains("$(")
        || (v.contains("{{") && v.contains("}}"))
    {
        return true;
    }
    if let Some(inner) = v.strip_prefix('{').and_then(|s| s.strip_suffix('}'))
        && (inner.is_empty()
            || inner.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b' ' | b':')
            }))
    {
        return true;
    }
    if let Some(inner) = v.strip_prefix('<').and_then(|s| s.strip_suffix('>'))
        && (inner.is_empty()
            || inner.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b' ' | b':')
            }))
    {
        return true;
    }
    if has_printf_placeholder(v) {
        return true;
    }
    false
}

fn has_printf_placeholder(v: &str) -> bool {
    let bytes = v.as_bytes();
    if bytes.len() == 2
        && bytes[0] == b'%'
        && matches!(
            bytes[1],
            b's' | b'd' | b'v' | b'q' | b'r' | b'x' | b'u' | b'f'
        )
    {
        return true;
    }
    if v.starts_with("%(") && v.contains(')') {
        return true;
    }
    let mut i = 0;
    let mut found = false;
    while i + 1 < bytes.len() {
        if bytes[i] == b'%'
            && matches!(
                bytes[i + 1],
                b's' | b'd' | b'v' | b'q' | b'r' | b'x' | b'u' | b'f'
            )
        {
            let left_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            let right_ok = i + 2 == bytes.len() || !bytes[i + 2].is_ascii_alphanumeric();
            if left_ok && right_ok {
                found = true;
                break;
            }
        }
        i += 1;
    }
    found
        && v.bytes().all(|b| {
            b.is_ascii_alphabetic()
                || matches!(
                    b,
                    b'%' | b' ' | b'-' | b'_' | b'.' | b':' | b'/' | b'(' | b')'
                )
        })
}

/// Whether `v` is made solely of plain-case alphabetical words (all lower, all
/// upper, Title Case, or clean camelCase/PascalCase) separated by benign word
/// delimiters, with no digits and no secret-like random symbols.
#[doc(hidden)]
pub fn is_plain_alpha_words(v: &str) -> bool {
    let v = v.trim();
    if v.is_empty() {
        return false;
    }
    let trimmed = if v.contains(' ') {
        v.trim_end_matches(['.', ':', '!', '?'])
    } else {
        v
    };
    if trimmed.is_empty() {
        return false;
    }
    let has_space = trimmed.contains(' ');
    if !trimmed.bytes().all(|b| {
        b.is_ascii_alphabetic()
            || matches!(
                b,
                b' ' | b'\t' | b'-' | b'_' | b'.' | b'+' | b':' | b'/' | b',' | b'\''
            )
            || (has_space && matches!(b, b';' | b'(' | b')'))
    }) {
        return false;
    }
    let mut words = Vec::new();
    for piece in trimmed.split(|c: char| !c.is_ascii_alphabetic()) {
        if !piece.is_empty() {
            words.push(piece);
        }
    }
    if words.is_empty() {
        return false;
    }
    for word in &words {
        if !is_plain_case_word(word) {
            return false;
        }
    }
    // Any long word (>= 8 letters) must look pronounceable, not random letters.
    if words
        .iter()
        .any(|w| w.len() >= 8 && is_unpronounceable_alpha(w))
    {
        return false;
    }
    true
}

fn is_plain_case_word(word: &str) -> bool {
    let bytes = word.as_bytes();
    if bytes.iter().all(u8::is_ascii_lowercase) || bytes.iter().all(u8::is_ascii_uppercase) {
        return true;
    }
    if bytes[0].is_ascii_uppercase() && bytes[1..].iter().all(u8::is_ascii_lowercase) {
        return true;
    }
    // Clean camelCase / PascalCase: split on case boundaries and verify pieces
    // look like ordinary words rather than random mixed-case tokens.
    let mut pieces = Vec::new();
    let mut start = 0;
    for i in 1..bytes.len() {
        let prev = bytes[i - 1];
        let curr = bytes[i];
        let next_lower = bytes.get(i + 1).is_some_and(u8::is_ascii_lowercase);
        if (prev.is_ascii_lowercase() && curr.is_ascii_uppercase())
            || (prev.is_ascii_uppercase() && curr.is_ascii_uppercase() && next_lower)
        {
            pieces.push(&word[start..i]);
            start = i;
        }
    }
    pieces.push(&word[start..]);
    if pieces.len() < 2 {
        return false;
    }
    let total: usize = pieces.iter().map(|p| p.len()).sum();
    let short_count = pieces.iter().filter(|p| p.len() <= 2).count();
    let single_count = pieces.iter().filter(|p| p.len() == 1).count();
    if single_count > 0 || short_count > 1 || (total as f64 / pieces.len() as f64) < 3.0 {
        return false;
    }
    pieces
        .iter()
        .all(|p| p.len() < 4 || !is_unpronounceable_alpha(p))
}

#[doc(hidden)]
pub fn is_unpronounceable_alpha(word: &str) -> bool {
    let mut vowels = 0usize;
    let mut total = 0usize;
    let mut max_consonants = 0usize;
    let mut cur_consonants = 0usize;
    for b in word.bytes() {
        if !b.is_ascii_alphabetic() {
            cur_consonants = 0;
            continue;
        }
        total += 1;
        let lower = b.to_ascii_lowercase();
        if matches!(lower, b'a' | b'e' | b'i' | b'o' | b'u' | b'y') {
            vowels += 1;
            cur_consonants = 0;
        } else {
            cur_consonants += 1;
            max_consonants = max_consonants.max(cur_consonants);
        }
    }
    if total == 0 {
        return false;
    }
    max_consonants >= 6 || (total >= 8 && (vowels as f64 / total as f64) < 0.12)
}

/// Every standalone hit, ordered and with overlaps merged. Contextual
/// corroborated rubric rules are evaluated separately per execution via
/// `detect_corroborated_rubric`.
pub fn detect(text: &str) -> Result<Vec<Hit>> {
    detect_filtered(text, |rule| !rule.corroborated)
}

/// Every corroborated rubric marker hit, ordered and with overlaps merged.
pub fn detect_corroborated_rubric(text: &str) -> Result<Vec<Hit>> {
    detect_filtered(text, |rule| {
        rule.corroborated && rule.class == Class::Rubric
    })
}

fn detect_filtered(text: &str, include: impl Fn(&Rule) -> bool) -> Result<Vec<Hit>> {
    let mut found = Vec::new();
    for rule in rules()? {
        if !include(rule) {
            continue;
        }
        let mut captures = rule.regex.create_captures();
        let mut at = 0;
        while at <= text.len() {
            let input = regex_automata::Input::new(text).range(at..);
            rule.regex.search_captures(&input, &mut captures);
            let Some(whole) = captures.get_match() else {
                break;
            };
            let span = captures.get_group_by_name("value");
            let (mut start, mut end) =
                span.map_or((whole.start(), whole.end()), |s| (s.start, s.end));
            // What a pattern reads behind the value may start the next match.
            at = end.max(whole.start() + 1);
            let low = |min| entropy(&text.as_bytes()[start..end]) < min;
            let found_in =
                |r: &meta::Regex, range: Range<usize>| r.is_match(&text.as_bytes()[range]);
            if rule.min_entropy.is_some_and(low)
                || (rule.strong_value_gate && !value_passes_strength_gate(&text[start..end]))
                || (rule.value_needs.as_ref()).is_some_and(|r| !found_in(r, start..end))
                || (rule.unless.as_ref()).is_some_and(|r| found_in(r, whole.range()))
            {
                continue;
            }
            // Bytes are matched, so widen to whole characters.
            while !text.is_char_boundary(start) {
                start -= 1;
            }
            while !text.is_char_boundary(end) {
                end += 1;
            }
            found.push(Hit {
                rule_id: &rule.rule_id,
                class: rule.class,
                range: start..end,
            });
        }
    }
    Ok(merge(found))
}

/// Stable: among equal starts the earlier rule, pushed first, names the range.
fn merge(mut hits: Vec<Hit>) -> Vec<Hit> {
    hits.sort_by_key(|hit| hit.range.start);
    let mut out: Vec<Hit> = Vec::with_capacity(hits.len());
    for hit in hits {
        match out.last_mut() {
            Some(last) if hit.range.start < last.range.end => {
                last.range.end = last.range.end.max(hit.range.end);
            }
            _ => out.push(hit),
        }
    }
    out
}

fn replace(text: &str, hits: &[Hit]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut end = 0;
    for hit in hits {
        out.push_str(&text[end..hit.range.start]);
        out.push_str("[REDACTED:");
        out.push_str(hit.rule_id);
        out.push(']');
        end = hit.range.end;
    }
    out.push_str(&text[end..]);
    out
}

/// Redact `kept`, which is the original text without the `removed` ranges. `raw`
/// is what `detect` found in the original: whatever survives of each hit goes,
/// as does anything the removal joined together. No rule matches the result.
pub fn redact(kept: &str, raw: &[Hit], removed: &[Range<usize>]) -> Result<String> {
    // Removed bytes before each range.
    let mut before = Vec::with_capacity(removed.len());
    let mut total = 0;
    for range in removed {
        before.push(total);
        total += range.len();
    }
    let map = |at: usize| {
        let i = removed.partition_point(|r| r.start < at);
        match i.checked_sub(1) {
            Some(i) => at - before[i] - (at.min(removed[i].end) - removed[i].start),
            None => at,
        }
    };
    let mut hits = detect(kept)?;
    hits.extend(raw.iter().filter_map(|hit| {
        let range = map(hit.range.start)..map(hit.range.end);
        (!range.is_empty()).then(|| Hit {
            range,
            ..hit.clone()
        })
    }));
    let mut hits = merge(hits);
    let mut text = kept.to_owned();
    for _ in 0..PASSES {
        if hits.is_empty() {
            return Ok(text);
        }
        text = replace(&text, &hits);
        hits = detect(&text)?;
    }
    Ok(match hits.first() {
        Some(hit) => format!("[REDACTED:{}]", hit.rule_id),
        None => text,
    })
}

/// Detects standalone tripwire hits in `text` and redacts them using the
/// compiled-in ruleset, equivalent to `redact(text, &detect(text)?, &[])`.
pub fn redact_text(text: &str) -> Result<String> {
    let raw = detect(text)?;
    redact(text, &raw, &[])
}
