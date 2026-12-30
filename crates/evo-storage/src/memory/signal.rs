//! Signal normalization and `rsia.memory_signal.v1` (plan2:D-64). Input is the
//! text after redaction. A change to these rules, the three families or the
//! length limits is a new schema version, never a recomputation.
use evo_core::{Result, canonical_fingerprint};
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;

pub const SIGNAL_SCHEMA: &str = "rsia.memory_signal.v1";
const SUBJECT_MAX_BYTES: usize = 512;
const QUALIFIER_MAX_BYTES: usize = 256;
/// A temporary path is replaced only at the start or after one of these bytes.
const TEMPORARY_PATH_OPENERS: &[u8] = b" \"'`=:(><,;|[{";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalFamily {
    Command,
    Fix,
    Path,
}

/// What a record is about. It is only a digest preimage, never stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemorySignal {
    schema: String,
    family: SignalFamily,
    subject: String,
    qualifier: Option<String>,
}

impl MemorySignal {
    fn new(family: SignalFamily, subject: String, qualifier: Option<String>) -> Self {
        Self {
            schema: SIGNAL_SCHEMA.into(),
            family,
            subject,
            qualifier,
        }
    }

    /// The latest result of one command.
    pub fn command(command: &str) -> Option<Self> {
        Some(Self::new(
            SignalFamily::Command,
            normalize_command(command)?,
            None,
        ))
    }

    /// A command that failed and then succeeded, with the failing line.
    pub fn fix(command: &str, error_line: &str) -> Option<Self> {
        Self::command(command)?.fix_of(error_line)
    }

    /// `fix` for the command of this command signal, which is not normalized
    /// again. `None` for another family.
    pub fn fix_of(&self, error_line: &str) -> Option<Self> {
        (self.family == SignalFamily::Command).then_some(())?;
        Some(Self::new(
            SignalFamily::Fix,
            self.subject.clone(),
            Some(normalize_error_line(error_line)?),
        ))
    }

    /// `fix` for a command subject that was already normalized by
    /// `normalize_command`, avoiding re-normalizing the command on every fix.
    pub fn fix_sha256_for_subject(
        normalized_command: &str,
        error_line: &str,
    ) -> Result<Option<String>> {
        if normalized_command.is_empty() {
            return Ok(None);
        }
        let Some(qualifier) = normalize_error_line(error_line) else {
            return Ok(None);
        };
        let signal = Self::new(
            SignalFamily::Fix,
            normalized_command.to_owned(),
            Some(qualifier),
        );
        signal.sha256().map(Some)
    }

    /// A change to one file.
    pub fn path(path: &str) -> Option<Self> {
        Some(Self::new(SignalFamily::Path, normalize_path(path)?, None))
    }

    pub fn family(&self) -> SignalFamily {
        self.family
    }

    pub fn subject(&self) -> &str {
        &self.subject
    }

    pub fn qualifier(&self) -> Option<&str> {
        self.qualifier.as_deref()
    }

    /// `signal_sha256`.
    pub fn sha256(&self) -> Result<String> {
        canonical_fingerprint(self)
    }
}

/// Unicode NFKC normalization as a String.
pub fn nfkc(text: &str) -> String {
    text.nfkc().collect()
}

/// NFKC, then case folding, one character at a time on demand. Lowercasing
/// stands in for folding: they differ for no character of an ASCII wrapper name.
pub fn nfkc_folded(text: &str) -> impl Iterator<Item = char> + '_ {
    text.nfkc().flat_map(char::to_lowercase)
}

/// A command as a signal subject; `None` when nothing is left.
pub fn normalize_command(raw: &str) -> Option<String> {
    let text = clean(raw);
    finish(replace_volatile(strip_prefixes(&text)), SUBJECT_MAX_BYTES)
}

/// An error line as a signal qualifier.
pub fn normalize_error_line(raw: &str) -> Option<String> {
    let text = replace_volatile(&clean(raw));
    let text = replace(&text, |_, rest| {
        let digits = rest.strip_prefix(':').map(|r| run(r, u8::is_ascii_digit))?;
        (digits > 0).then_some((1 + digits, ":<n>"))
    });
    finish(text, QUALIFIER_MAX_BYTES)
}

/// A worktree-relative path as a signal subject. Absolute paths, `..`
/// components and backslashes yield no signal.
pub fn normalize_path(raw: &str) -> Option<String> {
    let text = clean(raw);
    let mut path = text.as_str();
    while let Some(rest) = path.strip_prefix("./") {
        path = rest;
    }
    if path.starts_with('/') || path.contains('\\') || path.split('/').any(|c| c == "..") {
        return None;
    }
    finish(path.to_owned(), SUBJECT_MAX_BYTES)
}

/// Cut at a character boundary; an empty result is no signal.
fn finish(mut text: String, max_bytes: usize) -> Option<String> {
    let mut end = max_bytes.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    (!text.is_empty()).then_some(text)
}

/// NFC, no escape sequences or control characters, single spaces, trimmed.
pub fn clean(raw: &str) -> String {
    let composed: String = raw.nfc().collect();
    let mut out = String::with_capacity(composed.len());
    let mut chars = composed.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\u{1b}' => skip_escape(&mut chars),
            '\n' | '\r' | '\t' | ' ' => {
                if !out.ends_with(' ') {
                    out.push(' ');
                }
            }
            '\0'..='\u{1f}' | '\u{7f}' => {}
            _ => out.push(c),
        }
    }
    out.trim_matches(' ').to_owned()
}

/// Consume the rest of an ANSI sequence after `ESC`: CSI, OSC, or a short form
/// of intermediates and one final byte.
fn skip_escape(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    match chars.peek() {
        Some('[') => {
            chars.next();
            while chars
                .next_if(|c| ('\u{20}'..='\u{3f}').contains(c))
                .is_some()
            {}
            chars.next_if(|c| ('\u{40}'..='\u{7e}').contains(c));
        }
        Some(']') => {
            chars.next();
            while let Some(c) = chars.next() {
                if c == '\u{7}' || (c == '\u{1b}' && chars.next_if_eq(&'\\').is_some()) {
                    break;
                }
            }
        }
        _ => {
            while chars
                .next_if(|c| ('\u{20}'..='\u{2f}').contains(c))
                .is_some()
            {}
            chars.next_if(|c| ('\u{30}'..='\u{7e}').contains(c));
        }
    }
}

/// Drop leading `cd <arg> && ` and `NAME=value ` until neither matches. A value
/// with an unpaired quote, backtick or parenthesis is left alone rather than cut
/// inside it.
fn strip_prefixes(mut text: &str) -> &str {
    loop {
        if let Some((argument, rest)) = text.strip_prefix("cd ").and_then(|t| t.split_once(' '))
            && !argument.is_empty()
            && let Some(rest) = rest.strip_prefix("&& ")
        {
            text = rest;
            continue;
        }
        if let Some((word, rest)) = text.split_once(' ')
            && let Some((name, value)) = word.split_once('=')
            && name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && name.bytes().all(|b| is_word(&b))
            && is_paired(value)
        {
            text = rest;
            continue;
        }
        return text;
    }
}

fn is_paired(value: &str) -> bool {
    let count = |c| value.matches(c).count();
    ['"', '\'', '`'].into_iter().all(|q| count(q) % 2 == 0) && count('(') == count(')')
}

/// UUIDs, timestamps, temporary paths, hex and long decimal numbers, in that
/// order.
fn replace_volatile(text: &str) -> String {
    let text = replace(text, |before, rest| {
        let length = uuid_length(rest.as_bytes())?;
        bounded(before, rest, length).then_some((length, "<uuid>"))
    });
    let text = replace(&text, |before, rest| {
        let length = timestamp_length(rest.as_bytes())?;
        (!before.is_some_and(|b| b.is_ascii_digit())).then_some((length, "<ts>"))
    });
    let text = replace(&text, |before, rest| {
        let starts_here = before.is_none_or(|b| TEMPORARY_PATH_OPENERS.contains(&b));
        if !starts_here || !(rest.starts_with("/tmp/") || rest.starts_with("/var/folders/")) {
            return None;
        }
        Some((
            rest.find([' ', '"', '\'', '`', ':']).unwrap_or(rest.len()),
            "<tmp>",
        ))
    });
    // A run is only counted where it may begin a word: counting it from each
    // of its bytes is quadratic.
    let text = replace(&text, |before, rest| {
        if inside_word(before) {
            return None;
        }
        let length = match rest.strip_prefix("0x") {
            Some(digits) => 2 + run(digits, u8::is_ascii_hexdigit),
            None => run(rest, |b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        };
        let long_enough = if rest.starts_with("0x") { 3 } else { 12 };
        (length >= long_enough && bounded(before, rest, length)).then_some((length, "<hex>"))
    });
    replace(&text, |before, rest| {
        if inside_word(before) {
            return None;
        }
        let length = run(rest, u8::is_ascii_digit);
        (length >= 6 && bounded(before, rest, length)).then_some((length, "<num>"))
    })
}

/// Scan left to right. `matcher` sees the preceding byte and the rest of the
/// text and returns how many bytes to replace with what.
fn replace(
    text: &str,
    matcher: impl Fn(Option<u8>, &str) -> Option<(usize, &'static str)>,
) -> String {
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    while at < text.len() {
        let rest = &text[at..];
        let before = at.checked_sub(1).map(|i| text.as_bytes()[i]);
        if let Some((length, with)) = matcher(before, rest) {
            out.push_str(with);
            at += length;
        } else {
            let Some(c) = rest.chars().next() else { break };
            out.push(c);
            at += c.len_utf8();
        }
    }
    out
}

fn is_word(byte: &u8) -> bool {
    byte.is_ascii_alphanumeric() || *byte == b'_'
}

fn inside_word(before: Option<u8>) -> bool {
    before.is_some_and(|b| is_word(&b))
}

/// ASCII word boundaries on both sides of `rest[..length]`.
fn bounded(before: Option<u8>, rest: &str, length: usize) -> bool {
    !inside_word(before) && !rest.as_bytes().get(length).is_some_and(is_word)
}

fn run(text: &str, accept: impl Fn(&u8) -> bool) -> usize {
    text.bytes().take_while(|b| accept(b)).count()
}

fn uuid_length(bytes: &[u8]) -> Option<usize> {
    let candidate = bytes.get(..36)?;
    candidate
        .iter()
        .enumerate()
        .all(|(i, b)| match i {
            8 | 13 | 18 | 23 => *b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
        .then_some(36)
}

/// `9` in `shape` stands for any digit.
fn matches_shape(bytes: &[u8], shape: &str) -> bool {
    bytes.len() >= shape.len()
        && shape.bytes().zip(bytes).all(|(want, got)| match want {
            b'9' => got.is_ascii_digit(),
            _ => want == *got,
        })
}

/// `YYYY-MM-DD`, `T` or a space, `HH:MM`, with any seconds, fraction and zone.
fn timestamp_length(bytes: &[u8]) -> Option<usize> {
    if !(matches_shape(bytes, "9999-99-99T99:99") || matches_shape(bytes, "9999-99-99 99:99")) {
        return None;
    }
    let mut length = 16;
    if matches_shape(&bytes[length..], ":99") {
        length += 3;
        let fraction = &bytes[length..];
        if matches_shape(fraction, ".9") || matches_shape(fraction, ",9") {
            length += 1;
            length += bytes[length..]
                .iter()
                .take_while(|b| b.is_ascii_digit())
                .count();
        }
    }
    let zone = &bytes[length..];
    if zone.first() == Some(&b'Z') {
        length += 1;
    } else if matches_shape(zone, "+99:99") || matches_shape(zone, "-99:99") {
        length += 6;
    }
    Some(length)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const NORMALIZATION: &str = include_str!(
        "../../../../docs/phase2/norms/n5-memory-manage-ops/vectors/signal-normalization.json"
    );
    const BOUNDARIES: &str = include_str!("../../tests/vectors/memory-signal-boundaries.json");
    const DERIVATIONS: &str =
        include_str!("../../../../docs/phase2/norms/n4-http-routes/vectors/derivations.json");

    fn group(name: &str) -> Vec<Value> {
        let file: Value = serde_json::from_str(DERIVATIONS).unwrap();
        file["groups"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["id"] == name)
            .unwrap()["cases"]
            .as_array()
            .unwrap()
            .clone()
    }

    #[test]
    fn normalization_matches_every_vector() {
        let mut wrong = Vec::new();
        for (file, count) in [(NORMALIZATION, 18), (BOUNDARIES, 56)] {
            let file: Value = serde_json::from_str(file).unwrap();
            let cases = file["cases"].as_array().unwrap();
            assert_eq!(cases.len(), count);
            for case in cases {
                let raw = case["raw"].as_str().unwrap();
                let got = match case["kind"].as_str().unwrap() {
                    "command" => normalize_command(raw),
                    "error" => normalize_error_line(raw),
                    "path" => normalize_path(raw),
                    other => panic!("unknown kind {other}"),
                };
                if got.as_deref() != case["normalized"].as_str() {
                    wrong.push(format!("{}: {got:?}", case["name"]));
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn the_three_spec_signals_match_item_by_item() {
        let lineages = group("lineage_id");
        let mut checked = 0;
        for case in group("signal_sha256") {
            let Some(raw) = case.get("raw_input") else {
                continue;
            };
            let text = |name: &str| raw[name].as_str().unwrap();
            let signal = match case["input"]["family"].as_str().unwrap() {
                "command" => MemorySignal::command(text("command")),
                "fix" => MemorySignal::fix(text("command"), text("error_line")),
                "path" => MemorySignal::path(text("path")),
                other => panic!("unknown family {other}"),
            }
            .unwrap();
            assert_eq!(serde_json::to_value(&signal).unwrap(), case["input"]);
            let digest = signal.sha256().unwrap();
            assert_eq!(digest, case["sha256"].as_str().unwrap());
            let lineage = lineages.iter().find(|l| l["name"] == case["name"]).unwrap();
            assert_eq!(
                crate::memory::ids::lineage_id("bank_vec", "proj", &digest).unwrap(),
                lineage["id"].as_str().unwrap()
            );
            checked += 1;
        }
        assert_eq!(checked, 3);
    }

    #[test]
    fn the_other_signal_objects_match_their_digests() {
        for case in group("signal_sha256") {
            let signal: MemorySignal = serde_json::from_value(case["input"].clone()).unwrap();
            assert_eq!(signal.sha256().unwrap(), case["sha256"].as_str().unwrap());
        }
    }

    #[test]
    fn rejected_and_empty_inputs_yield_no_signal() {
        for path in ["/a", "..", "a/..", "../a", "a\\b", ".//etc", "./", "  ", ""] {
            assert_eq!(MemorySignal::path(path), None, "{path:?}");
        }
        for command in ["", " \n\t", "\u{1b}[31m\u{1b}[0m"] {
            assert_eq!(MemorySignal::command(command), None, "{command:?}");
            assert_eq!(MemorySignal::fix(command, "error"), None);
            assert_eq!(MemorySignal::fix("make", command), None);
        }
    }

    #[test]
    fn prefixes_are_removed_until_none_is_left() {
        for (raw, want) in [
            ("cd a && cd b && A=1 B= make", "make"),
            ("make && cd a && ls", "make && cd a && ls"),
            ("cd 'a b' && make", "cd 'a b' && make"),
            ("A=\"x y\" make", "A=\"x y\" make"),
            ("A=\"x\" make", "make"),
            ("1A=2 make", "1A=2 make"),
            ("cd x &&", "cd x &&"),
        ] {
            assert_eq!(normalize_command(raw).as_deref(), Some(want), "{raw:?}");
        }
    }

    #[test]
    fn volatile_fragments_need_a_word_boundary() {
        for (raw, want) in [
            ("at 2026-01-02 03:04 ok", "at <ts> ok"),
            ("at 2026-01-02T03:04:05.123Z ok", "at <ts> ok"),
            ("at 2026-01-02T03:04+08:00,", "at <ts>,"),
            ("day 2026-01-02 end", "day 2026-01-02 end"),
            ("id 123E4567-E89B-12D3-A456-426614174000.", "id <uuid>."),
            ("cat '/tmp/a b' x/tmp/c", "cat '<tmp> b' x/tmp/c"),
            ("--dir=/tmp/q:1", "--dir=<tmp>:1"),
            ("0XAB 0xg ABCDEF012345", "0XAB 0xg ABCDEF012345"),
            (
                "v_abcdef012345 123456ms n=123456",
                "v_abcdef012345 123456ms n=<num>",
            ),
        ] {
            assert_eq!(normalize_command(raw).as_deref(), Some(want), "{raw:?}");
        }
        assert_eq!(
            normalize_error_line("a:1:22 b: 3 c:x").as_deref(),
            Some("a:<n>:<n> b: 3 c:x")
        );
        assert_eq!(normalize_command("a:12").as_deref(), Some("a:12"));
    }

    #[test]
    fn long_runs_stay_near_linear() {
        let glued = |unit: &str, n: usize| format!("{}x", unit.repeat(n / unit.len()));
        let free = |unit: &str, n: usize| format!("{} x", unit.repeat(n / unit.len()));
        let time = |raw: &str| {
            (0..3)
                .map(|_| {
                    let start = std::time::Instant::now();
                    normalize_command(raw);
                    normalize_error_line(raw);
                    start.elapsed()
                })
                .min()
                .unwrap()
        };
        for (head, unit) in [
            ("", "1"),
            ("", "a1"),
            ("0x", "a1"),
            ("2026-01-02T03:04:05.", "1"),
            ("", "2026-01-02T03:04:05.123456789"),
        ] {
            for (shape, end) in [
                ("glued", glued as fn(&str, usize) -> String),
                ("free", free),
            ] {
                let raw = |n| format!("{head}{}", end(unit, n));
                let small = time(&raw(5_000)).max(std::time::Duration::from_millis(2));
                let large = time(&raw(40_000));
                assert!(
                    large < small * 24,
                    "{head}{unit} {shape}: {small:?} {large:?}"
                );
            }
        }
    }

    #[test]
    fn a_fix_of_a_command_signal_is_the_fix_of_its_command() {
        let command = MemorySignal::command("A=1 make 0xff").unwrap();
        assert_eq!(
            command.fix_of("error: a:1"),
            MemorySignal::fix("A=1 make 0xff", "error: a:1")
        );
        assert_eq!(command.fix_of(""), None);
        assert_eq!(MemorySignal::path("a").unwrap().fix_of("error"), None);
    }

    #[test]
    fn escape_sequences_of_every_shape_are_removed() {
        let raw = "\u{1b}]0;title\u{7}a\u{1b}]8;;u\u{1b}\\b\u{1b}(Bc\u{1b}[?25ld\u{7f}\r\ne\u{1b}";
        assert_eq!(normalize_command(raw).as_deref(), Some("abcd e"));
    }
}
