//! Removal of text this system injected and a host echoed back, so that it is
//! never extracted as memory again (plan2:AM-32). Pure functions; offsets and
//! lengths are bytes of the original UTF-8.
use crate::capacity::MAX_ECHO_SPANS_BYTES;
use crate::{Error, Result, hash};
use serde::{Deserialize, Serialize};
use std::ops::Range;
use unicode_normalization::UnicodeNormalization;

const NAMES: [&str; 3] = ["rsia_memory_context", "rsia_skill_context", "rsia_notice"];
const DIGEST_ATTRIBUTE: &str = " watermark=\"rsia-derived:";
const FILE_HEADER: &str = "diff --git ";

/// Streams Unicode NFKC normalization followed by character case folding
/// (plan2:AM-32, plan2:D-64).
pub fn nfkc_folded(text: &str) -> impl Iterator<Item = char> + '_ {
    text.nfkc().flat_map(char::to_lowercase)
}

/// An event's string keys, declared in byte order of their names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EchoField {
    Command,
    Content,
    Path,
}

/// One removed piece. Fields are declared in key order, which the stored JSON
/// keeps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EchoSpan {
    pub event_index: u64,
    pub field: EchoField,
    pub length: usize,
    pub offset: usize,
    /// `None` for a residual, which runs to the end of the field.
    pub watermark_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrippedEvent {
    /// The stripped text of each field, in the order given.
    pub fields: Vec<(EchoField, String)>,
    /// Ordered by field, then offset.
    pub spans: Vec<EchoSpan>,
    pub gap_reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrippedDiff {
    pub text: String,
    pub changed: bool,
}

/// Strip the string fields of one event, each on its own.
pub fn strip_event(event_index: u64, fields: &[(EchoField, &str)]) -> StrippedEvent {
    let mut out = StrippedEvent {
        fields: Vec::with_capacity(fields.len()),
        spans: Vec::new(),
        gap_reasons: Vec::new(),
    };
    for &(field, text) in fields {
        let scan = scan(text);
        let span = |offset, length, watermark_sha256| EchoSpan {
            event_index,
            field,
            length,
            offset,
            watermark_sha256,
        };
        for wrapper in &scan.wrappers {
            out.spans.push(span(
                wrapper.range.start,
                wrapper.range.len(),
                Some(wrapper.digest.to_owned()),
            ));
        }
        if let Some(cut) = scan.cut {
            out.spans.push(span(cut.at, text.len() - cut.at, None));
            if out.gap_reasons.is_empty() {
                out.gap_reasons.push(format!("echo_residual:{event_index}"));
            }
        }
        out.fields.push((field, scan.kept));
    }
    out.spans.sort_by_key(|span| (span.field, span.offset));
    out
}

/// Strips echoed wrappers and residual/variant wrapper tags from a single event
/// string field, returning `(kept_text, removed_byte_ranges)` with ordered,
/// disjoint byte ranges in `text` (plan2:AM-11, plan2:AM-32).
#[must_use]
pub fn strip_field_with_ranges(text: &str) -> (String, Vec<Range<usize>>) {
    let s = scan(text);
    let mut removed: Vec<Range<usize>> = s.wrappers.iter().map(|w| w.range.clone()).collect();
    if let Some(cut) = s.cut {
        removed.push(cut.at..text.len());
    }
    (s.kept, removed)
}

/// The stored form of the spans and whether whole elements were dropped from the
/// end to keep it within the limit.
pub fn echo_spans_json(spans: &[EchoSpan]) -> Result<(String, bool)> {
    let mut out = String::from("[");
    let mut truncated = false;
    for span in spans {
        let element = serde_json::to_string(span).map_err(|_| Error::Internal)?;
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

/// Strip a diff attachment file section by file section. A residual ends with its
/// section; a closing tag found first takes the whole section, because the lines
/// above it may be the rest of an injected block. No spans and no gaps.
pub fn strip_diff(diff: &str) -> StrippedDiff {
    let mut text = String::with_capacity(diff.len());
    let mut end = 0;
    for range in diff_removed(diff) {
        text.push_str(&diff[end..range.start]);
        end = range.end;
    }
    text.push_str(&diff[end..]);
    let changed = text != diff;
    StrippedDiff { text, changed }
}

/// The byte ranges `strip_diff` removes, ordered and disjoint.
#[doc(hidden)]
pub fn diff_removed(diff: &str) -> Vec<Range<usize>> {
    // Only LF ends a line.
    let mut starts = vec![0];
    starts.extend(
        diff.match_indices(FILE_HEADER)
            .map(|(at, _)| at)
            .filter(|&at| at > 0 && diff.as_bytes()[at - 1] == b'\n'),
    );
    starts.push(diff.len());
    let mut removed = Vec::new();
    for bounds in starts.windows(2) {
        let (start, end) = (bounds[0], bounds[1]);
        let scan = scan(&diff[start..end]);
        if matches!(scan.cut, Some(Cut { closing: true, .. })) {
            removed.push(start..end);
            continue;
        }
        for wrapper in &scan.wrappers {
            removed.push(start + wrapper.range.start..start + wrapper.range.end);
        }
        if let Some(cut) = scan.cut {
            // The next file header must stay at the start of a line.
            removed.push(start + cut.at..end - usize::from(end < diff.len()));
        }
    }
    removed
}

/// Whether a hand-written correction holds the start of a wrapper tag, which
/// would be injected again with the record.
pub fn correction_body_has_wrapper(body: &str) -> bool {
    angle_brackets(body).any(|at| after_prefix(&body[at..]).is_some())
}

/// Whether `text` contains any forbidden wrapper opening or closing tag after
/// NFKC normalization and case folding (plan2:AM-32, plan2:D-97).
pub fn contains_wrapper_tag(text: &str) -> bool {
    first_tag(text).is_some()
}

/// Where `<` can come from after NFKC. It composes with nothing before it, so the
/// text normalises the same on both sides of such a position.
fn angle_brackets(text: &str) -> impl Iterator<Item = usize> + '_ {
    text.char_indices()
        .filter(|(_, c)| matches!(c, '<' | '＜' | '﹤'))
        .map(|(at, _)| at)
}

/// The byte position of the first opening or closing tag, and whether it closes.
fn first_tag(text: &str) -> Option<(usize, bool)> {
    angle_brackets(text).find_map(|at| {
        let (closing, rest) = after_prefix(&text[at..])?;
        let rest: String = rest.take("memory_context".len()).collect();
        NAMES
            .iter()
            .any(|name| rest.starts_with(&name["rsia_".len()..]))
            .then_some((at, closing))
    })
}

/// Whether the text normalises to start with `<rsia_` or `</rsia_`: if so,
/// whether it closes, and what follows. It reads no further than the mismatch.
fn after_prefix(text: &str) -> Option<(bool, impl Iterator<Item = char> + '_)> {
    let mut chars = nfkc_folded(text);
    if chars.next()? != '<' {
        return None;
    }
    let mut next = chars.next()?;
    let closing = next == '/';
    if closing {
        next = chars.next()?;
    }
    for want in "rsia_".chars() {
        if next != want {
            return None;
        }
        if want != '_' {
            next = chars.next()?;
        }
    }
    Some((closing, chars))
}

struct Wrapper<'a> {
    range: Range<usize>,
    digest: &'a str,
}

struct Cut {
    at: usize,
    closing: bool,
}

struct Scan<'a> {
    /// The valid wrappers before the cut.
    wrappers: Vec<Wrapper<'a>>,
    cut: Option<Cut>,
    kept: String,
}

fn scan(text: &str) -> Scan<'_> {
    let (mut wrappers, _) = valid_wrappers(text);
    let mut remaining = String::with_capacity(text.len());
    let mut end = 0;
    for wrapper in &wrappers {
        remaining.push_str(&text[end..wrapper.range.start]);
        end = wrapper.range.end;
    }
    remaining.push_str(&text[end..]);

    // Looked for in what is left, where removal may have joined a new tag.
    let cut = first_tag(&remaining).map(|(found, closing)| {
        remaining.truncate(found);
        // Add back what was removed ahead of the tag's first byte.
        let mut removed = 0;
        for wrapper in &wrappers {
            if wrapper.range.start - removed > found {
                break;
            }
            removed += wrapper.range.len();
        }
        let at = found + removed;
        wrappers.retain(|w| w.range.start < at);
        Cut { at, closing }
    });
    Scan {
        wrappers,
        cut,
        kept: remaining,
    }
}

/// Wrappers whose tags and digest both hold, left to right, and the number of
/// bytes hashed. The first well-formed opening tag that fails ends the search:
/// it is a residual, so nothing after it survives.
fn valid_wrappers(text: &str) -> (Vec<Wrapper<'_>>, usize) {
    let closers = NAMES.map(|name| {
        let tag = format!("</{name}>");
        let at: Vec<usize> = text.match_indices(&tag).map(|(at, _)| at).collect();
        (tag.len(), at)
    });
    let mut wrappers = Vec::new();
    let mut hashed = 0;
    let mut from = 0;
    while let Some(found) = text[from..].find('<') {
        let start = from + found;
        from = start + 1;
        let Some((name, digest, body)) = opening_tag(&text[start..]) else {
            continue;
        };
        let body = start + body;
        let (length, at) = &closers[name];
        let Some(&close) = at.get(at.partition_point(|&at| at < body)) else {
            break;
        };
        hashed += close - body;
        if hash(&text.as_bytes()[body..close]) != digest {
            break;
        }
        from = close + length;
        wrappers.push(Wrapper {
            range: start..from,
            digest,
        });
    }
    (wrappers, hashed)
}

/// The name index, digest and length of an exact opening tag at the start.
fn opening_tag(text: &str) -> Option<(usize, &str, usize)> {
    let after = text.strip_prefix('<')?;
    let (name, after) = NAMES.iter().enumerate().find_map(|(i, name)| {
        let after = after.strip_prefix(name)?.strip_prefix(DIGEST_ATTRIBUTE)?;
        Some((i, after))
    })?;
    let digest = after.get(..64)?;
    let lower_hex = |b: u8| matches!(b, b'0'..=b'9' | b'a'..=b'f');
    let rest = after[64..].strip_prefix("\">")?;
    digest
        .bytes()
        .all(lower_hex)
        .then_some((name, digest, text.len() - rest.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashing_never_exceeds_the_input() {
        let open = format!("<rsia_notice{DIGEST_ATTRIBUTE}{}\">", "0".repeat(64));
        let text = format!("{}</rsia_notice>", open.repeat(1000));
        let (wrappers, hashed) = valid_wrappers(&text);
        assert!(wrappers.is_empty());
        assert!(hashed > 0 && hashed < text.len());
    }
}
