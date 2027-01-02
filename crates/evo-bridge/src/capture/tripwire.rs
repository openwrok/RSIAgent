//! Compiled-in secret and rubric redaction backed by [`evo_core::tripwire`]
//! (plan2:AM-11, plan2:AM-24, plan2:D-64, plan2:D-97, plan2:D-120).
//!
//! Capture-side redaction delegates all rule definitions, entropy checks, and
//! value-strength gates to the single compiled-in [`evo_core::tripwire`]
//! ruleset, extending per-field detection to cover multi-layer nested
//! containers under secret keys, `\uXXXX`/`\xXX`-escaped key names and values,
//! and whole-event pre-detection of PEM private-key blocks split across event
//! fields.

use evo_core::tripwire::{Class, Hit};
use std::ops::Range;

const FALLBACK_REDACTION: &str = "[REDACTED:tripwire_internal_error]";
const MAX_NESTED_STRING_UNESCAPE_DEPTH: usize = 3;

/// Handle to the compiled-in [`evo_core::tripwire`] ruleset shared with engine
/// extraction. Never reads rules from disk, CLI arguments, or environment
/// variables.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TripwireSet {
    _private: (),
}

impl TripwireSet {
    /// Returns the compiled-in [`TripwireSet`].
    #[must_use]
    pub const fn compiled() -> Self {
        Self { _private: () }
    }

    /// Maps a compiled-rule redaction result to its sanitized text or the
    /// whole-field fail-closed placeholder when rule loading or evaluation
    /// returns an error (plan2:AM-11, plan2:D-64).
    #[must_use]
    pub fn redact_or_fallback(result: evo_core::Result<String>) -> String {
        result.unwrap_or_else(|_| FALLBACK_REDACTION.to_owned())
    }

    /// Detects standalone tripwire hits (including nested container values
    /// under secret keys and `\uXXXX`/`\xXX`-escaped keys/values) and redacts
    /// `input` via [`evo_core::tripwire::redact`].
    #[must_use]
    pub fn redact(&self, input: &str) -> String {
        self.redact_with_extra(input, &[])
    }

    /// Same as [`Self::redact`], merging caller-supplied pre-detected hits
    /// (such as cross-field PEM private-key ranges) before scrubbing.
    #[must_use]
    pub(crate) fn redact_with_extra(&self, input: &str, extra: &[Hit]) -> String {
        self.redact_stripped_with_extra(input, input, &[], extra)
    }

    /// Detects standalone tripwire hits on `original` before `removed` byte
    /// ranges were stripped to form `kept`, then redacts `kept` via
    /// [`evo_core::tripwire::redact`] identically to engine preparation.
    #[must_use]
    pub fn redact_stripped(&self, original: &str, kept: &str, removed: &[Range<usize>]) -> String {
        self.redact_stripped_with_extra(original, kept, removed, &[])
    }

    /// Same as [`Self::redact_stripped`], additionally merging caller-supplied
    /// pre-detected `extra` hits (in `original` byte coordinates) before echo
    /// offset remapping and scrubbing.
    #[must_use]
    pub(crate) fn redact_stripped_with_extra(
        &self,
        original: &str,
        kept: &str,
        removed: &[Range<usize>],
        extra: &[Hit],
    ) -> String {
        Self::redact_or_fallback(redact_stripped_inner(original, kept, removed, extra))
    }

    /// Pre-detects PEM private-key blocks (`-----BEGIN ... PRIVATE KEY-----`)
    /// split across the five optional string fields of an event
    /// (`[call_id, command, path, role, content]`) before per-field scrubbing
    /// runs, returning per-field [`Hit`] ranges in each field's original UTF-8
    /// byte coordinates (plan2:AM-11, plan2:D-97, plan2:D-120).
    #[must_use]
    pub(crate) fn cross_field_private_key_hits(&self, fields: &[Option<&str>; 5]) -> [Vec<Hit>; 5] {
        detect_cross_field_private_key_hits(fields).unwrap_or_default()
    }
}

fn redact_stripped_inner(
    original: &str,
    kept: &str,
    removed: &[Range<usize>],
    extra: &[Hit],
) -> evo_core::Result<String> {
    let mut raw = detect_extended(original, 0)?;
    raw.extend(extra.iter().cloned());
    let pass1 = evo_core::tripwire::redact(kept, &raw, removed)?;
    // If echo stripping or a replacement newly exposed an escaped or nested
    // secret inside `pass1`, run one follow-up extended pass.
    let post_hits = detect_extended(&pass1, 0)?;
    if post_hits.is_empty() {
        Ok(pass1)
    } else {
        evo_core::tripwire::redact(&pass1, &post_hits, &[])
    }
}

fn detect_extended(text: &str, depth: usize) -> evo_core::Result<Vec<Hit>> {
    let mut hits = evo_core::tripwire::detect(text)?;

    // 1. Hex / Unicode escape-decoded view (`\uXXXX`, `\u{...}`, `\xXX`,
    //    including multi-backslash serialized forms `\\uXXXX`). Single-letter
    //    escapes like `\n` are intentionally NOT decoded here.
    if has_hex_or_unicode_escape_marker(text) {
        let (decoded, byte_map) = decode_hex_unicode_escapes_with_map(text);
        if decoded != text {
            for hit in evo_core::tripwire::detect(&decoded)? {
                if let Some(mapped) = map_range_back(text, &byte_map, &hit.range) {
                    hits.push(Hit {
                        rule_id: hit.rule_id,
                        class: hit.class,
                        range: mapped,
                    });
                }
            }
            for hit in detect_structured_key_value_hits(&decoded, depth, true)? {
                if let Some(mapped) = map_range_back(text, &byte_map, &hit.range) {
                    hits.push(Hit {
                        rule_id: hit.rule_id,
                        class: hit.class,
                        range: mapped,
                    });
                }
            }
        }
    }

    // 2. Linear-time structured container & escaped-key scanner on `text`.
    hits.extend(detect_structured_key_value_hits(text, depth, false)?);
    Ok(hits)
}

fn has_hex_or_unicode_escape_marker(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 2 < bytes.len() {
        if bytes[i] == b'\\' && matches!(bytes[i + 1], b'u' | b'U' | b'x' | b'X') {
            return true;
        }
        i += 1;
    }
    false
}

fn hex_val(b: u8) -> Option<u32> {
    match b {
        b'0'..=b'9' => Some(u32::from(b - b'0')),
        b'a'..=b'f' => Some(u32::from(b - b'a' + 10)),
        b'A'..=b'F' => Some(u32::from(b - b'A' + 10)),
        _ => None,
    }
}

fn parse_4_hex(bytes: &[u8], start: usize) -> Option<u32> {
    if start + 4 > bytes.len() {
        return None;
    }
    let h0 = hex_val(bytes[start])?;
    let h1 = hex_val(bytes[start + 1])?;
    let h2 = hex_val(bytes[start + 2])?;
    let h3 = hex_val(bytes[start + 3])?;
    Some((h0 << 12) | (h1 << 8) | (h2 << 4) | h3)
}

fn is_decodable_scalar(ch: char) -> bool {
    ch >= ' ' || matches!(ch, '\t' | '\n' | '\r')
}

/// Attempts to parse a `\uXXXX` (including UTF-16 surrogate pairs), `\u{H...}`,
/// or `\xXX` escape starting at `start` (allowing 1..=8 leading backslashes).
/// Returns `(decoded_char, end_offset)` on success.
fn try_parse_hex_or_unicode_escape(bytes: &[u8], start: usize) -> Option<(char, usize)> {
    if start >= bytes.len() || bytes[start] != b'\\' {
        return None;
    }
    let mut bs = start;
    while bs < bytes.len() && bytes[bs] == b'\\' && (bs - start) < 8 {
        bs += 1;
    }
    if bs >= bytes.len() {
        return None;
    }
    match bytes[bs] {
        b'x' | b'X' => {
            if bs + 3 > bytes.len() {
                return None;
            }
            let code = (hex_val(bytes[bs + 1])? << 4) | hex_val(bytes[bs + 2])?;
            let ch = char::from_u32(code)?;
            if ch.is_ascii() && is_decodable_scalar(ch) {
                Some((ch, bs + 3))
            } else {
                None
            }
        }
        b'u' | b'U' => {
            if bs + 1 < bytes.len() && bytes[bs + 1] == b'{' {
                let mut cur = bs + 2;
                let mut acc = 0u32;
                let mut digits = 0usize;
                while cur < bytes.len() && bytes[cur] != b'}' && digits < 6 {
                    let d = hex_val(bytes[cur])?;
                    acc = (acc << 4) | d;
                    digits += 1;
                    cur += 1;
                }
                if digits == 0 || cur >= bytes.len() || bytes[cur] != b'}' {
                    return None;
                }
                let ch = char::from_u32(acc)?;
                if is_decodable_scalar(ch) {
                    Some((ch, cur + 1))
                } else {
                    None
                }
            } else {
                let first = parse_4_hex(bytes, bs + 1)?;
                let first_end = bs + 5;
                if (0xD800..=0xDBFF).contains(&first) {
                    // Try UTF-16 low surrogate pair with matching backslash prefix.
                    let mut bs2 = first_end;
                    while bs2 < bytes.len() && bytes[bs2] == b'\\' && (bs2 - first_end) < 8 {
                        bs2 += 1;
                    }
                    if bs2 > first_end
                        && bs2 < bytes.len()
                        && matches!(bytes[bs2], b'u' | b'U')
                        && let Some(second) = parse_4_hex(bytes, bs2 + 1)
                        && (0xDC00..=0xDFFF).contains(&second)
                    {
                        let combined = 0x10000 + (((first - 0xD800) << 10) | (second - 0xDC00));
                        let ch = char::from_u32(combined)?;
                        if is_decodable_scalar(ch) {
                            return Some((ch, bs2 + 5));
                        }
                    }
                    return None;
                }
                let ch = char::from_u32(first)?;
                if is_decodable_scalar(ch) {
                    Some((ch, first_end))
                } else {
                    None
                }
            }
        }
        _ => None,
    }
}

fn decode_hex_unicode_escapes_with_map(text: &str) -> (String, Vec<Range<usize>>) {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut map = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && let Some((ch, end)) = try_parse_hex_or_unicode_escape(bytes, i)
        {
            let mut buf = [0u8; 4];
            let encoded = ch.encode_utf8(&mut buf);
            out.push_str(encoded);
            for _ in encoded.as_bytes() {
                map.push(i..end);
            }
            i = end;
            continue;
        }
        let ch = text[i..].chars().next().expect("valid utf8 boundary");
        let ch_len = ch.len_utf8();
        out.push(ch);
        for b in 0..ch_len {
            map.push((i + b)..(i + b + 1));
        }
        i += ch_len;
    }
    (out, map)
}

fn map_range_back(
    orig: &str,
    byte_map: &[Range<usize>],
    decoded_range: &Range<usize>,
) -> Option<Range<usize>> {
    if decoded_range.is_empty() || decoded_range.end > byte_map.len() {
        return None;
    }
    let mut start = byte_map[decoded_range.start].start;
    let mut end = byte_map[decoded_range.end - 1].end;
    if start >= end || end > orig.len() {
        return None;
    }
    while start > 0 && !orig.is_char_boundary(start) {
        start -= 1;
    }
    while end < orig.len() && !orig.is_char_boundary(end) {
        end += 1;
    }
    (start < end).then_some(start..end)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuoteDelimiter {
    Plain(u8),
    EscapedQuote { bs_count: usize, quote: u8 },
    HexEscapedQuote { quote: u8 },
}

struct ParsedQuotedToken {
    inner_range: Range<usize>,
    after_close: usize,
    unescaped: String,
    inner_byte_map: Vec<Range<usize>>,
    used_escape: bool,
}

fn match_open_delimiter(bytes: &[u8], start: usize) -> Option<(QuoteDelimiter, usize)> {
    if start >= bytes.len() {
        return None;
    }
    let b = bytes[start];
    if matches!(b, b'"' | b'\'' | b'`') {
        return Some((QuoteDelimiter::Plain(b), start + 1));
    }
    if b == b'\\' {
        if let Some((ch, end)) = try_parse_hex_or_unicode_escape(bytes, start)
            && matches!(ch, '"' | '\'')
        {
            return Some((QuoteDelimiter::HexEscapedQuote { quote: ch as u8 }, end));
        }
        let mut bs = start;
        while bs < bytes.len() && bytes[bs] == b'\\' && (bs - start) < 8 {
            bs += 1;
        }
        if bs > start && bs < bytes.len() && matches!(bytes[bs], b'"' | b'\'') {
            return Some((
                QuoteDelimiter::EscapedQuote {
                    bs_count: bs - start,
                    quote: bytes[bs],
                },
                bs + 1,
            ));
        }
    }
    None
}

fn match_close_delimiter(bytes: &[u8], pos: usize, delim: QuoteDelimiter) -> Option<usize> {
    match delim {
        QuoteDelimiter::Plain(q) => (pos < bytes.len() && bytes[pos] == q).then_some(pos + 1),
        QuoteDelimiter::EscapedQuote { bs_count, quote } => {
            if pos + bs_count < bytes.len()
                && bytes[pos..pos + bs_count].iter().all(|&c| c == b'\\')
                && bytes[pos + bs_count] == quote
            {
                Some(pos + bs_count + 1)
            } else {
                None
            }
        }
        QuoteDelimiter::HexEscapedQuote { quote } => {
            if let Some((ch, end)) = try_parse_hex_or_unicode_escape(bytes, pos)
                && ch as u32 == u32::from(quote)
            {
                Some(end)
            } else {
                None
            }
        }
    }
}

fn parse_quoted_token(text: &str, start: usize) -> Option<ParsedQuotedToken> {
    let bytes = text.as_bytes();
    let (delim, inner_start) = match_open_delimiter(bytes, start)?;
    let mut i = inner_start;
    let mut unescaped = String::new();
    let mut inner_byte_map: Vec<Range<usize>> = Vec::new();
    let mut used_escape = !matches!(delim, QuoteDelimiter::Plain(_));

    while i < bytes.len() {
        if let Some(after_close) = match_close_delimiter(bytes, i, delim) {
            return Some(ParsedQuotedToken {
                inner_range: inner_start..i,
                after_close,
                unescaped,
                inner_byte_map,
                used_escape,
            });
        }
        if bytes[i] == b'\\' {
            if let Some((ch, end)) = try_parse_hex_or_unicode_escape(bytes, i) {
                used_escape = true;
                let mut buf = [0u8; 4];
                let encoded = ch.encode_utf8(&mut buf);
                unescaped.push_str(encoded);
                for _ in encoded.as_bytes() {
                    inner_byte_map.push(i..end);
                }
                i = end;
                continue;
            }
            if i + 1 < bytes.len() {
                let next = bytes[i + 1];
                let decoded_opt = match next {
                    b'"' => Some('"'),
                    b'\'' => Some('\''),
                    b'\\' => Some('\\'),
                    b'/' => Some('/'),
                    b'n' => Some('\n'),
                    b'r' => Some('\r'),
                    b't' => Some('\t'),
                    _ => None,
                };
                if let Some(ch) = decoded_opt {
                    used_escape = true;
                    unescaped.push(ch);
                    inner_byte_map.push(i..(i + 2));
                    i += 2;
                    continue;
                }
            }
        }
        // Raw unescaped newline ends plain single/double quoted strings so
        // unclosed quotes do not swallow the rest of the payload.
        if matches!(delim, QuoteDelimiter::Plain(b'"' | b'\'')) && matches!(bytes[i], b'\n' | b'\r')
        {
            return None;
        }
        let ch = text[i..].chars().next()?;
        let ch_len = ch.len_utf8();
        unescaped.push(ch);
        for b in 0..ch_len {
            inner_byte_map.push((i + b)..(i + b + 1));
        }
        i += ch_len;
    }
    None
}

fn consume_assignment_operator(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= bytes.len() {
        return None;
    }
    if i + 1 < bytes.len() {
        match (bytes[i], bytes[i + 1]) {
            (b'=', b'>') | (b':', b'=') => return Some(i + 2),
            (b'=', b'=') | (b':', b':') => return None,
            _ => {}
        }
    }
    if matches!(bytes[i], b':' | b'=') {
        Some(i + 1)
    } else {
        None
    }
}

/// Normalizes a raw key token (stripping surrounding quotes/punctuation) and
/// returns a canonical ASCII identifier if it carries secret-key semantics
/// matching `governance/memory-tripwire.toml`.
fn extract_canonical_secret_key(raw_key: &str) -> Option<String> {
    let trimmed = raw_key.trim_matches(|c: char| {
        c.is_ascii_whitespace() || matches!(c, '"' | '\'' | '`' | '-' | '[' | ']')
    });
    if trimmed.is_empty() || trimmed.len() > 128 {
        return None;
    }
    // Reject prose-like multi-word text; allow key identifiers & nested paths.
    if trimmed.chars().any(|c| {
        !c.is_ascii_alphanumeric() && !matches!(c, '_' | '-' | '.' | '/' | ':' | '"' | '\'' | '$')
    }) {
        return None;
    }
    let normalized: String = trimmed
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let cleaned = normalized.trim_matches('_');
    if cleaned.is_empty() {
        return None;
    }
    let lower = cleaned.to_ascii_lowercase();
    let is_secret = lower.contains("key")
        || lower.contains("token")
        || lower.contains("secret")
        || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("credential")
        || lower.contains("authorization")
        || lower.ends_with("_auth")
        || lower.contains("_auth_")
        || lower.contains("_auth-")
        || lower.contains("_auth.");
    is_secret.then(|| cleaned.to_owned())
}

fn probe_value_with_secret_key(
    sec_key: &str,
    val: &str,
    is_quoted: bool,
) -> evo_core::Result<Option<(&'static str, Class)>> {
    if val.is_empty() || val.starts_with("[REDACTED:") {
        return Ok(None);
    }
    let sanitized_val: String = if val.contains(['\r', '\n', '"', '\\']) {
        val.chars()
            .map(|c| match c {
                '\r' | '\n' => ' ',
                '"' | '\\' => '_',
                other => other,
            })
            .collect()
    } else {
        val.to_owned()
    };

    let probe_quoted = format!("\"{sec_key}\": \"{sanitized_val}\"");
    let prefix_len = sec_key.len() + 5;
    for hit in evo_core::tripwire::detect(&probe_quoted)? {
        if hit.range.end > prefix_len {
            return Ok(Some((hit.rule_id, hit.class)));
        }
    }

    if !is_quoted {
        let probe_unquoted = format!("{sec_key}={sanitized_val}");
        let unq_prefix = sec_key.len() + 1;
        for hit in evo_core::tripwire::detect(&probe_unquoted)? {
            if hit.range.end > unq_prefix {
                return Ok(Some((hit.rule_id, hit.class)));
            }
        }
    }
    Ok(None)
}

#[derive(Debug, Clone)]
struct ContainerFrame {
    inherited_secret_key: Option<String>,
}

fn is_unquoted_token_byte(b: u8) -> bool {
    !b.is_ascii_whitespace()
        && !matches!(
            b,
            b'{' | b'}' | b'[' | b']' | b',' | b';' | b':' | b'=' | b'"' | b'\'' | b'`'
        )
}

fn detect_structured_key_value_hits(
    text: &str,
    depth: usize,
    from_escape_decode: bool,
) -> evo_core::Result<Vec<Hit>> {
    if !text.contains(':') && !text.contains('=') {
        return Ok(Vec::new());
    }
    let bytes = text.as_bytes();
    let mut hits = Vec::new();
    let mut stack: Vec<ContainerFrame> = Vec::new();
    let mut pending_secret_key: Option<(String, bool)> = None;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match b {
            b'{' | b'[' => {
                let inherited = pending_secret_key
                    .take()
                    .map(|(k, _)| k)
                    .or_else(|| stack.last().and_then(|f| f.inherited_secret_key.clone()));
                stack.push(ContainerFrame {
                    inherited_secret_key: inherited,
                });
                i += 1;
                continue;
            }
            b'}' | b']' => {
                stack.pop();
                pending_secret_key = None;
                i += 1;
                continue;
            }
            b',' | b';' => {
                pending_secret_key = None;
                i += 1;
                continue;
            }
            _ => {}
        }

        if let Some(tok) = parse_quoted_token(text, i) {
            if let Some(after_op) = consume_assignment_operator(bytes, tok.after_close) {
                // Quoted key before `:` / `=` / `=>` / `:=`.
                let sec_opt = extract_canonical_secret_key(&tok.unescaped);
                pending_secret_key = sec_opt.map(|k| (k, tok.used_escape || from_escape_decode));
                i = after_op;
                continue;
            }

            // Quoted value.
            let in_container = !stack.is_empty();
            let pending = pending_secret_key.take();
            let (effective_key, key_escaped) = match pending {
                Some((k, esc)) => (Some(k), esc),
                None => (
                    stack.last().and_then(|f| f.inherited_secret_key.clone()),
                    false,
                ),
            };

            let mut whole_value_redacted = false;
            if let Some(sec_key) = effective_key
                && (in_container || key_escaped || tok.used_escape || from_escape_decode)
                && !tok.inner_range.is_empty()
                && let Some((rule_id, class)) =
                    probe_value_with_secret_key(&sec_key, &tok.unescaped, true)?
            {
                hits.push(Hit {
                    rule_id,
                    class,
                    range: tok.inner_range.clone(),
                });
                whole_value_redacted = true;
            }

            // Recursively scan escaped/stringified inner payloads (e.g. JSON
            // string containing serialized nested JSON or escaped secrets).
            if !whole_value_redacted
                && depth < MAX_NESTED_STRING_UNESCAPE_DEPTH
                && tok.used_escape
                && tok.unescaped != text[tok.inner_range.clone()]
                && (tok.unescaped.contains('{')
                    || tok.unescaped.contains('[')
                    || tok.unescaped.contains(':')
                    || tok.unescaped.contains('=')
                    || tok.unescaped.contains("-----BEGIN"))
            {
                for inner_hit in detect_extended(&tok.unescaped, depth + 1)? {
                    if let Some(mapped) =
                        map_range_back(text, &tok.inner_byte_map, &inner_hit.range)
                    {
                        hits.push(Hit {
                            rule_id: inner_hit.rule_id,
                            class: inner_hit.class,
                            range: mapped,
                        });
                    }
                }
            }

            i = tok.after_close;
            continue;
        }

        if is_unquoted_token_byte(b) {
            let tok_start = i;
            let mut tok_end = i;
            while tok_end < bytes.len() && is_unquoted_token_byte(bytes[tok_end]) {
                tok_end += 1;
            }
            let raw_tok = &text[tok_start..tok_end];
            if let Some(after_op) = consume_assignment_operator(bytes, tok_end) {
                let sec_opt = extract_canonical_secret_key(raw_tok);
                pending_secret_key = sec_opt.map(|k| (k, from_escape_decode));
                i = after_op;
                continue;
            }

            let in_container = !stack.is_empty();
            let pending = pending_secret_key.take();
            let (effective_key, key_escaped) = match pending {
                Some((k, esc)) => (Some(k), esc),
                None => (
                    stack.last().and_then(|f| f.inherited_secret_key.clone()),
                    false,
                ),
            };
            if let Some(sec_key) = effective_key
                && (in_container || key_escaped || from_escape_decode)
                && !matches!(raw_tok, "true" | "false" | "null" | "None")
                && let Some((rule_id, class)) =
                    probe_value_with_secret_key(&sec_key, raw_tok, false)?
            {
                hits.push(Hit {
                    rule_id,
                    class,
                    range: tok_start..tok_end,
                });
            }
            i = tok_end;
            continue;
        }

        // Unhandled punctuation (e.g. stray `:` / `=` / unclosed quote).
        pending_secret_key = None;
        let ch = text[i..].chars().next().expect("valid utf8 boundary");
        i += ch.len_utf8();
    }

    Ok(hits)
}

fn looks_like_pem_body_field(text: &str) -> bool {
    text.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.len() >= 16
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    })
}

/// Normalizes trailing shell/JSON punctuation on a `-----BEGIN ... PRIVATE KEY-----`
/// line 1-to-1 with ASCII spaces (preserving exact byte offsets) so unclosed
/// cross-field PEM blocks match the compiled `private_key` rule cleanly.
fn normalize_pem_begin_line_tail_same_len(joined: &str) -> String {
    let mut out = joined.as_bytes().to_vec();
    let mut line_start = 0usize;
    while line_start < out.len() {
        let line_end = out[line_start..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(out.len(), |rel| line_start + rel);
        if let Ok(line_str) = std::str::from_utf8(&out[line_start..line_end])
            && let Some(begin_rel) = line_str.find("-----BEGIN")
            && let Some(pk_rel) = line_str[begin_rel..].find("PRIVATE KEY")
            && let Some(close_rel) = line_str[begin_rel + pk_rel..].find("-----")
        {
            let tail_start = line_start + begin_rel + pk_rel + close_rel + 5;
            for byte in &mut out[tail_start..line_end] {
                if matches!(
                    *byte,
                    b'"' | b'\'' | b'`' | b';' | b')' | b'}' | b']' | b','
                ) {
                    *byte = b' ';
                }
            }
        }
        line_start = if line_end < out.len() {
            line_end + 1
        } else {
            out.len()
        };
    }
    String::from_utf8(out).expect("ASCII 1-to-1 space replacement preserves UTF-8")
}

struct FieldView<'a> {
    orig: &'a str,
    decoded: String,
    byte_map: Option<Vec<Range<usize>>>,
}

impl<'a> FieldView<'a> {
    fn from_raw(orig: &'a str) -> Self {
        if has_hex_or_unicode_escape_marker(orig) {
            let (decoded, map) = decode_hex_unicode_escapes_with_map(orig);
            if decoded != orig {
                return Self {
                    orig,
                    decoded,
                    byte_map: Some(map),
                };
            }
        }
        Self {
            orig,
            decoded: orig.to_owned(),
            byte_map: None,
        }
    }

    fn as_str(&self) -> &str {
        &self.decoded
    }

    fn map_hit_to_orig(&self, local: &Range<usize>) -> Option<Range<usize>> {
        if let Some(map) = &self.byte_map {
            map_range_back(self.orig, map, local)
        } else {
            let mut start = local.start.min(self.orig.len());
            let mut end = local.end.min(self.orig.len());
            while start > 0 && !self.orig.is_char_boundary(start) {
                start -= 1;
            }
            while end < self.orig.len() && !self.orig.is_char_boundary(end) {
                end += 1;
            }
            (start < end).then_some(start..end)
        }
    }
}

fn scan_joined_fields_for_private_key(
    order: &[usize],
    views: &[Option<FieldView<'_>>; 5],
    out_hits: &mut [Vec<Hit>; 5],
) -> evo_core::Result<()> {
    let mut joined = String::new();
    let mut spans: Vec<(usize, Range<usize>)> = Vec::with_capacity(order.len());
    for &idx in order {
        let Some(view) = views[idx].as_ref() else {
            continue;
        };
        if !joined.is_empty() {
            joined.push('\n');
        }
        let start = joined.len();
        joined.push_str(view.as_str());
        let end = joined.len();
        spans.push((idx, start..end));
    }
    if spans.len() < 2 {
        return Ok(());
    }
    let normalized = normalize_pem_begin_line_tail_same_len(&joined);
    for hit in evo_core::tripwire::detect(&normalized)? {
        if hit.rule_id != "private_key" {
            continue;
        }
        let touched: Vec<(usize, Range<usize>)> = spans
            .iter()
            .filter_map(|(idx, f_span)| {
                let s = hit.range.start.max(f_span.start);
                let e = hit.range.end.min(f_span.end);
                (s < e).then(|| (*idx, (s - f_span.start)..(e - f_span.start)))
            })
            .collect();
        if touched.len() < 2 {
            continue;
        }
        for (idx, local_range) in touched {
            if let Some(view) = views[idx].as_ref()
                && let Some(orig_range) = view.map_hit_to_orig(&local_range)
            {
                out_hits[idx].push(Hit {
                    rule_id: hit.rule_id,
                    class: hit.class,
                    range: orig_range,
                });
            }
        }
    }
    Ok(())
}

fn detect_cross_field_private_key_hits(
    fields: &[Option<&str>; 5],
) -> evo_core::Result<[Vec<Hit>; 5]> {
    let mut out: [Vec<Hit>; 5] = Default::default();
    let views: [Option<FieldView<'_>>; 5] = std::array::from_fn(|idx| {
        fields[idx]
            .filter(|s| !s.is_empty())
            .map(FieldView::from_raw)
    });

    let begin_fields: Vec<usize> = (0..5)
        .filter(|&idx| {
            views[idx]
                .as_ref()
                .is_some_and(|v| v.as_str().contains("-----BEGIN"))
        })
        .collect();
    if begin_fields.is_empty() {
        return Ok(out);
    }

    for &b_idx in &begin_fields {
        // 1. Pairwise `[begin_field, other_field]` scans catch 2-field splits
        //    (e.g. BEGIN in `command`, body+END or unclosed body in `content`)
        //    without ever dragging unrelated fields like `call_id` into the span.
        for o_idx in 0..5 {
            if o_idx == b_idx || views[o_idx].is_none() {
                continue;
            }
            scan_joined_fields_for_private_key(&[b_idx, o_idx], &views, &mut out)?;
        }

        // 2. Three-field splits (`BEGIN` in `b_idx`, base64 body in `m_idx`,
        //    `END` in `e_idx`).
        for e_idx in 0..5 {
            if e_idx == b_idx {
                continue;
            }
            let has_end = views[e_idx]
                .as_ref()
                .is_some_and(|v| v.as_str().contains("-----END"));
            if !has_end {
                continue;
            }
            for m_idx in 0..5 {
                if m_idx == b_idx || m_idx == e_idx {
                    continue;
                }
                let is_body = views[m_idx]
                    .as_ref()
                    .is_some_and(|v| looks_like_pem_body_field(v.as_str()));
                if is_body {
                    scan_joined_fields_for_private_key(&[b_idx, m_idx, e_idx], &views, &mut out)?;
                }
            }
        }
    }

    Ok(out)
}
