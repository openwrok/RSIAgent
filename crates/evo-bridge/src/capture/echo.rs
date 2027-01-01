//! Client-side four-step echo stripping for trusted trace assembly
//! (plan2:AM-32, plan2:RV-71, plan2:A2-07, plan2:D-97).

use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::ops::Range;
use unicode_normalization::UnicodeNormalization;

const EXACT_TAG_NAMES: [&str; 3] = ["rsia_memory_context", "rsia_skill_context", "rsia_notice"];

const FORBIDDEN_FOLDED_TAGS: [&str; 6] = [
    "<rsia_memory_context",
    "<rsia_skill_context",
    "<rsia_notice",
    "</rsia_memory_context>",
    "</rsia_skill_context>",
    "</rsia_notice>",
];

/// Performs Unicode NFKC normalization followed by case folding suitable for
/// detecting echo-tag variants (plan2:AM-32).
#[must_use]
pub fn nfkc_casefold(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.nfkc() {
        for lower in ch.to_lowercase() {
            out.push(lower);
        }
    }
    out
}

/// Returns `true` if `input` contains any forbidden RSIA echo open or close
/// tag after NFKC normalization and case folding (plan2:AM-32).
#[must_use]
pub fn contains_forbidden_echo_tag(input: &str) -> bool {
    let folded = nfkc_casefold(input);
    earliest_forbidden_tag(&folded).is_some()
}

fn earliest_forbidden_tag(folded: &str) -> Option<usize> {
    FORBIDDEN_FOLDED_TAGS
        .iter()
        .filter_map(|tag| folded.find(tag))
        .min()
}

/// Strips RSIA echo blocks and residual/variant echo tags from a single event
/// string field (`content`, `command`, or `path`) according to the four-step
/// echo-stripping rules (plan2:AM-32, plan2:RV-71).
///
/// 1. Byte-exact `<tag watermark="rsia-derived:<64 lowercase hex>">\n...\n</tag>`
///    blocks whose inner bytes (including leading/trailing LF) match the
///    watermark SHA-256 are removed cleanly while preserving surrounding bytes.
/// 2. Any byte-exact open tag that fails condition 1 drops all bytes from that
///    tag through the end of the field.
/// 3. Remaining text is normalized via NFKC + case folding; if any open/close
///    echo tag variant (including lone close tags or tags formed by splicing)
///    appears, everything from the start of the earliest variant tag through
///    the end of the field is dropped.
/// 4. Watermark digests are verified purely by content SHA-256, independent of
///    originating instance.
#[must_use]
pub fn strip_echo_field(input: &str) -> String {
    strip_echo_field_with_ranges(input).0
}

/// Variant of [`strip_echo_field`] that also returns the ordered, disjoint byte
/// ranges removed from `input`, allowing tripwire redaction to map pre-strip
/// hits identically to engine preparation (plan2:AM-11, plan2:AM-32).
#[must_use]
pub fn strip_echo_field_with_ranges(input: &str) -> (String, Vec<Range<usize>>) {
    let mut after_exact = String::with_capacity(input.len());
    let mut removed: Vec<Range<usize>> = Vec::new();
    let mut cursor = 0;

    while cursor < input.len() {
        let next_open = EXACT_TAG_NAMES
            .iter()
            .filter_map(|name| {
                let needle = format!("<{name}");
                input[cursor..]
                    .find(&needle)
                    .map(|rel| (cursor + rel, *name))
            })
            .min_by_key(|&(pos, _)| pos);

        let Some((open_pos, tag_name)) = next_open else {
            after_exact.push_str(&input[cursor..]);
            break;
        };

        after_exact.push_str(&input[cursor..open_pos]);

        if let Some(span_end) = match_valid_wrapped_block(&input[open_pos..], tag_name) {
            removed.push(open_pos..open_pos + span_end);
            cursor = open_pos + span_end;
        } else {
            // Step 2: residual open tag drops from this tag to end of field.
            removed.push(open_pos..input.len());
            break;
        }
    }

    // Step 3: NFKC + casefold check on remaining text (catches variants, lone
    // close tags, and tags formed by splicing around a removed valid block).
    let kept = truncate_at_first_folded_variant(&after_exact);
    if kept.len() < after_exact.len() {
        let mut orig_cut = kept.len();
        let mut final_removed = Vec::with_capacity(removed.len() + 1);
        for range in removed {
            if range.start < orig_cut {
                orig_cut += range.len();
                final_removed.push(range);
            } else {
                break;
            }
        }
        final_removed.push(orig_cut..input.len());
        return (kept, final_removed);
    }

    (kept, removed)
}

fn match_valid_wrapped_block(slice: &str, tag_name: &str) -> Option<usize> {
    let prefix = format!("<{tag_name} watermark=\"rsia-derived:");
    let rest = slice.strip_prefix(&prefix)?;
    if rest.len() < 66 {
        return None;
    }
    let hex_part = &rest[..64];
    if !is_lower_hex_64(hex_part) {
        return None;
    }
    let after_open = rest[64..].strip_prefix("\">")?;
    let close_tag = format!("</{tag_name}>");
    let close_rel = after_open.find(&close_tag)?;
    let inner = &after_open[..close_rel];
    // Wrapped format requires LF immediately after `>` and immediately before `</tag>`.
    if !inner.starts_with('\n') || !inner.ends_with('\n') {
        return None;
    }
    let actual_digest = sha256_hex(inner.as_bytes());
    if actual_digest != hex_part {
        return None;
    }
    let consumed = prefix.len() + 64 + 2 + close_rel + close_tag.len();
    Some(consumed)
}

fn truncate_at_first_folded_variant(remaining: &str) -> String {
    let folded = nfkc_casefold(remaining);
    let Some(match_folded_byte) = earliest_forbidden_tag(&folded) else {
        return remaining.to_owned();
    };

    // Map `match_folded_byte` back to the exact UTF-8 byte boundary in `remaining`
    // where the matched variant tag starts.
    let mut best_cut = 0;
    for (byte_idx, _) in remaining.char_indices() {
        let prefix_folded = nfkc_casefold(&remaining[..byte_idx]);
        if prefix_folded.len() <= match_folded_byte
            && earliest_forbidden_tag(&prefix_folded).is_none()
        {
            best_cut = byte_idx;
        } else {
            break;
        }
    }
    remaining[..best_cut].to_owned()
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}
