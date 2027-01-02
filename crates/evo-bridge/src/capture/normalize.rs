//! Worktree-root path normalization (preserving exact RSIA wrapped tag spans)
//! and G-1 redaction-before-truncation helpers (plan2:AM-24, plan2:AM-32,
//! plan2:AM-42).

use crate::capture::convert::{BufferEvent, Outcome};
use crate::capture::tripwire::TripwireSet;

/// Default maximum UTF-8 byte length for a single event's `content` field.
pub const DEFAULT_EVENT_CONTENT_MAX_BYTES: usize = 16 * 1024;

const TRUNCATION_MARKER: &str = "\n...[truncated]...\n";

/// Byte-exact protected tag pairs that must NEVER be rewritten during worktree
/// root path normalization (plan2:AM-32).
const PROTECTED_SPANS: [(&str, &str); 3] = [
    ("<rsia_memory_context", "</rsia_memory_context>"),
    ("<rsia_skill_context", "</rsia_skill_context>"),
    ("<rsia_notice", "</rsia_notice>"),
];

/// Replaces occurrences of `<worktree_root>/` with relative paths outside
/// byte-exact `<rsia_memory_context ...>...</rsia_memory_context>`,
/// `<rsia_skill_context ...>...</rsia_skill_context>`, and
/// `<rsia_notice ...>...</rsia_notice>` spans (plan2:AM-24, plan2:AM-32,
/// plan2:AM-42).
///
/// Only byte-exact lowercase tags are recognized; unclosed open tags protect
/// all remaining bytes to the end of `input`.
#[must_use]
pub fn normalize_worktree_paths(input: &str, worktree_root: &str) -> String {
    let trimmed_root = worktree_root.trim_end_matches('/');
    if trimmed_root.is_empty() || !trimmed_root.starts_with('/') {
        return input.to_owned();
    }
    let root_with_slash = format!("{trimmed_root}/");
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0;

    while cursor < input.len() {
        // Locate the earliest byte-exact protected open tag from `cursor`.
        let next_span = PROTECTED_SPANS
            .iter()
            .filter_map(|&(open, close)| {
                input[cursor..]
                    .find(open)
                    .map(|rel| (cursor + rel, open, close))
            })
            .min_by_key(|&(pos, _, _)| pos);

        match next_span {
            Some((open_pos, open_tag, close_tag)) => {
                // Normalize everything strictly before the protected open tag.
                replace_root_prefix(&input[cursor..open_pos], &root_with_slash, &mut out);
                let after_open = open_pos + open_tag.len();
                if let Some(close_rel) = input[after_open..].find(close_tag) {
                    let span_end = after_open + close_rel + close_tag.len();
                    out.push_str(&input[open_pos..span_end]);
                    cursor = span_end;
                } else {
                    // Unclosed tag: leave the rest of the field untouched.
                    out.push_str(&input[open_pos..]);
                    return out;
                }
            }
            None => {
                replace_root_prefix(&input[cursor..], &root_with_slash, &mut out);
                return out;
            }
        }
    }

    out
}

fn is_path_prefix_boundary(prev: Option<u8>) -> bool {
    prev.is_none_or(|b| {
        !b.is_ascii_alphanumeric() && b != b'_' && b != b'-' && b != b'.' && b != b'/'
    })
}

fn replace_root_prefix(segment: &str, root_with_slash: &str, out: &mut String) {
    let bytes = segment.as_bytes();
    let mut pos = 0;
    while pos < segment.len() {
        let Some(rel) = segment[pos..].find(root_with_slash) else {
            out.push_str(&segment[pos..]);
            return;
        };
        let hit = pos + rel;
        let prev = if hit == 0 { None } else { Some(bytes[hit - 1]) };
        out.push_str(&segment[pos..hit]);
        if is_path_prefix_boundary(prev) {
            pos = hit + root_with_slash.len();
        } else {
            // Not at a clean path boundary (e.g. `/other/home/u/repo/a.rs`); keep untouched.
            out.push_str(root_with_slash);
            pos = hit + root_with_slash.len();
        }
    }
}

/// Truncates `text` to at most `max_bytes` on a valid UTF-8 character boundary.
#[must_use]
pub fn truncate_utf8_bytes(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// Truncates error output to at most `max_bytes` while preserving BOTH the
/// first line(s) and the last line(s) on UTF-8 boundaries (G-1).
#[must_use]
pub fn truncate_error_preserving_head_tail(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    if max_bytes <= TRUNCATION_MARKER.len() + 2 {
        return truncate_utf8_bytes(text, max_bytes);
    }

    let budget = max_bytes - TRUNCATION_MARKER.len();
    let first_line = text.lines().next().unwrap_or("");
    let last_line = text.lines().next_back().unwrap_or("");

    let head_budget = (budget / 2).max(
        first_line
            .len()
            .min(budget.saturating_sub(last_line.len().min(budget / 2))),
    );
    let head_limit = head_budget.min(budget);
    let mut head_end = head_limit;
    while head_end > 0 && !text.is_char_boundary(head_end) {
        head_end -= 1;
    }

    let tail_budget = budget.saturating_sub(head_end);
    let mut tail_start = text.len().saturating_sub(tail_budget);
    while tail_start < text.len() && !text.is_char_boundary(tail_start) {
        tail_start += 1;
    }

    let mut out = String::with_capacity(max_bytes);
    out.push_str(&text[..head_end]);
    out.push_str(TRUNCATION_MARKER);
    out.push_str(&text[tail_start..]);
    out
}

/// Normalizes paths (preserving exact RSIA wrapped spans), pre-detects
/// cross-field PEM private-key blocks, redacts secrets per field via `tripwire`
/// BEFORE truncating, and applies G-1 truncation while preserving `exit_code`,
/// `outcome`, and error first/last lines (plan2:AM-11, plan2:AM-24,
/// plan2:AM-32).
#[must_use]
pub fn redact_and_truncate_event(
    event: &BufferEvent,
    worktree_root: Option<&str>,
    tripwire: &TripwireSet,
    max_content_bytes: usize,
) -> BufferEvent {
    let normalize_only = |raw: &Option<String>| -> Option<String> {
        raw.as_ref().map(|s| match worktree_root {
            Some(root) => normalize_worktree_paths(s, root),
            None => s.clone(),
        })
    };

    let norm_command = normalize_only(&event.command);
    let norm_path = normalize_only(&event.path);
    let norm_content = normalize_only(&event.content);

    let cross_pem = tripwire.cross_field_private_key_hits(&[
        event.call_id.as_deref(),
        norm_command.as_deref(),
        norm_path.as_deref(),
        event.role.as_deref(),
        norm_content.as_deref(),
    ]);

    let call_id = event
        .call_id
        .as_ref()
        .map(|s| tripwire.redact_with_extra(s, &cross_pem[0]));
    let command = norm_command
        .as_deref()
        .map(|s| tripwire.redact_with_extra(s, &cross_pem[1]));
    let path = norm_path
        .as_deref()
        .map(|s| tripwire.redact_with_extra(s, &cross_pem[2]));
    let role = event
        .role
        .as_ref()
        .map(|s| tripwire.redact_with_extra(s, &cross_pem[3]));
    let content = norm_content
        .as_deref()
        .map(|s| tripwire.redact_with_extra(s, &cross_pem[4]))
        .map(|redacted| {
            if redacted.len() <= max_content_bytes {
                redacted
            } else if event.outcome == Some(Outcome::Error) {
                truncate_error_preserving_head_tail(&redacted, max_content_bytes)
            } else {
                truncate_utf8_bytes(&redacted, max_content_bytes)
            }
        });

    BufferEvent {
        call_id,
        command,
        content,
        exit_code: event.exit_code,
        kind: event.kind,
        outcome: event.outcome,
        path,
        role,
        tool_class: event.tool_class,
    }
}
