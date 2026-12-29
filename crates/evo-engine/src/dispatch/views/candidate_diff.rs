//! Pure bounded per-file unified diff builder for `view.candidate.diff`
//! (`plan2:AM-27`, `plan2:D-69`, `plan2:D-75`, `plan2:H1-04`, `plan2:H1-05`,
//! `plan2:H1-11`).
//!
//! Complexity and memory bounds:
//! - Common prefix and suffix lines are stripped in `O(min(N, M))` time and
//!   `O(1)` extra space.
//! - Forward Myers shortest-edit-script search runs on the remaining middle
//!   slices with two hard ceilings: edit depth `d <= MAX_MYERS_EDIT_DISTANCE`
//!   (512, bounding trace storage to `(512 + 1)^2` `isize` entries, ~2.1 MiB on
//!   64-bit) and total diagonal/snake comparisons `<= MAX_DIFF_STEP_BUDGET`
//!   (1,000,000).
//! - If either ceiling is hit, the algorithm falls back in `O(1)` to deleting
//!   the full middle slice of `old` and inserting the full middle slice of
//!   `new`, preserving exact `added_bytes`/`removed_bytes` and exact patch
//!   round-trip fidelity.
//! - Formatting streams directly into a dual-budget writer capped simultaneously
//!   by `DIFF_MAX_BYTES` (262,144 raw UTF-8 bytes across all items) and
//!   `RESPONSE_MAX_BYTES` (458,752 canonical JSON bytes for the full response),
//!   so oversized diffs never allocate beyond the output limit.

use super::{RESPONSE_MAX_BYTES, canonical, escaped_len, revoked_stub};
use evo_core::{Error, Result};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// Maximum combined raw UTF-8 byte length across all `items[*].unified_diff`.
pub(super) const DIFF_MAX_BYTES: usize = 262_144;
/// Standard unified diff context lines before and after each change run.
const CONTEXT_LINES: usize = 3;
/// Hard ceiling on Myers edit depth `d`; trace memory is `<= (D + 1)^2 * size_of::<isize>()`.
pub(super) const MAX_MYERS_EDIT_DISTANCE: usize = 512;
/// Hard ceiling on total diagonal + snake line comparisons in Myers search.
pub(super) const MAX_DIFF_STEP_BUDGET: usize = 1_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum DiffChange {
    Added,
    Modified,
    Removed,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct CandidateDiffMeta<'a> {
    pub candidate_id: &'a str,
    pub parent_digest: &'a str,
    pub bundle_digest: &'a str,
    pub edit_manifest_digest: &'a str,
    pub as_of_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EditOp<'a> {
    Equal(&'a str),
    Delete(&'a str),
    Insert(&'a str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SingleFileDiff {
    pub unified_diff: String,
    pub added_bytes: u64,
    pub removed_bytes: u64,
    pub fell_back: bool,
}

struct DualBudgetWriter {
    buf: String,
    max_raw: usize,
    max_json: usize,
    json_used: usize,
    truncated: bool,
}

impl DualBudgetWriter {
    fn new(max_raw: usize, max_json: usize) -> Self {
        Self {
            buf: String::new(),
            max_raw,
            max_json,
            json_used: 0,
            truncated: false,
        }
    }

    fn push_str(&mut self, s: &str) {
        if self.truncated || s.is_empty() {
            return;
        }
        for ch in s.chars() {
            let raw_need = ch.len_utf8();
            let json_need = escaped_len(ch);
            if self.buf.len() + raw_need > self.max_raw
                || self.json_used + json_need > self.max_json
            {
                self.truncated = true;
                return;
            }
            self.buf.push(ch);
            self.json_used += json_need;
        }
    }
}

fn is_hex64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn fallback_ops<'a>(
    prefix: &[&'a str],
    old_mid: &[&'a str],
    new_mid: &[&'a str],
    suffix: &[&'a str],
) -> (Vec<EditOp<'a>>, bool) {
    let mut ops = Vec::with_capacity(prefix.len() + old_mid.len() + new_mid.len() + suffix.len());
    ops.extend(prefix.iter().copied().map(EditOp::Equal));
    ops.extend(old_mid.iter().copied().map(EditOp::Delete));
    ops.extend(new_mid.iter().copied().map(EditOp::Insert));
    ops.extend(suffix.iter().copied().map(EditOp::Equal));
    (ops, true)
}

fn compute_edit_script<'a>(
    old_lines: &[&'a str],
    new_lines: &[&'a str],
) -> (Vec<EditOp<'a>>, bool) {
    let prefix_len = old_lines
        .iter()
        .zip(new_lines.iter())
        .take_while(|(a, b)| a == b)
        .count();
    let max_suffix = old_lines
        .len()
        .saturating_sub(prefix_len)
        .min(new_lines.len().saturating_sub(prefix_len));
    let suffix_len = old_lines[old_lines.len() - max_suffix..]
        .iter()
        .rev()
        .zip(new_lines[new_lines.len() - max_suffix..].iter().rev())
        .take_while(|(a, b)| a == b)
        .count();

    let prefix = &old_lines[..prefix_len];
    let old_mid = &old_lines[prefix_len..old_lines.len() - suffix_len];
    let new_mid = &new_lines[prefix_len..new_lines.len() - suffix_len];
    let suffix = &old_lines[old_lines.len() - suffix_len..];

    let n = old_mid.len();
    let m = new_mid.len();
    if n == 0 && m == 0 {
        let mut ops = Vec::with_capacity(prefix.len() + suffix.len());
        ops.extend(prefix.iter().copied().map(EditOp::Equal));
        ops.extend(suffix.iter().copied().map(EditOp::Equal));
        return (ops, false);
    }
    if n == 0 || m == 0 {
        let mut ops = Vec::with_capacity(prefix.len() + n + m + suffix.len());
        ops.extend(prefix.iter().copied().map(EditOp::Equal));
        ops.extend(old_mid.iter().copied().map(EditOp::Delete));
        ops.extend(new_mid.iter().copied().map(EditOp::Insert));
        ops.extend(suffix.iter().copied().map(EditOp::Equal));
        return (ops, false);
    }

    let d_limit = MAX_MYERS_EDIT_DISTANCE.min(n.saturating_add(m));
    let mut trace: Vec<Vec<isize>> = Vec::new();
    let mut steps: usize = 0;

    // d = 0: snake from (0, 0).
    let mut x0 = 0usize;
    let mut y0 = 0usize;
    while x0 < n && y0 < m && old_mid[x0] == new_mid[y0] {
        steps += 1;
        if steps > MAX_DIFF_STEP_BUDGET {
            return fallback_ops(prefix, old_mid, new_mid, suffix);
        }
        x0 += 1;
        y0 += 1;
    }
    trace.push(vec![x0 as isize]);

    let mut found_d = if x0 == n && y0 == m { Some(0) } else { None };
    if found_d.is_none() {
        'search: for d in 1..=d_limit {
            let prev = &trace[d - 1];
            let prev_off = (d - 1) as isize;
            let mut curr = vec![-1isize; 2 * d + 1];
            let d_i = d as isize;
            let mut k = -d_i;
            while k <= d_i {
                steps += 1;
                if steps > MAX_DIFF_STEP_BUDGET {
                    return fallback_ops(prefix, old_mid, new_mid, suffix);
                }
                let down_x = if k < d_i {
                    let px = prev[(k + 1 + prev_off) as usize];
                    if px >= 0 && px >= k && (px - k) <= m as isize {
                        Some(px)
                    } else {
                        None
                    }
                } else {
                    None
                };
                let right_x = if k > -d_i {
                    let px = prev[(k - 1 + prev_off) as usize];
                    if px >= 0 && (px as usize) < n {
                        Some(px + 1)
                    } else {
                        None
                    }
                } else {
                    None
                };
                let Some(start_x) = (match (right_x, down_x) {
                    (Some(rx), Some(dx)) => Some(if rx <= dx { dx } else { rx }),
                    (Some(rx), None) => Some(rx),
                    (None, Some(dx)) => Some(dx),
                    (None, None) => None,
                }) else {
                    k += 2;
                    continue;
                };
                let mut x = start_x as usize;
                let mut y = (start_x - k) as usize;
                while x < n && y < m && old_mid[x] == new_mid[y] {
                    steps += 1;
                    if steps > MAX_DIFF_STEP_BUDGET {
                        return fallback_ops(prefix, old_mid, new_mid, suffix);
                    }
                    x += 1;
                    y += 1;
                }
                curr[(k + d_i) as usize] = x as isize;
                if x == n && y == m {
                    trace.push(curr);
                    found_d = Some(d);
                    break 'search;
                }
                k += 2;
            }
            trace.push(curr);
        }
    }

    let Some(final_d) = found_d else {
        return fallback_ops(prefix, old_mid, new_mid, suffix);
    };

    let mut mid_ops: Vec<EditOp<'a>> = Vec::with_capacity(n + m);
    let mut x = n;
    let mut y = m;
    for d in (1..=final_d).rev() {
        let prev = &trace[d - 1];
        let prev_off = (d - 1) as isize;
        let d_i = d as isize;
        let k = x as isize - y as isize;
        let down_x = if k < d_i {
            let px = prev[(k + 1 + prev_off) as usize];
            if px >= 0 && px >= k && (px - k) <= m as isize {
                Some(px)
            } else {
                None
            }
        } else {
            None
        };
        let right_x = if k > -d_i {
            let px = prev[(k - 1 + prev_off) as usize];
            if px >= 0 && (px as usize) < n {
                Some(px + 1)
            } else {
                None
            }
        } else {
            None
        };
        let go_down = match (right_x, down_x) {
            (Some(rx), Some(dx)) => rx <= dx,
            (None, Some(_)) => true,
            (Some(_), None) => false,
            (None, None) => return fallback_ops(prefix, old_mid, new_mid, suffix),
        };
        let prev_k = if go_down { k + 1 } else { k - 1 };
        let prev_x = prev[(prev_k + prev_off) as usize] as usize;
        let prev_y = (prev_x as isize - prev_k) as usize;
        while x > prev_x && y > prev_y {
            x -= 1;
            y -= 1;
            mid_ops.push(EditOp::Equal(old_mid[x]));
        }
        if go_down {
            y -= 1;
            mid_ops.push(EditOp::Insert(new_mid[y]));
        } else {
            x -= 1;
            mid_ops.push(EditOp::Delete(old_mid[x]));
        }
    }
    while x > 0 && y > 0 {
        x -= 1;
        y -= 1;
        mid_ops.push(EditOp::Equal(old_mid[x]));
    }
    mid_ops.reverse();

    let mut ops = Vec::with_capacity(prefix.len() + mid_ops.len() + suffix.len());
    ops.extend(prefix.iter().copied().map(EditOp::Equal));
    ops.extend(mid_ops);
    ops.extend(suffix.iter().copied().map(EditOp::Equal));
    (ops, false)
}

fn byte_counts(ops: &[EditOp<'_>]) -> (u64, u64) {
    let mut added = 0u64;
    let mut removed = 0u64;
    for op in ops {
        match op {
            EditOp::Insert(line) => added += line.len() as u64,
            EditOp::Delete(line) => removed += line.len() as u64,
            EditOp::Equal(_) => {}
        }
    }
    (added, removed)
}

fn write_unified_diff(
    path: &str,
    change: DiffChange,
    ops: &[EditOp<'_>],
    writer: &mut DualBudgetWriter,
) {
    let has_change = ops
        .iter()
        .any(|op| matches!(op, EditOp::Delete(_) | EditOp::Insert(_)));
    if !has_change && change == DiffChange::Modified {
        return;
    }

    match change {
        DiffChange::Added => {
            writer.push_str("--- /dev/null\n+++ b/");
            writer.push_str(path);
            writer.push_str("\n");
        }
        DiffChange::Removed => {
            writer.push_str("--- a/");
            writer.push_str(path);
            writer.push_str("\n+++ /dev/null\n");
        }
        DiffChange::Modified => {
            writer.push_str("--- a/");
            writer.push_str(path);
            writer.push_str("\n+++ b/");
            writer.push_str(path);
            writer.push_str("\n");
        }
    }
    if writer.truncated || !has_change {
        return;
    }

    // Track 0-based (old_pos, new_pos) at each op index so hunk headers are exact.
    let mut old_before = Vec::with_capacity(ops.len() + 1);
    let mut new_before = Vec::with_capacity(ops.len() + 1);
    let mut o = 0usize;
    let mut n = 0usize;
    for op in ops {
        old_before.push(o);
        new_before.push(n);
        match op {
            EditOp::Equal(_) => {
                o += 1;
                n += 1;
            }
            EditOp::Delete(_) => o += 1,
            EditOp::Insert(_) => n += 1,
        }
    }
    old_before.push(o);
    new_before.push(n);

    // Group changed op indices into merged hunks with CONTEXT_LINES of surrounding Equal ops.
    let mut hunks: Vec<(usize, usize)> = Vec::new();
    let mut idx = 0usize;
    while idx < ops.len() {
        if matches!(ops[idx], EditOp::Equal(_)) {
            idx += 1;
            continue;
        }
        let change_start = idx;
        while idx < ops.len() && !matches!(ops[idx], EditOp::Equal(_)) {
            idx += 1;
        }
        let change_end = idx;
        let start = change_start.saturating_sub(CONTEXT_LINES);
        let end = (change_end + CONTEXT_LINES).min(ops.len());
        if let Some(last) = hunks.last_mut()
            && start <= last.1
        {
            last.1 = end;
        } else {
            hunks.push((start, end));
        }
    }

    for (start, end) in hunks {
        if writer.truncated {
            return;
        }
        let old_count = old_before[end] - old_before[start];
        let new_count = new_before[end] - new_before[start];
        let old_start = if old_count == 0 {
            old_before[start]
        } else {
            old_before[start] + 1
        };
        let new_start = if new_count == 0 {
            new_before[start]
        } else {
            new_before[start] + 1
        };
        writer.push_str(&format!(
            "@@ -{old_start},{old_count} +{new_start},{new_count} @@\n"
        ));
        for op in &ops[start..end] {
            if writer.truncated {
                return;
            }
            let (prefix, line) = match op {
                EditOp::Equal(line) => (" ", *line),
                EditOp::Delete(line) => ("-", *line),
                EditOp::Insert(line) => ("+", *line),
            };
            writer.push_str(prefix);
            writer.push_str(line);
            if !line.ends_with('\n') {
                writer.push_str("\n\\ No newline at end of file\n");
            }
        }
    }
}

pub(super) fn compute_single_file_diff(
    path: &str,
    change: DiffChange,
    old_text: &str,
    new_text: &str,
) -> SingleFileDiff {
    let old_lines: Vec<&str> = old_text.split_inclusive('\n').collect();
    let new_lines: Vec<&str> = new_text.split_inclusive('\n').collect();
    let (ops, fell_back) = compute_edit_script(&old_lines, &new_lines);
    let (added_bytes, removed_bytes) = byte_counts(&ops);
    let mut writer = DualBudgetWriter::new(usize::MAX, usize::MAX);
    write_unified_diff(path, change, &ops, &mut writer);
    SingleFileDiff {
        unified_diff: writer.buf,
        added_bytes,
        removed_bytes,
        fell_back,
    }
}

struct PreparedFile<'a> {
    path: &'a str,
    change: DiffChange,
    ops: Vec<EditOp<'a>>,
    added_bytes: u64,
    removed_bytes: u64,
}

fn build_envelope(meta: CandidateDiffMeta<'_>, items: Vec<Value>, truncated: bool) -> Value {
    json!({
        "as_of_ms": meta.as_of_ms,
        "bundle_digest": meta.bundle_digest,
        "candidate_id": meta.candidate_id,
        "edit_manifest_digest": meta.edit_manifest_digest,
        "items": items,
        "next_cursor": Value::Null,
        "parent_digest": meta.parent_digest,
        "truncated": truncated,
    })
}

fn make_item(
    path: &str,
    change: DiffChange,
    unified_diff: String,
    added_bytes: u64,
    removed_bytes: u64,
    truncated: bool,
) -> Value {
    json!({
        "added_bytes": added_bytes,
        "change": change,
        "path": path,
        "removed_bytes": removed_bytes,
        "truncated": truncated,
        "unified_diff": unified_diff,
    })
}

pub(super) fn build_candidate_diff_response(
    meta: CandidateDiffMeta<'_>,
    old_files: &BTreeMap<String, String>,
    new_files: &BTreeMap<String, String>,
) -> Result<Value> {
    if !is_hex64(meta.parent_digest)
        || !is_hex64(meta.bundle_digest)
        || !is_hex64(meta.edit_manifest_digest)
    {
        return Err(Error::Conflict(
            "candidate diff digests missing or malformed".into(),
        ));
    }

    // Collect every path in strict UTF-8 / ASCII byte order.
    let mut all_paths: BTreeSet<&str> = BTreeSet::new();
    for path in old_files.keys() {
        all_paths.insert(path.as_str());
    }
    for path in new_files.keys() {
        all_paths.insert(path.as_str());
    }

    let mut prepared: Vec<PreparedFile<'_>> = Vec::new();
    for path in all_paths {
        let (change, old_s, new_s) = match (old_files.get(path), new_files.get(path)) {
            (None, Some(new_s)) => (DiffChange::Added, "", new_s.as_str()),
            (Some(old_s), None) => (DiffChange::Removed, old_s.as_str(), ""),
            (Some(old_s), Some(new_s)) => {
                if old_s == new_s {
                    continue;
                }
                (DiffChange::Modified, old_s.as_str(), new_s.as_str())
            }
            (None, None) => unreachable!(),
        };
        let old_lines: Vec<&str> = old_s.split_inclusive('\n').collect();
        let new_lines: Vec<&str> = new_s.split_inclusive('\n').collect();
        let (ops, _fell_back) = compute_edit_script(&old_lines, &new_lines);
        let (added_bytes, removed_bytes) = byte_counts(&ops);
        prepared.push(PreparedFile {
            path,
            change,
            ops,
            added_bytes,
            removed_bytes,
        });
    }

    let count = prepared.len();
    if count == 0 {
        let response = build_envelope(meta, Vec::new(), false);
        if canonical(&response)?.len() > RESPONSE_MAX_BYTES {
            return Err(Error::Conflict(
                "candidate diff response exceeds byte limit".into(),
            ));
        }
        return Ok(response);
    }

    // Reserve space for every file entry's non-diff fields before filling unified_diff.
    let skeleton_untruncated_items: Vec<Value> = prepared
        .iter()
        .map(|f| {
            make_item(
                f.path,
                f.change,
                String::new(),
                f.added_bytes,
                f.removed_bytes,
                false,
            )
        })
        .collect();
    let skeleton_untruncated =
        canonical(&build_envelope(meta, skeleton_untruncated_items, false))?.len();
    // Flipping each item's `truncated:false` -> `true` and top-level `false` -> `true`
    // saves exactly 1 byte per boolean (`"false"` = 5 B, `"true"` = 4 B).
    let skeleton_all_truncated = skeleton_untruncated - (count + 1);
    if skeleton_all_truncated > RESPONSE_MAX_BYTES {
        return Err(Error::Conflict(
            "candidate diff metadata exceeds response byte limit".into(),
        ));
    }

    let mut items: Vec<Value> = Vec::with_capacity(count);
    let mut raw_used: usize = 0;
    let mut json_used: usize = 0;
    let mut any_truncated = false;

    for (idx, file) in prepared.iter().enumerate() {
        if any_truncated {
            items.push(make_item(
                file.path,
                file.change,
                String::new(),
                file.added_bytes,
                file.removed_bytes,
                true,
            ));
            continue;
        }

        let raw_budget_left = DIFF_MAX_BYTES - raw_used;
        // If this item stays untruncated, later items (count - 1 - idx) plus top-level
        // can still switch false -> true (saving `count - idx` bytes) if truncation
        // happens later. For the last item (idx + 1 == count), no boolean flips.
        let future_savings = if idx + 1 < count { count - idx } else { 0 };
        let untruncated_overhead = skeleton_untruncated + json_used - future_savings;

        if untruncated_overhead <= RESPONSE_MAX_BYTES {
            let max_json_untruncated = RESPONSE_MAX_BYTES - untruncated_overhead;
            let mut writer = DualBudgetWriter::new(raw_budget_left, max_json_untruncated);
            write_unified_diff(file.path, file.change, &file.ops, &mut writer);
            if !writer.truncated {
                raw_used += writer.buf.len();
                json_used += writer.json_used;
                items.push(make_item(
                    file.path,
                    file.change,
                    writer.buf,
                    file.added_bytes,
                    file.removed_bytes,
                    false,
                ));
                continue;
            }
        }

        // Truncation occurs at `idx`: items[idx..count] and top-level all flip false -> true.
        let trunc_savings = (count - idx) + 1;
        let trunc_overhead = skeleton_untruncated + json_used - trunc_savings;
        let max_json_trunc = RESPONSE_MAX_BYTES.saturating_sub(trunc_overhead);
        let mut writer = DualBudgetWriter::new(raw_budget_left, max_json_trunc);
        write_unified_diff(file.path, file.change, &file.ops, &mut writer);
        // If flipping `false -> true` freed 1-2 bytes so the entire diff fit inside
        // `max_json_trunc`, drop one trailing char so `truncated: true` is never a false claim.
        if !writer.truncated {
            writer.buf.pop();
        }
        any_truncated = true;
        items.push(make_item(
            file.path,
            file.change,
            writer.buf,
            file.added_bytes,
            file.removed_bytes,
            true,
        ));
    }

    let response = build_envelope(meta, items, any_truncated);
    if canonical(&response)?.len() > RESPONSE_MAX_BYTES {
        return Err(Error::Conflict(
            "candidate diff response exceeds byte limit".into(),
        ));
    }
    Ok(response)
}

pub(super) fn revoked_candidate_diff_response(candidate_id: &str, as_of_ms: i64) -> Result<Value> {
    let response = json!({
        "as_of_ms": as_of_ms,
        "bundle_digest": Value::Null,
        "candidate_id": candidate_id,
        "edit_manifest_digest": Value::Null,
        "items": [revoked_stub(candidate_id)],
        "next_cursor": Value::Null,
        "parent_digest": Value::Null,
        "truncated": false,
    });
    if canonical(&response)?.len() > RESPONSE_MAX_BYTES {
        return Err(Error::Conflict(
            "candidate diff response exceeds byte limit".into(),
        ));
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    const HEX_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const HEX_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const HEX_C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    fn meta(candidate_id: &str) -> CandidateDiffMeta<'_> {
        CandidateDiffMeta {
            candidate_id,
            parent_digest: HEX_A,
            bundle_digest: HEX_B,
            edit_manifest_digest: HEX_C,
            as_of_ms: 1_700_000_000_000,
        }
    }

    fn map(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
        entries
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    /// Independent unified-diff patch applier used to prove round-trip fidelity
    /// (`apply_unified_diff(old, diff) == new`) across edge cases and random inputs.
    fn apply_unified_diff(old_text: &str, diff: &str) -> std::result::Result<String, String> {
        let old_lines: Vec<&str> = old_text.split_inclusive('\n').collect();
        let diff_lines: Vec<&str> = diff.split_inclusive('\n').collect();
        if diff_lines.is_empty() {
            return Ok(old_text.to_owned());
        }
        let mut idx = 0usize;
        if !diff_lines[idx].starts_with("--- ") {
            return Err(format!("missing --- header: {:?}", diff_lines[idx]));
        }
        idx += 1;
        if idx >= diff_lines.len() || !diff_lines[idx].starts_with("+++ ") {
            return Err("missing +++ header".into());
        }
        idx += 1;

        let mut out = String::new();
        let mut old_pos = 0usize;

        while idx < diff_lines.len() {
            let header = diff_lines[idx];
            if !header.starts_with("@@ -") {
                return Err(format!("expected hunk header at line {idx}: {header:?}"));
            }
            let inner = header
                .strip_prefix("@@ -")
                .and_then(|s| s.strip_suffix(" @@\n"))
                .ok_or_else(|| format!("malformed hunk header: {header:?}"))?;
            let (old_part, new_part) = inner
                .split_once(" +")
                .ok_or_else(|| format!("malformed hunk range: {header:?}"))?;
            let (old_start, old_count) = parse_range(old_part)?;
            let (_new_start, new_count) = parse_range(new_part)?;
            idx += 1;

            let target_old_pos = if old_count == 0 {
                old_start
            } else {
                old_start
                    .checked_sub(1)
                    .ok_or_else(|| "1-based old_start underflow".to_owned())?
            };
            if target_old_pos < old_pos || target_old_pos > old_lines.len() {
                return Err(format!(
                    "hunk old_pos {target_old_pos} out of bounds (cur={old_pos}, len={})",
                    old_lines.len()
                ));
            }
            while old_pos < target_old_pos {
                out.push_str(old_lines[old_pos]);
                old_pos += 1;
            }

            let mut seen_old = 0usize;
            let mut seen_new = 0usize;
            while seen_old < old_count || seen_new < new_count {
                if idx >= diff_lines.len() {
                    return Err("truncated hunk body".into());
                }
                let raw = diff_lines[idx];
                idx += 1;
                let (prefix, mut body) = raw
                    .split_at_checked(1)
                    .ok_or_else(|| "empty diff line".to_owned())?;
                let no_newline =
                    idx < diff_lines.len() && diff_lines[idx] == "\\ No newline at end of file\n";
                if no_newline {
                    idx += 1;
                    body = body
                        .strip_suffix('\n')
                        .ok_or_else(|| "missing synthetic newline before marker".to_owned())?;
                }
                match prefix {
                    " " => {
                        if old_pos >= old_lines.len() || old_lines[old_pos] != body {
                            return Err(format!(
                                "context mismatch at old line {old_pos}: expected {:?}, got {:?}",
                                old_lines.get(old_pos),
                                body
                            ));
                        }
                        out.push_str(body);
                        old_pos += 1;
                        seen_old += 1;
                        seen_new += 1;
                    }
                    "-" => {
                        if old_pos >= old_lines.len() || old_lines[old_pos] != body {
                            return Err(format!(
                                "delete mismatch at old line {old_pos}: expected {:?}, got {:?}",
                                old_lines.get(old_pos),
                                body
                            ));
                        }
                        old_pos += 1;
                        seen_old += 1;
                    }
                    "+" => {
                        out.push_str(body);
                        seen_new += 1;
                    }
                    other => return Err(format!("unexpected diff line prefix {other:?}")),
                }
            }
        }
        while old_pos < old_lines.len() {
            out.push_str(old_lines[old_pos]);
            old_pos += 1;
        }
        Ok(out)
    }

    fn parse_range(spec: &str) -> std::result::Result<(usize, usize), String> {
        let (start, count) = spec
            .split_once(',')
            .ok_or_else(|| format!("missing comma in range {spec:?}"))?;
        let start: usize = start.parse().map_err(|e| format!("bad start: {e}"))?;
        let count: usize = count.parse().map_err(|e| format!("bad count: {e}"))?;
        Ok((start, count))
    }

    /// Verify provisional response shape invariants (pending frozen schema in
    /// `docs/phase2/norms/n7-views-findings/views.json`).
    fn assert_schema_invariants(response: &Value) {
        let obj = response.as_object().expect("response must be JSON object");
        let keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            vec![
                "as_of_ms",
                "bundle_digest",
                "candidate_id",
                "edit_manifest_digest",
                "items",
                "next_cursor",
                "parent_digest",
                "truncated",
            ]
        );
        assert!(obj["next_cursor"].is_null());
        assert!(obj["as_of_ms"].is_i64());
        assert!(obj["candidate_id"].is_string());
        let encoded = canonical(response).unwrap();
        assert!(
            encoded.len() <= RESPONSE_MAX_BYTES,
            "encoded response {} > {}",
            encoded.len(),
            RESPONSE_MAX_BYTES
        );
        let top_truncated = obj["truncated"].as_bool().unwrap();
        let items = obj["items"].as_array().unwrap();
        if obj["parent_digest"].is_null() {
            assert!(obj["bundle_digest"].is_null());
            assert!(obj["edit_manifest_digest"].is_null());
            assert!(!top_truncated);
            assert_eq!(items.len(), 1);
            assert_eq!(items[0]["state"], "revoked");
            assert_eq!(items[0]["id"], obj["candidate_id"]);
        } else {
            for field in ["parent_digest", "bundle_digest", "edit_manifest_digest"] {
                let s = obj[field].as_str().unwrap();
                assert_eq!(s.len(), 64, "{field}");
                assert!(s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
            }
            let mut raw_total = 0usize;
            let mut any_item_truncated = false;
            let mut prev_path: Option<&[u8]> = None;
            for item in items {
                let item_obj = item.as_object().unwrap();
                let item_keys: Vec<&str> = item_obj.keys().map(String::as_str).collect();
                assert_eq!(
                    item_keys,
                    vec![
                        "added_bytes",
                        "change",
                        "path",
                        "removed_bytes",
                        "truncated",
                        "unified_diff",
                    ]
                );
                let path = item_obj["path"].as_str().unwrap();
                if let Some(prev) = prev_path {
                    assert!(
                        prev < path.as_bytes(),
                        "paths must be strictly ascending by bytes"
                    );
                }
                prev_path = Some(path.as_bytes());
                let diff = item_obj["unified_diff"].as_str().unwrap();
                assert!(diff.len() <= DIFF_MAX_BYTES);
                raw_total += diff.len();
                let item_trunc = item_obj["truncated"].as_bool().unwrap();
                if any_item_truncated {
                    assert!(item_trunc, "all items after truncation must be truncated");
                    assert!(
                        diff.is_empty(),
                        "all items after truncation must have empty diff"
                    );
                }
                if item_trunc {
                    any_item_truncated = true;
                }
            }
            assert!(raw_total <= DIFF_MAX_BYTES);
            assert_eq!(top_truncated, any_item_truncated);
        }
    }

    #[test]
    fn lists_all_changed_files_in_ascii_byte_order_and_omits_identical_files() {
        let old = map(&[
            ("a.txt", "same\n"),
            ("Z.txt", "old_z\n"),
            ("removed.txt", "gone\n"),
            ("file_2.txt", "two\n"),
        ]);
        let new = map(&[
            ("a.txt", "same\n"),
            ("Z.txt", "new_z\n"),
            ("added.txt", "hello\n"),
            ("file_10.txt", "ten\n"),
            ("file_2.txt", "two_updated\n"),
        ]);
        let resp = build_candidate_diff_response(meta("cand-1"), &old, &new).unwrap();
        assert_schema_invariants(&resp);
        assert_eq!(resp["truncated"], false);
        let items = resp["items"].as_array().unwrap();
        let summary: Vec<(&str, &str)> = items
            .iter()
            .map(|it| (it["path"].as_str().unwrap(), it["change"].as_str().unwrap()))
            .collect();
        // ASCII byte order: 'Z' (0x5A) < 'a' (0x61), "file_10" < "file_2", identical "a.txt" omitted.
        assert_eq!(
            summary,
            vec![
                ("Z.txt", "modified"),
                ("added.txt", "added"),
                ("file_10.txt", "added"),
                ("file_2.txt", "modified"),
                ("removed.txt", "removed"),
            ]
        );
        for item in items {
            let path = item["path"].as_str().unwrap();
            let old_s = old.get(path).map(String::as_str).unwrap_or("");
            let new_s = new.get(path).map(String::as_str).unwrap_or("");
            let diff = item["unified_diff"].as_str().unwrap();
            assert_eq!(apply_unified_diff(old_s, diff).unwrap(), new_s);
            let added = item["added_bytes"].as_u64().unwrap() as i128;
            let removed = item["removed_bytes"].as_u64().unwrap() as i128;
            assert_eq!(added - removed, new_s.len() as i128 - old_s.len() as i128);
        }
    }

    #[test]
    fn identical_bundles_and_empty_files_behave_cleanly() {
        let same = map(&[("skills/s.md", "body\n"), ("memory_policy.json", "{}\n")]);
        let resp = build_candidate_diff_response(meta("cand-same"), &same, &same).unwrap();
        assert_schema_invariants(&resp);
        assert_eq!(resp["items"], json!([]));
        assert_eq!(resp["truncated"], false);

        // Empty added, empty removed, empty->nonempty, nonempty->empty.
        let old = map(&[
            ("empty_removed.txt", ""),
            ("empty_to_full.txt", ""),
            ("full_to_empty.txt", "abc\n"),
        ]);
        let new = map(&[
            ("empty_added.txt", ""),
            ("empty_to_full.txt", "xyz"),
            ("full_to_empty.txt", ""),
        ]);
        let resp = build_candidate_diff_response(meta("cand-empty"), &old, &new).unwrap();
        assert_schema_invariants(&resp);
        let items = resp["items"].as_array().unwrap();
        assert_eq!(items.len(), 4);
        for item in items {
            let path = item["path"].as_str().unwrap();
            let old_s = old.get(path).map(String::as_str).unwrap_or("");
            let new_s = new.get(path).map(String::as_str).unwrap_or("");
            assert_eq!(
                apply_unified_diff(old_s, item["unified_diff"].as_str().unwrap()).unwrap(),
                new_s,
                "path={path}"
            );
            let added = item["added_bytes"].as_u64().unwrap() as i128;
            let removed = item["removed_bytes"].as_u64().unwrap() as i128;
            assert_eq!(added - removed, new_s.len() as i128 - old_s.len() as i128);
        }
    }

    #[test]
    fn handles_trailing_newline_variations_and_crlf() {
        let cases = [
            ("no_nl_to_nl.txt", "hello", "hello\n"),
            ("nl_to_no_nl.txt", "hello\n", "hello"),
            ("both_no_nl.txt", "a\nb", "x\nb"),
            ("crlf_edit.txt", "a\r\nb\r\nc\r\n", "a\r\nB\r\nc\r\n"),
            ("crlf_to_lf.txt", "a\r\nb\r\n", "a\nb\n"),
            ("bare_cr_no_nl.txt", "a\r\nb", "a\r\nb\r"),
        ];
        for (path, old_s, new_s) in cases {
            let res = compute_single_file_diff(path, DiffChange::Modified, old_s, new_s);
            assert_eq!(
                apply_unified_diff(old_s, &res.unified_diff).unwrap(),
                new_s,
                "round-trip failed for {path}"
            );
            assert_eq!(
                res.added_bytes as i128 - res.removed_bytes as i128,
                new_s.len() as i128 - old_s.len() as i128,
                "net bytes mismatch for {path}"
            );
        }
    }

    #[test]
    fn raw_256k_cap_truncates_at_utf8_boundary_and_keeps_all_remaining_files() {
        // Construct first file whose diff lands right across a 3-byte CJK and 4-byte emoji
        // boundary at DIFF_MAX_BYTES, followed by a second changed file that must still appear.
        for (label, glyph) in [("cjk", "\u{4e2d}"), ("emoji", "\u{1f680}")] {
            let line = format!("{}\n", glyph.repeat(30));
            let big = line.repeat(3_200);
            let old = map(&[("01_first.md", ""), ("02_second.md", "old\n")]);
            let new = map(&[("01_first.md", &big), ("02_second.md", "new_longer\n")]);
            let resp = build_candidate_diff_response(meta("cand-utf8"), &old, &new).unwrap();
            assert_schema_invariants(&resp);
            assert_eq!(resp["truncated"], true, "{label}");
            let items = resp["items"].as_array().unwrap();
            assert_eq!(items.len(), 2, "second file must not disappear ({label})");

            // First item cut cleanly at UTF-8 char boundary <= DIFF_MAX_BYTES, exact untruncated counts.
            let first_diff = items[0]["unified_diff"].as_str().unwrap();
            assert!(first_diff.len() <= DIFF_MAX_BYTES);
            assert!(first_diff.len() > DIFF_MAX_BYTES - glyph.len());
            assert_eq!(items[0]["truncated"], true);
            assert_eq!(items[0]["added_bytes"], big.len() as u64);
            assert_eq!(items[0]["removed_bytes"], 0);

            // Second item still listed with empty diff, truncated=true, exact untruncated byte counts.
            assert_eq!(items[1]["path"], "02_second.md");
            assert_eq!(items[1]["unified_diff"], "");
            assert_eq!(items[1]["truncated"], true);
            assert_eq!(items[1]["added_bytes"], "new_longer\n".len() as u64);
            assert_eq!(items[1]["removed_bytes"], "old\n".len() as u64);
        }

        // Exact fit at DIFF_MAX_BYTES is untruncated; +1 byte flips truncated=true.
        let header_and_hunk = "--- /dev/null\n+++ b/a.txt\n@@ -0,0 +1,1 @@\n+";
        let exact_body_len = DIFF_MAX_BYTES - header_and_hunk.len() - 1; // +1 for trailing '\n'
        let exact_body = format!("{}\n", "x".repeat(exact_body_len));
        let exact = build_candidate_diff_response(
            meta("cand-exact"),
            &BTreeMap::new(),
            &map(&[("a.txt", &exact_body)]),
        )
        .unwrap();
        assert_schema_invariants(&exact);
        assert_eq!(exact["truncated"], false);
        assert_eq!(
            exact["items"][0]["unified_diff"].as_str().unwrap().len(),
            DIFF_MAX_BYTES
        );

        let over_body = format!("{}\n", "x".repeat(exact_body_len + 1));
        let over = build_candidate_diff_response(
            meta("cand-over"),
            &BTreeMap::new(),
            &map(&[("a.txt", &over_body)]),
        )
        .unwrap();
        assert_schema_invariants(&over);
        assert_eq!(over["truncated"], true);
        assert_eq!(over["items"][0]["truncated"], true);
        assert_eq!(
            over["items"][0]["unified_diff"].as_str().unwrap().len(),
            DIFF_MAX_BYTES
        );
        assert_eq!(over["items"][0]["added_bytes"], over_body.len() as u64);
    }

    #[test]
    fn response_448k_cap_binds_before_raw_256k_cap_under_json_escaping_or_many_files() {
        // Control byte '\x01' is 1 raw UTF-8 byte but 6 JSON bytes ("\u0001").
        // 100,000 bytes of '\x01' fits well under DIFF_MAX_BYTES (262,144) raw,
        // yet expands to ~600,000 JSON bytes (> RESPONSE_MAX_BYTES = 458,752).
        let payload = format!("{}\n", "\u{0001}".repeat(100_000));
        let resp = build_candidate_diff_response(
            meta("cand-esc"),
            &BTreeMap::new(),
            &map(&[("01.txt", &payload), ("02.txt", "tail\n")]),
        )
        .unwrap();
        assert_schema_invariants(&resp);
        assert_eq!(resp["truncated"], true);
        let items = resp["items"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        let first_diff = items[0]["unified_diff"].as_str().unwrap();
        assert!(first_diff.len() < DIFF_MAX_BYTES);
        assert_eq!(items[0]["truncated"], true);
        assert_eq!(items[1]["unified_diff"], "");
        assert_eq!(items[1]["truncated"], true);
        let encoded_len = canonical(&resp).unwrap().len();
        assert!(encoded_len <= RESPONSE_MAX_BYTES);
        assert!(encoded_len > RESPONSE_MAX_BYTES - 64);

        // Many files leave only ~40 KiB of encoded budget after reserving all file metadata;
        // test both CJK (3 B) and emoji (4 B) crossing the 448 KiB JSON response boundary.
        for (label, glyph) in [("cjk_448k", "\u{4e2d}"), ("emoji_448k", "\u{1f680}")] {
            let mut new_files = BTreeMap::new();
            for i in 0..420 {
                let path = format!("dir/{i:04}/{}", "p".repeat(900));
                let content = if i == 0 {
                    format!("{}\n", glyph.repeat(30_000))
                } else {
                    "x\n".to_owned()
                };
                new_files.insert(path, content);
            }
            let resp =
                build_candidate_diff_response(meta("cand-many"), &BTreeMap::new(), &new_files)
                    .unwrap();
            assert_schema_invariants(&resp);
            assert_eq!(resp["truncated"], true, "{label}");
            let items = resp["items"].as_array().unwrap();
            assert_eq!(items.len(), 420, "{label}");
            let diff0 = items[0]["unified_diff"].as_str().unwrap();
            assert!(diff0.len() < DIFF_MAX_BYTES, "{label}");
            assert_eq!(items[0]["truncated"], true, "{label}");
            assert_eq!(items[1]["unified_diff"], "", "{label}");
            assert_eq!(items[1]["truncated"], true, "{label}");
            let encoded_len = canonical(&resp).unwrap().len();
            assert!(encoded_len <= RESPONSE_MAX_BYTES, "{label}");
            assert!(encoded_len > RESPONSE_MAX_BYTES - 16, "{label}");
        }

        // 1-byte overshoot on RESPONSE_MAX_BYTES: `truncated: true` must genuinely cut >=1 char.
        let base_resp = build_candidate_diff_response(
            meta("cand-1b"),
            &BTreeMap::new(),
            &map(&[("01.txt", &format!("{}\n", "\u{0001}".repeat(76_000)))]),
        )
        .unwrap();
        assert_eq!(base_resp["truncated"], false);
        let spare = RESPONSE_MAX_BYTES - canonical(&base_resp).unwrap().len();
        let exact_payload = format!("{}{}\n", "\u{0001}".repeat(76_000), "a".repeat(spare));
        let exact_resp = build_candidate_diff_response(
            meta("cand-1b"),
            &BTreeMap::new(),
            &map(&[("01.txt", &exact_payload)]),
        )
        .unwrap();
        assert_schema_invariants(&exact_resp);
        assert_eq!(exact_resp["truncated"], false);
        assert_eq!(canonical(&exact_resp).unwrap().len(), RESPONSE_MAX_BYTES);

        let over_payload = format!("{}{}\n", "\u{0001}".repeat(76_000), "a".repeat(spare + 1));
        let full = compute_single_file_diff("01.txt", DiffChange::Added, "", &over_payload);
        let over_resp = build_candidate_diff_response(
            meta("cand-1b"),
            &BTreeMap::new(),
            &map(&[("01.txt", &over_payload)]),
        )
        .unwrap();
        assert_schema_invariants(&over_resp);
        assert_eq!(over_resp["truncated"], true);
        assert_eq!(over_resp["items"][0]["truncated"], true);
        let got_diff = over_resp["items"][0]["unified_diff"].as_str().unwrap();
        assert!(
            got_diff.len() < full.unified_diff.len(),
            "truncated=true must omit at least one character"
        );
    }

    #[test]
    fn returns_conflict_when_even_empty_diffs_cannot_fit_or_digests_are_invalid() {
        // 600 files with 900-byte paths (~580 KiB metadata alone) cannot fit in 458,752 B.
        let mut huge = BTreeMap::new();
        for i in 0..600 {
            huge.insert(format!("dir/{i:04}/{}", "p".repeat(900)), "x\n".to_owned());
        }
        let err = build_candidate_diff_response(meta("cand-conflict"), &BTreeMap::new(), &huge);
        assert!(matches!(err, Err(Error::Conflict(_))), "got {err:?}");

        // Missing/invalid digests must return 409 Conflict.
        let bad_cases = [
            CandidateDiffMeta {
                parent_digest: "",
                ..meta("cand-1")
            },
            CandidateDiffMeta {
                bundle_digest: "ABCD",
                ..meta("cand-1")
            },
            CandidateDiffMeta {
                edit_manifest_digest: &"G".repeat(64),
                ..meta("cand-1")
            },
            CandidateDiffMeta {
                parent_digest: &HEX_A.to_uppercase(),
                ..meta("cand-1")
            },
        ];
        for bad in bad_cases {
            let err = build_candidate_diff_response(bad, &BTreeMap::new(), &BTreeMap::new());
            assert!(matches!(err, Err(Error::Conflict(_))), "got {err:?}");
        }
    }

    #[test]
    fn revoked_response_matches_schema_shape() {
        let resp = revoked_candidate_diff_response("cand-revoked", 42).unwrap();
        assert_schema_invariants(&resp);
        assert_eq!(
            resp,
            json!({
                "as_of_ms": 42,
                "bundle_digest": null,
                "candidate_id": "cand-revoked",
                "edit_manifest_digest": null,
                "items": [{"id": "cand-revoked", "state": "revoked"}],
                "next_cursor": null,
                "parent_digest": null,
                "truncated": false,
            })
        );
    }

    #[test]
    fn worst_case_max_file_size_completely_different_inputs_stay_bounded() {
        // Two 1 MiB (MAX_FILE = 1,048,576 B) completely different files: 524,288 lines each.
        let old_big = "a\n".repeat(524_288);
        let new_big = "b\n".repeat(524_288);
        assert_eq!(old_big.len(), 1_048_576);
        assert_eq!(new_big.len(), 1_048_576);

        let started = Instant::now();
        let resp = build_candidate_diff_response(
            meta("cand-worst"),
            &map(&[("huge.txt", &old_big)]),
            &map(&[("huge.txt", &new_big)]),
        )
        .unwrap();
        let elapsed = started.elapsed();
        assert!(
            elapsed.as_secs() < 5,
            "worst-case 1 MiB diff took too long: {elapsed:?}"
        );
        assert_schema_invariants(&resp);
        assert_eq!(resp["truncated"], true);
        assert_eq!(resp["items"][0]["added_bytes"], 1_048_576);
        assert_eq!(resp["items"][0]["removed_bytes"], 1_048_576);
        assert_eq!(
            resp["items"][0]["unified_diff"].as_str().unwrap().len(),
            DIFF_MAX_BYTES
        );

        // Verify edit-distance ceiling fallback preserves exact patch round-trip and byte counts.
        let mut old_fb = String::new();
        let mut new_fb = String::new();
        for i in 0..400 {
            old_fb.push_str(&format!("old_{i}\n"));
            new_fb.push_str(&format!("new_{i}\n"));
        }
        let fb = compute_single_file_diff("fb.txt", DiffChange::Modified, &old_fb, &new_fb);
        assert!(
            fb.fell_back,
            "400+400=800 edits must exceed MAX_MYERS_EDIT_DISTANCE"
        );
        assert_eq!(
            apply_unified_diff(&old_fb, &fb.unified_diff).unwrap(),
            new_fb
        );
        assert_eq!(
            fb.added_bytes as i128 - fb.removed_bytes as i128,
            new_fb.len() as i128 - old_fb.len() as i128
        );

        // Verify step-budget fallback independently of MAX_MYERS_EDIT_DISTANCE:
        // true edit distance is only 4 << 512, yet the middle snake alone exceeds
        // MAX_DIFF_STEP_BUDGET (1,000,000) comparisons and triggers bounded fallback.
        let middle = "a\n".repeat(1_000_005);
        let old_snake = format!("old_head\n{middle}old_tail\n");
        let new_snake = format!("new_head\n{middle}new_tail\n");
        let started_snake = Instant::now();
        let snake =
            compute_single_file_diff("snake.txt", DiffChange::Modified, &old_snake, &new_snake);
        assert!(
            started_snake.elapsed().as_secs() < 5,
            "long-snake diff took too long"
        );
        assert!(
            snake.fell_back,
            "snake exceeding MAX_DIFF_STEP_BUDGET must fall back"
        );
        assert_eq!(
            apply_unified_diff(&old_snake, &snake.unified_diff).unwrap(),
            new_snake
        );
        assert_eq!(
            snake.added_bytes as i128 - snake.removed_bytes as i128,
            new_snake.len() as i128 - old_snake.len() as i128
        );
    }

    #[test]
    fn cumulative_raw_256k_cap_spans_multiple_files() {
        // Two ~200 KiB plain-ASCII files each fit individually in DIFF_MAX_BYTES (262,144)
        // and together fit in RESPONSE_MAX_BYTES (458,752), so only the cumulative
        // DIFF_MAX_BYTES budget across files triggers truncation on the second file.
        let first_body = format!("{}\n", "a".repeat(200 * 1024));
        let second_body = format!("{}\n", "b".repeat(200 * 1024));
        let old = map(&[("03_third.txt", "old\n")]);
        let new = map(&[
            ("01_first.txt", &first_body),
            ("02_second.txt", &second_body),
            ("03_third.txt", "new_tail\n"),
        ]);

        let resp = build_candidate_diff_response(meta("cand-cumul"), &old, &new).unwrap();
        assert_schema_invariants(&resp);
        assert_eq!(resp["truncated"], true);
        let items = resp["items"].as_array().unwrap();
        assert_eq!(items.len(), 3);

        let diff0 = items[0]["unified_diff"].as_str().unwrap();
        let diff1 = items[1]["unified_diff"].as_str().unwrap();
        let diff2 = items[2]["unified_diff"].as_str().unwrap();
        assert_eq!(items[0]["truncated"], false);
        assert_eq!(apply_unified_diff("", diff0).unwrap(), first_body);
        assert_eq!(items[0]["added_bytes"], first_body.len() as u64);
        assert_eq!(items[0]["removed_bytes"], 0);

        assert_eq!(items[1]["truncated"], true);
        assert!(!diff1.is_empty());
        assert_eq!(diff0.len() + diff1.len(), DIFF_MAX_BYTES);
        assert_eq!(items[1]["added_bytes"], second_body.len() as u64);
        assert_eq!(items[1]["removed_bytes"], 0);

        assert_eq!(items[2]["truncated"], true);
        assert!(diff2.is_empty());
        assert_eq!(items[2]["added_bytes"], "new_tail\n".len() as u64);
        assert_eq!(items[2]["removed_bytes"], "old\n".len() as u64);
    }

    #[test]
    fn context_window_hunk_merging_and_common_suffix_stripping_are_exact() {
        // 1. Exact CONTEXT_LINES = 3 before and after a single middle-line change.
        let old_ctx = "l0\nl1\nl2\nl3\nl4\nl5\nl6\nl7\nl8\nl9\n";
        let new_ctx = "l0\nl1\nl2\nl3\nl4\nL5\nl6\nl7\nl8\nl9\n";
        let ctx_res = compute_single_file_diff("ctx.txt", DiffChange::Modified, old_ctx, new_ctx);
        assert_eq!(
            ctx_res.unified_diff,
            "--- a/ctx.txt\n+++ b/ctx.txt\n@@ -3,7 +3,7 @@\n l2\n l3\n l4\n-l5\n+L5\n l6\n l7\n l8\n"
        );
        assert_eq!(
            apply_unified_diff(old_ctx, &ctx_res.unified_diff).unwrap(),
            new_ctx
        );

        // 2. Hunk merge boundary: exactly 6 equal lines (2 * CONTEXT_LINES) must merge
        // into one hunk (`start <= last.1`); 7 equal lines must split into two hunks.
        let old_6 = "a\ne1\ne2\ne3\ne4\ne5\ne6\nb\n";
        let new_6 = "A\ne1\ne2\ne3\ne4\ne5\ne6\nB\n";
        let merged = compute_single_file_diff("m6.txt", DiffChange::Modified, old_6, new_6);
        assert_eq!(
            merged.unified_diff.matches("\n@@ ").count(),
            1,
            "6 equal lines between changes must merge into one hunk:\n{}",
            merged.unified_diff
        );
        assert_eq!(
            apply_unified_diff(old_6, &merged.unified_diff).unwrap(),
            new_6
        );

        let old_7 = "a\ne1\ne2\ne3\ne4\ne5\ne6\ne7\nb\n";
        let new_7 = "A\ne1\ne2\ne3\ne4\ne5\ne6\ne7\nB\n";
        let split = compute_single_file_diff("m7.txt", DiffChange::Modified, old_7, new_7);
        assert_eq!(
            split.unified_diff.matches("\n@@ ").count(),
            2,
            "7 equal lines between changes must remain two separate hunks:\n{}",
            split.unified_diff
        );
        assert_eq!(
            apply_unified_diff(old_7, &split.unified_diff).unwrap(),
            new_7
        );

        // 3. Common suffix stripping: 300 differing leading lines (600 edits > 512,
        // forcing bounded fallback) followed by 100 identical suffix lines must keep
        // suffix lines as Equal so added_bytes/removed_bytes exclude the suffix.
        let mut old_head = String::new();
        let mut new_head = String::new();
        for i in 0..300 {
            old_head.push_str(&format!("old_{i}\n"));
            new_head.push_str(&format!("new_{i}\n"));
        }
        let mut suffix = String::new();
        for i in 0..100 {
            suffix.push_str(&format!("suf_{i}\n"));
        }
        let old_suf = format!("{old_head}{suffix}");
        let new_suf = format!("{new_head}{suffix}");
        let suf_res = compute_single_file_diff("suf.txt", DiffChange::Modified, &old_suf, &new_suf);
        assert!(suf_res.fell_back);
        assert_eq!(suf_res.added_bytes, new_head.len() as u64);
        assert_eq!(suf_res.removed_bytes, old_head.len() as u64);
        assert!(!suf_res.unified_diff.contains("-suf_"));
        assert!(!suf_res.unified_diff.contains("+suf_"));
        assert_eq!(
            apply_unified_diff(&old_suf, &suf_res.unified_diff).unwrap(),
            new_suf
        );
    }

    #[test]
    fn exact_409_response_boundaries_and_boolean_savings_accounting() {
        // 1. Multi-file metadata skeleton at exact RESPONSE_MAX_BYTES (relying on the
        // `-(count + 1)` false->true boolean savings): exact fit returns Ok, +1 byte returns 409.
        let mut base_files = BTreeMap::new();
        for i in 0..450 {
            base_files.insert(format!("dir/{i:04}/{}", "p".repeat(880)), "x\n".to_owned());
        }
        let all_trunc_items: Vec<Value> = base_files
            .keys()
            .map(|p| make_item(p, DiffChange::Added, String::new(), 2, 0, true))
            .collect();
        let base_all_trunc_len =
            canonical(&build_envelope(meta("cand-skel"), all_trunc_items, true))
                .unwrap()
                .len();
        assert!(base_all_trunc_len < RESPONSE_MAX_BYTES);
        let spare = RESPONSE_MAX_BYTES - base_all_trunc_len;

        let mut exact_files = base_files.clone();
        let (last_key, last_val) = exact_files.pop_last().unwrap();
        exact_files.insert(format!("{last_key}{}", "q".repeat(spare)), last_val);

        let exact_resp =
            build_candidate_diff_response(meta("cand-skel"), &BTreeMap::new(), &exact_files)
                .unwrap();
        assert_schema_invariants(&exact_resp);
        assert_eq!(canonical(&exact_resp).unwrap().len(), RESPONSE_MAX_BYTES);
        assert_eq!(exact_resp["truncated"], true);
        for item in exact_resp["items"].as_array().unwrap() {
            assert_eq!(item["truncated"], true);
            assert_eq!(item["unified_diff"], "");
        }

        let mut over_files = base_files;
        let (last_key, last_val) = over_files.pop_last().unwrap();
        over_files.insert(format!("{last_key}{}", "q".repeat(spare + 1)), last_val);
        let over_err =
            build_candidate_diff_response(meta("cand-skel"), &BTreeMap::new(), &over_files);
        assert!(
            matches!(over_err, Err(Error::Conflict(_))),
            "expected 409 Conflict at RESPONSE_MAX_BYTES + 1, got {over_err:?}"
        );

        // 2. Empty items (`count == 0`) exact boundary: RESPONSE_MAX_BYTES Ok, +1 byte 409.
        let empty_base = canonical(&build_envelope(meta(""), Vec::new(), false))
            .unwrap()
            .len();
        let empty_spare = RESPONSE_MAX_BYTES - empty_base;
        let exact_empty = build_candidate_diff_response(
            meta(&"c".repeat(empty_spare)),
            &BTreeMap::new(),
            &BTreeMap::new(),
        )
        .unwrap();
        assert_schema_invariants(&exact_empty);
        assert_eq!(canonical(&exact_empty).unwrap().len(), RESPONSE_MAX_BYTES);
        let over_empty = build_candidate_diff_response(
            meta(&"c".repeat(empty_spare + 1)),
            &BTreeMap::new(),
            &BTreeMap::new(),
        );
        assert!(matches!(over_empty, Err(Error::Conflict(_))));

        // 3. Revoked response exact boundary: RESPONSE_MAX_BYTES Ok, +2 bytes 409.
        let rev_base_0 = canonical(&revoked_candidate_diff_response("", 0).unwrap())
            .unwrap()
            .len();
        let rev_ts = if (RESPONSE_MAX_BYTES - rev_base_0) % 2 == 1 {
            10
        } else {
            0
        };
        let rev_base = canonical(&revoked_candidate_diff_response("", rev_ts).unwrap())
            .unwrap()
            .len();
        let rev_half = (RESPONSE_MAX_BYTES - rev_base) / 2;
        let rev_exact = revoked_candidate_diff_response(&"r".repeat(rev_half), rev_ts).unwrap();
        assert_schema_invariants(&rev_exact);
        assert_eq!(canonical(&rev_exact).unwrap().len(), RESPONSE_MAX_BYTES);
        let rev_over = revoked_candidate_diff_response(&"r".repeat(rev_half + 1), rev_ts);
        assert!(matches!(rev_over, Err(Error::Conflict(_))));

        // 4. `future_savings`: with 3 files, size item 0 so `skeleton_untruncated + json(diff0)`
        // equals `RESPONSE_MAX_BYTES + 3` (using all 3 bytes saved when items 1, 2 and top-level
        // flip false -> true). Item 0 must remain untruncated while items 1 and 2 truncate.
        let base_01 = format!("{}\n", "\u{0001}".repeat(75_500));
        let skel_items = vec![
            make_item(
                "01.txt",
                DiffChange::Added,
                String::new(),
                base_01.len() as u64,
                0,
                false,
            ),
            make_item("02.txt", DiffChange::Added, String::new(), 4, 0, false),
            make_item("03.txt", DiffChange::Added, String::new(), 6, 0, false),
        ];
        let skel_untrunc = canonical(&build_envelope(meta("cand-fs"), skel_items, false))
            .unwrap()
            .len();
        let base_diff0 = compute_single_file_diff("01.txt", DiffChange::Added, "", &base_01);
        let base_diff0_json_len = canonical(&json!(base_diff0.unified_diff)).unwrap().len() - 2;
        let extra_a = (RESPONSE_MAX_BYTES - (skel_untrunc + base_diff0_json_len)) + 3;
        let payload_01 = format!("{}{}\n", "\u{0001}".repeat(75_500), "a".repeat(extra_a));
        assert_eq!(
            payload_01.len().to_string().len(),
            base_01.len().to_string().len(),
            "added_bytes digit width must remain invariant"
        );
        let fs_resp = build_candidate_diff_response(
            meta("cand-fs"),
            &BTreeMap::new(),
            &map(&[
                ("01.txt", &payload_01),
                ("02.txt", "two\n"),
                ("03.txt", "three\n"),
            ]),
        )
        .unwrap();
        assert_schema_invariants(&fs_resp);
        let fs_items = fs_resp["items"].as_array().unwrap();
        assert_eq!(fs_items[0]["truncated"], false);
        assert_eq!(
            apply_unified_diff("", fs_items[0]["unified_diff"].as_str().unwrap()).unwrap(),
            payload_01
        );
        assert_eq!(fs_items[1]["truncated"], true);
        assert_eq!(fs_items[1]["unified_diff"], "");
        assert_eq!(fs_items[2]["truncated"], true);
        assert_eq!(fs_items[2]["unified_diff"], "");
        assert_eq!(fs_resp["truncated"], true);
        assert_eq!(canonical(&fs_resp).unwrap().len(), RESPONSE_MAX_BYTES);

        // 5. `trunc_savings`: when item 0 truncates mid-ASCII `'a'` against RESPONSE_MAX_BYTES,
        // accounting for every `false -> true` flip fills the response to exact RESPONSE_MAX_BYTES.
        let trunc_payload = format!("{}{}\n", "\u{0001}".repeat(75_500), "a".repeat(20_000));
        let ts_resp = build_candidate_diff_response(
            meta("cand-ts"),
            &BTreeMap::new(),
            &map(&[("01.txt", &trunc_payload), ("02.txt", "tail\n")]),
        )
        .unwrap();
        assert_schema_invariants(&ts_resp);
        assert_eq!(ts_resp["truncated"], true);
        assert_eq!(ts_resp["items"][0]["truncated"], true);
        assert_eq!(ts_resp["items"][1]["truncated"], true);
        assert_eq!(ts_resp["items"][1]["unified_diff"], "");
        assert_eq!(
            canonical(&ts_resp).unwrap().len(),
            RESPONSE_MAX_BYTES,
            "trunc_savings must fill ASCII truncation to the exact RESPONSE_MAX_BYTES boundary"
        );
    }

    #[test]
    fn random_texts_round_trip_and_preserve_net_byte_delta() {
        // Deterministic xorshift64* PRNG (no external dependency).
        struct Rng(u64);
        impl Rng {
            fn next(&mut self) -> u64 {
                self.0 ^= self.0 >> 12;
                self.0 ^= self.0 << 25;
                self.0 ^= self.0 >> 27;
                self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
            }
            fn range(&mut self, bound: usize) -> usize {
                (self.next() as usize) % bound
            }
        }

        let vocab = [
            "alpha",
            "beta",
            "gamma",
            "\u{4e2d}\u{6587}",
            "\u{1f680}ok",
            "a\"b\\c",
            "",
            "   ",
            "line\r",
        ];
        let mut rng = Rng(0x5EED_C0DE_1234_5678);

        for case_idx in 0..250 {
            let (old_n, new_n) = match case_idx {
                0 => (0, 15),
                1 => (15, 0),
                2 => (1, 180),
                3 => (180, 1),
                4 => (350, 350), // Exercises bounded fallback as well as Myers.
                _ => (rng.range(40), rng.range(40)),
            };
            let mut make_text = |n: usize| -> String {
                let mut s = String::new();
                for i in 0..n {
                    let word = vocab[rng.range(vocab.len())];
                    s.push_str(word);
                    if i + 1 < n || rng.range(3) != 0 {
                        if rng.range(4) == 0 {
                            s.push_str("\r\n");
                        } else {
                            s.push('\n');
                        }
                    }
                }
                s
            };
            let old_s = make_text(old_n);
            let new_s = make_text(new_n);
            let change = if old_s == new_s {
                continue;
            } else {
                DiffChange::Modified
            };
            let diff = compute_single_file_diff("rand.txt", change, &old_s, &new_s);
            let applied = apply_unified_diff(&old_s, &diff.unified_diff).unwrap_or_else(|e| {
                panic!(
                    "case {case_idx} failed to apply: {e}\nold={old_s:?}\nnew={new_s:?}\ndiff={:?}",
                    diff.unified_diff
                )
            });
            assert_eq!(applied, new_s, "case {case_idx} round-trip mismatch");
            assert_eq!(
                diff.added_bytes as i128 - diff.removed_bytes as i128,
                new_s.len() as i128 - old_s.len() as i128,
                "case {case_idx} net byte delta mismatch"
            );
        }
    }
}
