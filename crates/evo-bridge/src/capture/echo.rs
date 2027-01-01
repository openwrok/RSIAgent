//! Client-side four-step echo stripping delegated to [`evo_core::echo`] so
//! bridge and engine share one authoritative implementation (plan2:AM-11,
//! plan2:AM-32, plan2:D-97, plan2:RV-71).

use std::ops::Range;

/// Performs Unicode NFKC normalization followed by case folding using
/// [`evo_core::echo::nfkc_folded`] (plan2:AM-32).
#[must_use]
pub fn nfkc_casefold(input: &str) -> String {
    evo_core::echo::nfkc_folded(input).collect()
}

/// Returns `true` if `input` contains any forbidden RSIA echo open or close
/// tag after NFKC normalization and case folding via
/// [`evo_core::echo::contains_wrapper_tag`] (plan2:AM-32).
#[must_use]
pub fn contains_forbidden_echo_tag(input: &str) -> bool {
    evo_core::echo::contains_wrapper_tag(input)
}

/// Strips RSIA echo blocks and residual/variant echo tags from a single event
/// string field (`content`, `command`, or `path`) via
/// [`evo_core::echo::strip_field_with_ranges`] (plan2:AM-32, plan2:RV-71).
#[must_use]
pub fn strip_echo_field(input: &str) -> String {
    evo_core::echo::strip_field_with_ranges(input).0
}

/// Variant of [`strip_echo_field`] that also returns the ordered, disjoint byte
/// ranges removed from `input`, allowing tripwire redaction to map pre-strip
/// hits identically to engine preparation (plan2:AM-11, plan2:AM-32).
#[must_use]
pub fn strip_echo_field_with_ranges(input: &str) -> (String, Vec<Range<usize>>) {
    evo_core::echo::strip_field_with_ranges(input)
}
