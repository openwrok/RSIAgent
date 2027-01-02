//! Compiled-in secret and rubric redaction backed by [`evo_core::tripwire`]
//! (plan2:AM-11, plan2:AM-24, plan2:D-64, plan2:D-97).

use std::ops::Range;

const FALLBACK_REDACTION: &str = "[REDACTED:tripwire_internal_error]";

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

    /// Detects standalone tripwire hits and redacts `input` via
    /// [`evo_core::tripwire::redact_text`].
    #[must_use]
    pub fn redact(&self, input: &str) -> String {
        Self::redact_or_fallback(evo_core::tripwire::redact_text(input))
    }

    /// Detects standalone tripwire hits on `original` before `removed` byte
    /// ranges were stripped to form `kept`, then redacts `kept` via
    /// [`evo_core::tripwire::redact`] identically to engine preparation.
    #[must_use]
    pub fn redact_stripped(&self, original: &str, kept: &str, removed: &[Range<usize>]) -> String {
        Self::redact_or_fallback(
            evo_core::tripwire::detect(original)
                .and_then(|raw| evo_core::tripwire::redact(kept, &raw, removed)),
        )
    }
}
