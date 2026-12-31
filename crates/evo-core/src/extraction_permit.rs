//! Type-level capability guarding memory-trace persistence behind the master
//! extraction kill-switch (`plan2:D-39`, `plan2:A1-07`).

/// Master kill-switch for deterministic memory extraction (`plan2:D-39`,
/// `plan2:A1-07`).
///
/// Prerequisites before setting this to `true`:
/// - the sealed extraction acceptance check (`plan2:A1-07`) has passed;
/// - memory revocation cleanup, the memory ingest entry point, and memory
///   maintenance cleanup (`plan2:D-63`, `plan2:D-64`, `plan2:A1-08`,
///   `plan2:AM-39`, `plan2:AM-47`) have landed on `main`;
/// - the engine ingest entry wraps the full begin-write-commit sequence
///   inside one timeout future with tests (`plan2:D-38`);
/// - the single-identity `actor_host_class` contract (`plan2:AM-42`,
///   `plan2:D-64`) is settled.
pub const EXTRACTION_RULES_FINAL: bool = false;

/// Unforgeable single-use permit required to persist extracted memory records.
///
/// This type intentionally derives no traits (`Clone`, `Copy`, `Default`,
/// `Deserialize`, etc.); together with workspace-wide `unsafe_code = "forbid"`,
/// production code can obtain a permit only via [`ExtractionPermit::acquire`].
pub struct ExtractionPermit {
    _private: (),
}

impl ExtractionPermit {
    /// Obtain one permit in production when the master extraction kill-switch
    /// is open. Returns `None` while [`EXTRACTION_RULES_FINAL`] is `false`.
    #[must_use]
    pub fn acquire() -> Option<Self> {
        if EXTRACTION_RULES_FINAL {
            Some(Self { _private: () })
        } else {
            None
        }
    }

    /// Test-only constructor bypassing [`EXTRACTION_RULES_FINAL`] for
    /// integration tests. Never compiled into production builds.
    #[cfg(feature = "test-extraction-permit")]
    #[must_use]
    pub fn test_only_bypass_kill_switch() -> Self {
        Self { _private: () }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acquire_returns_none_while_kill_switch_is_closed() {
        const { assert!(!EXTRACTION_RULES_FINAL) };
        assert!(ExtractionPermit::acquire().is_none());
    }
}
