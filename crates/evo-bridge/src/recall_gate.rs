//! When `rsia recall` sends a prepare, and whether the skill block is short
//! enough for a hook to hand to the model (plan2:RV-81, plan2:RV-86,
//! plan2:D-115).
//!
//! Lengths are counted in UTF-16 code units, the way the host counts them.

/// Prepares sent at most for one `n`.
pub const MAX_ATTEMPTS_PER_N: u32 = 3;
/// Failures in a row, across every `n`, after which the session stops trying.
pub const MAX_CONSECUTIVE_FAILURES: u32 = 2;
/// Longest skill body that is still emitted.
pub const MAX_SKILL_BODY_UTF16: usize = 4_400;
/// Written to standard error when a skill body is over that length.
pub const SKILL_TOO_LONG: &str = "skill_exceeds_hook_limit";

/// How the last counted prepare for the current `n` ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Delivered,
    Empty,
    Failed,
}

/// How one prepare ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The server answered. See [`answered_status`].
    Delivered,
    Empty,
    /// An error or a timeout.
    Failed,
    /// 409 `conflict` or 409 `delivery_environment_mismatch`: counted neither
    /// as a failure nor as an attempt.
    Conflict,
}

/// The status of an answered prepare: the memory block decides when a bank was
/// selected, the skill block otherwise.
pub fn answered_status(bank_selected: bool, memory_block: bool, skills_block: bool) -> Outcome {
    let delivered = if bank_selected {
        memory_block
    } else {
        skills_block
    };
    if delivered {
        Outcome::Delivered
    } else {
        Outcome::Empty
    }
}

/// The `n` of the next prepare after this many context compactions.
pub fn request_n(compactions: u64) -> u64 {
    compactions.saturating_add(1)
}

/// What one session remembers between prompts. This is the logical state; how
/// it is stored is not decided here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gate {
    pub n: u64,
    /// Counted prepares for this `n`.
    pub attempts: u32,
    pub status: Option<Status>,
    pub consecutive_failures: u32,
}

impl Default for Gate {
    fn default() -> Self {
        Gate {
            n: request_n(0),
            attempts: 0,
            status: None,
            consecutive_failures: 0,
        }
    }
}

impl Gate {
    /// Moves to a later `n`. Attempts and status belong to one `n`; failures in
    /// a row do not.
    pub fn advance_to(&mut self, n: u64) {
        if n > self.n {
            self.n = n;
            self.attempts = 0;
            self.status = None;
        }
    }

    /// Whether the next prompt sends a prepare.
    pub fn sends_prepare(&self) -> bool {
        self.consecutive_failures < MAX_CONSECUTIVE_FAILURES
            && self.status != Some(Status::Delivered)
            && self.attempts < MAX_ATTEMPTS_PER_N
    }

    pub fn record(&mut self, outcome: Outcome) {
        let status = match outcome {
            Outcome::Delivered => Status::Delivered,
            Outcome::Empty => Status::Empty,
            Outcome::Failed => Status::Failed,
            Outcome::Conflict => return,
        };
        self.attempts = self.attempts.saturating_add(1);
        self.consecutive_failures = match status {
            Status::Failed => self.consecutive_failures.saturating_add(1),
            Status::Delivered | Status::Empty => 0,
        };
        self.status = Some(status);
    }
}

/// Length in UTF-16 code units.
pub fn utf16_len(text: &str) -> usize {
    text.encode_utf16().count()
}

/// Whether the skill body may be emitted. It is left out as a whole, never cut.
pub fn skill_body_fits(body: &str) -> bool {
    utf16_len(body) <= MAX_SKILL_BODY_UTF16
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gate(attempts: u32, status: Status, consecutive_failures: u32) -> Gate {
        Gate {
            attempts,
            status: Some(status),
            consecutive_failures,
            ..Gate::default()
        }
    }

    #[test]
    fn a_new_session_sends() {
        assert_eq!(Gate::default().n, 1);
        assert!(Gate::default().sends_prepare());
    }

    #[test]
    fn delivered_exhausted_and_twice_failed_do_not_send() {
        for (state, sends) in [
            (gate(1, Status::Delivered, 0), false),
            (gate(1, Status::Empty, 0), true),
            (gate(2, Status::Empty, 0), true),
            (gate(3, Status::Empty, 0), false),
            (gate(1, Status::Failed, 1), true),
            (gate(2, Status::Failed, 2), false),
        ] {
            assert_eq!(state.sends_prepare(), sends, "{state:?}");
        }
    }

    #[test]
    fn at_most_three_prepares_are_counted_for_one_n() {
        let mut state = Gate::default();
        let mut sent = 0;
        while state.sends_prepare() && sent < 10 {
            state.record(Outcome::Empty);
            sent += 1;
        }
        assert_eq!(sent, 3);
    }

    /// `None` is a compaction.
    fn replay(events: &[Option<Outcome>]) -> Gate {
        let mut state = Gate::default();
        let mut compactions = 0;
        for event in events {
            match event {
                Some(outcome) => state.record(*outcome),
                None => {
                    compactions += 1;
                    state.advance_to(request_n(compactions));
                }
            }
        }
        state
    }

    #[test]
    fn failures_count_across_n_and_a_success_clears_them() {
        use Outcome::{Conflict, Empty, Failed};
        for (events, n, attempts, failures, sends) in [
            (vec![Some(Failed), None, Some(Failed)], 2, 1, 2, false),
            (
                vec![Some(Failed), Some(Empty), None, Some(Failed)],
                2,
                1,
                1,
                true,
            ),
            (vec![Some(Failed), Some(Conflict)], 1, 1, 1, true),
            (vec![Some(Conflict), Some(Conflict)], 1, 0, 0, true),
        ] {
            let state = replay(&events);
            assert_eq!(
                (state.n, state.attempts, state.consecutive_failures),
                (n, attempts, failures),
                "{events:?}"
            );
            assert_eq!(state.sends_prepare(), sends, "{events:?}");
        }
    }

    #[test]
    fn a_compaction_allows_a_delivered_session_to_fetch_again() {
        let mut state = replay(&[Some(Outcome::Delivered)]);
        assert!(!state.sends_prepare());
        state.advance_to(state.n);
        assert!(!state.sends_prepare());
        state.advance_to(request_n(1));
        assert_eq!((state.n, state.attempts, state.status), (2, 0, None));
        assert!(state.sends_prepare());
        // An older count never takes the state back.
        let later = state;
        state.advance_to(1);
        assert_eq!(state, later);
    }

    #[test]
    fn request_n_is_one_more_than_the_compactions() {
        assert_eq!(request_n(0), 1);
        assert_eq!(request_n(3), 4);
        assert_eq!(request_n(u64::MAX), u64::MAX);
    }

    #[test]
    fn status_follows_memory_with_a_bank_and_skills_without() {
        for (bank, memory, skills, expected) in [
            (true, true, false, Outcome::Delivered),
            (true, false, true, Outcome::Empty),
            (false, false, true, Outcome::Delivered),
            (false, false, false, Outcome::Empty),
        ] {
            assert_eq!(answered_status(bank, memory, skills), expected);
        }
    }

    #[test]
    fn skill_bodies_are_measured_in_utf16_code_units() {
        for (unit, repeat, units, fits) in [
            ("a", 4_400, 4_400, true),
            ("a", 4_401, 4_401, false),
            ("中", 4_400, 4_400, true),
            ("中", 4_401, 4_401, false),
            ("😀", 2_200, 4_400, true),
            ("😀", 2_201, 4_402, false),
        ] {
            let body = unit.repeat(repeat);
            assert_eq!(utf16_len(&body), units, "{unit} x {repeat}");
            assert_eq!(skill_body_fits(&body), fits, "{unit} x {repeat}");
        }
    }

    #[test]
    fn three_full_blocks_stay_within_one_hook_output() {
        // Tags, then the longest body of the notice, skill and memory blocks,
        // and the two newlines between them. Claude Code passes on 10,000 code
        // units of one hook entry, so nothing has to be cut.
        let total = (119 + 1_024) + (133 + MAX_SKILL_BODY_UTF16) + (133 + 4_096) + 2;
        assert_eq!(total, 9_907);
        assert!(total <= 10_000);
    }
}
