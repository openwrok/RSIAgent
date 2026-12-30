//! Injectable secret/rubric redaction rules with fail-closed default loading
//! (plan2:AM-24, plan2:D-97).

use std::fmt;
use std::fs;
use std::path::Path;

/// Repository-relative default path for memory tripwire rules (owned by W1;
/// absent files fail closed and never permit unredacted transmission).
pub const DEFAULT_TRIPWIRE_PATH: &str = "governance/memory-tripwire.toml";

/// Error loading or constructing a [`TripwireSet`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TripwireError {
    RulesUnavailable,
    InvalidRule,
}

impl TripwireError {
    /// Stable diagnostic code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::RulesUnavailable => "tripwire_rules_unavailable",
            Self::InvalidRule => "tripwire_rule_invalid",
        }
    }
}

impl fmt::Display for TripwireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for TripwireError {}

/// Single literal redaction rule producing `[REDACTED:<id>]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TripwireRule {
    pub id: String,
    pub literal: String,
}

impl TripwireRule {
    /// Creates a new literal redaction rule after validating non-empty id and
    /// pattern.
    ///
    /// # Errors
    ///
    /// Returns [`TripwireError::InvalidRule`] if `id` or `literal` is empty or
    /// `id` contains control characters or `]`.
    pub fn new(id: impl Into<String>, literal: impl Into<String>) -> Result<Self, TripwireError> {
        let id = id.into();
        let literal = literal.into();
        if id.is_empty()
            || literal.is_empty()
            || id.chars().any(|c| c.is_control() || c == ']' || c == '[')
        {
            return Err(TripwireError::InvalidRule);
        }
        Ok(Self { id, literal })
    }
}

/// Ordered collection of tripwire rules applied before truncation or network
/// transmission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TripwireSet {
    rules: Vec<TripwireRule>,
}

impl TripwireSet {
    /// Constructs a [`TripwireSet`] from explicit fixture rules.
    #[must_use]
    pub fn from_rules(rules: Vec<TripwireRule>) -> Self {
        Self { rules }
    }

    /// Loads tripwire rules from a TOML file. Fails closed whenever the file is
    /// missing, unreadable, or malformed so callers never transmit unredacted
    /// data when the official rule file is absent.
    ///
    /// Expected minimal entry format:
    /// ```toml
    /// [[rules]]
    /// id = "rule_id"
    /// literal = "secret_pattern"
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`TripwireError::RulesUnavailable`] if the file cannot be read
    /// or [`TripwireError::InvalidRule`] if the rule table is malformed.
    pub fn load_from_path(path: &Path) -> Result<Self, TripwireError> {
        let raw = fs::read_to_string(path).map_err(|_| TripwireError::RulesUnavailable)?;
        Self::parse_toml(&raw)
    }

    /// Parses a minimal `[[rules]]` TOML document into a [`TripwireSet`].
    ///
    /// # Errors
    ///
    /// Returns [`TripwireError::InvalidRule`] on malformed entries.
    pub fn parse_toml(raw: &str) -> Result<Self, TripwireError> {
        let mut rules = Vec::new();
        let mut current_id: Option<String> = None;
        let mut current_literal: Option<String> = None;
        let mut in_rule = false;

        let flush = |id: &mut Option<String>,
                     lit: &mut Option<String>,
                     out: &mut Vec<TripwireRule>|
         -> Result<(), TripwireError> {
            match (id.take(), lit.take()) {
                (Some(id), Some(lit)) => {
                    out.push(TripwireRule::new(id, lit)?);
                    Ok(())
                }
                (None, None) => Ok(()),
                _ => Err(TripwireError::InvalidRule),
            }
        };

        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if trimmed == "[[rules]]" {
                if in_rule {
                    flush(&mut current_id, &mut current_literal, &mut rules)?;
                }
                in_rule = true;
                continue;
            }
            if !in_rule {
                return Err(TripwireError::InvalidRule);
            }
            let Some((key, val)) = trimmed.split_once('=') else {
                return Err(TripwireError::InvalidRule);
            };
            let key = key.trim();
            let val = parse_toml_basic_string(val.trim())?;
            match key {
                "id" => current_id = Some(val),
                "literal" | "pattern" => current_literal = Some(val),
                _ => return Err(TripwireError::InvalidRule),
            }
        }
        if in_rule {
            flush(&mut current_id, &mut current_literal, &mut rules)?;
        }
        Ok(Self { rules })
    }

    /// Replaces every rule match in `input` with `[REDACTED:<rule_id>]`.
    #[must_use]
    pub fn redact(&self, input: &str) -> String {
        let mut out = input.to_owned();
        for rule in &self.rules {
            if out.contains(&rule.literal) {
                let replacement = format!("[REDACTED:{}]", rule.id);
                out = out.replace(&rule.literal, &replacement);
            }
        }
        out
    }

    /// Returns `true` if any rule matches `input`.
    #[must_use]
    pub fn matches_any(&self, input: &str) -> bool {
        self.rules.iter().any(|rule| input.contains(&rule.literal))
    }

    /// Returns the number of configured rules.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Returns `true` if no rules are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

fn parse_toml_basic_string(raw: &str) -> Result<String, TripwireError> {
    if !raw.starts_with('"') || !raw.ends_with('"') || raw.len() < 2 {
        return Err(TripwireError::InvalidRule);
    }
    serde_json::from_str::<String>(raw).map_err(|_| TripwireError::InvalidRule)
}
