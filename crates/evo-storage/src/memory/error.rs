//! Refusals of the memory operations, apart from store failures.
use serde_json::Value;

/// A domain refusal: a registered error code and its details.
#[derive(Debug, Clone, PartialEq)]
pub struct MemoryRefusal {
    pub code: &'static str,
    pub details: Option<Value>,
}

#[derive(Debug)]
pub enum MemoryError {
    Refused(MemoryRefusal),
    Store(evo_core::Error),
}

impl MemoryError {
    pub(crate) fn refused(code: &'static str) -> Self {
        Self::Refused(MemoryRefusal {
            code,
            details: None,
        })
    }
}

impl From<evo_core::Error> for MemoryError {
    fn from(error: evo_core::Error) -> Self {
        Self::Store(error)
    }
}

impl std::fmt::Display for MemoryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(refusal) => f.write_str(refusal.code),
            Self::Store(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for MemoryError {}
