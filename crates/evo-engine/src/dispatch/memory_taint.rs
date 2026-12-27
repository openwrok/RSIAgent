//! Memory taint tracing: not wired yet.
use super::*;

pub(super) const OPERATIONS: [&str; 1] = ["memory.taint.trace"];

pub(super) fn dispatch(_ctx: &Context, _operation: &str) -> Result<()> {
    Err(Error::Invalid("management_operation_not_wired".into()))
}
