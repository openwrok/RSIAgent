//! Memory policy switches: not wired yet.
use super::*;

pub(super) const OPERATIONS: [&str; 2] = ["memory.policy.enable", "memory.policy.disable"];

pub(super) fn dispatch(_ctx: &Context, _operation: &str) -> Result<()> {
    Err(Error::Invalid("management_operation_not_wired".into()))
}
