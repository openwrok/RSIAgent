//! Memory bank administration: not wired yet.
use super::*;

pub(super) const OPERATIONS: [&str; 3] = [
    "memory.bank.create",
    "memory.bank.configure",
    "memory.bank.archive",
];

pub(super) fn dispatch(_ctx: &Context, _operation: &str) -> Result<()> {
    Err(Error::Invalid("management_operation_not_wired".into()))
}
