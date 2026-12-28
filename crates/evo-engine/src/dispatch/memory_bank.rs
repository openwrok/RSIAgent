//! Memory bank administration: not wired yet.
use super::*;

pub(super) const OPERATIONS: [&str; 3] = [
    "memory.bank.create",
    "memory.bank.configure",
    "memory.bank.archive",
];

pub(super) async fn run(
    _ctx: &Context,
    _store: &Store,
    _operation: &str,
    _payload: Value,
) -> Result<Value> {
    Err(Error::Invalid("management_operation_not_wired".into()))
}
