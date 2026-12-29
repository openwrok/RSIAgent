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
    _config: &CommandConfig,
    _operation: &str,
    _payload: Value,
) -> std::result::Result<Value, CommandError> {
    Err(Error::Invalid("management_operation_not_wired".into()).into())
}
