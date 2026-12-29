//! Memory policy switches: not wired yet.
use super::*;

pub(super) const OPERATIONS: [&str; 2] = ["memory.policy.enable", "memory.policy.disable"];

pub(super) async fn run(
    _ctx: &Context,
    _store: &Store,
    _config: &CommandConfig,
    _operation: &str,
    _payload: Value,
) -> std::result::Result<Value, CommandError> {
    Err(Error::Invalid("management_operation_not_wired".into()).into())
}
