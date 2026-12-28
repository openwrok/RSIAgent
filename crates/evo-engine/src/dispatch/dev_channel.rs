//! Development channel switches: not wired yet.
use super::*;

pub(super) const OPERATIONS: [&str; 2] = ["dev.channel.enable", "dev.channel.disable"];

pub(super) async fn run(
    _ctx: &Context,
    _store: &Store,
    _operation: &str,
    _payload: Value,
) -> Result<Value> {
    Err(Error::Invalid("management_operation_not_wired".into()))
}
