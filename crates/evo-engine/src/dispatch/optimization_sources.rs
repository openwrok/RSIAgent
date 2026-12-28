//! Optimization source registration: not wired yet.
use super::*;

pub(super) const OPERATIONS: [&str; 3] = [
    "development.edit_template.register",
    "development.improver_patch.register",
    "optimization.source_selection.grant",
];

pub(super) async fn run(
    _ctx: &Context,
    _store: &Store,
    _operation: &str,
    _payload: Value,
) -> Result<Value> {
    Err(Error::Invalid("management_operation_not_wired".into()))
}
