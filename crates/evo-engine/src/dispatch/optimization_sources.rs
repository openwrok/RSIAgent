//! Optimization source registration: not wired yet.
use super::*;

pub(super) const OPERATIONS: [&str; 3] = [
    "development.edit_template.register",
    "development.improver_patch.register",
    "optimization.source_selection.grant",
];

pub(super) fn dispatch(_ctx: &Context, _operation: &str) -> Result<()> {
    Err(Error::Invalid("management_operation_not_wired".into()))
}
