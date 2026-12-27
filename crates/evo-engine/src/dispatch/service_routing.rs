//! Model service routing: not wired yet.
use super::*;

pub(super) const OPERATIONS: [&str; 1] = ["service.routing.bind"];

pub(super) fn dispatch(_ctx: &Context, _operation: &str) -> Result<()> {
    Err(Error::Invalid("management_operation_not_wired".into()))
}
