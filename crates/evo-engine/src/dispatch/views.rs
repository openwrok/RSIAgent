//! Read-only views: not wired yet.
use super::*;

pub(super) const OPERATIONS: [&str; 13] = [
    "view.budget.summary",
    "view.candidate.diff",
    "view.candidates.list",
    "view.candidates.pending",
    "view.findings.list",
    "view.jobs.list",
    "view.memory.banks",
    "view.memory.recall",
    "view.memory.records",
    "view.releases.chain",
    "view.reports.list",
    "view.skills.list",
    "view.skills.search",
];

pub(super) fn dispatch(_ctx: &Context, _operation: &str) -> Result<()> {
    Err(Error::Invalid("management_operation_not_wired".into()))
}
