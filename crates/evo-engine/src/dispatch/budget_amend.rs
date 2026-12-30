//! Root budget tightening and stop (plan2:AM-28).
use super::*;
use evo_storage::budget::parse_root_budget_amend;

pub(super) const OPERATIONS: [&str; 1] = ["budget.root.amend"];

pub(super) async fn run(
    ctx: &Context,
    store: &Store,
    _config: &CommandConfig,
    _operation: &str,
    payload: Value,
) -> std::result::Result<Value, CommandError> {
    let request = parse_root_budget_amend(&payload)?;
    let mut session = store.session().await?;
    // Ledger times are seconds, unlike the millisecond times of routing.
    let response = session
        .amend_root_budget(ctx, &request, store.now()?)
        .await?;
    session.commit().await?;
    Ok(serde_json::to_value(response).map_err(|_| Error::Internal)?)
}
