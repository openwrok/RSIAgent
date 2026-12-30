//! Model routing policy binding (plan2:AM-29).
use super::*;
use crate::service_registration::transport_code_digest;
use evo_storage::routing::parse_routing_bind_request;

pub(super) const OPERATIONS: [&str; 1] = ["service.routing.bind"];

pub(super) async fn run(
    ctx: &Context,
    store: &Store,
    _config: &CommandConfig,
    _operation: &str,
    payload: Value,
) -> std::result::Result<Value, CommandError> {
    let request = parse_routing_bind_request(&payload)?;
    let mut session = store.session().await?;
    let response = session
        .bind_routing_policy(ctx, &request, &transport_code_digest(), store.now_millis()?)
        .await?;
    session.commit().await?;
    Ok(serde_json::to_value(response).map_err(|_| Error::Internal)?)
}
