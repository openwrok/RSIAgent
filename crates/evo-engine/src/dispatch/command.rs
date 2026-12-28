//! Synchronous management commands (plan2:A0A-08): registry entries whose
//! execution is `SyncCommand`. Each completes inside one write transaction and
//! answers with its own result; none creates a job or private input, or uses
//! job capacity.
//!
//! A family module implements `run`: parse the payload strictly, then run the
//! family's function, which in one write transaction decides a replay of the
//! same request key before anything that depends on stored state.
//!
//! `run` executes inside the request future. If that future is dropped, by a
//! closed connection or a shutdown, a transaction whose commit has not started
//! is rolled back and one whose commit has started is applied whole. The caller
//! learns which by sending the same request key again.
use super::*;
use evo_core::management_registry::{ExecutionKind, Plane, RoleRequirement, lookup};
use std::future::Future;

/// What one management operation answers with.
#[derive(Debug)]
pub enum ManagementOutcome {
    /// The status view of the accepted job.
    Job(Box<ManagementJobStatusV1>),
    /// The result of a synchronous command.
    Command(Value),
}

/// The refusals that answer with their own code (plan2:D-107): operation, code,
/// HTTP status. A 400 code comes from `Error::Invalid` and a 409 code from
/// `Error::Conflict`, in both cases with exactly the code as the text.
const ERROR_CODES: &[(&str, &str, u16)] = &[
    ("budget.root.amend", "invalid_input", 400),
    ("budget.root.amend", "invalid_budget_amend_payload", 400),
    ("budget.root.amend", "root_budget_stopped", 409),
    ("budget.root.amend", "budget_amend_limit_exceeded", 409),
    ("budget.root.amend", "request_key_payload_mismatch", 409),
    ("service.routing.bind", "invalid_input", 400),
    ("service.routing.bind", "invalid_routing_policy", 400),
    ("service.routing.bind", "routing_stage_missing", 400),
    ("service.routing.bind", "stage_not_routable", 400),
    ("service.routing.bind", "routing_stage_unimplemented", 400),
    ("service.routing.bind", "routing_service_invalid", 400),
    ("service.routing.bind", "sampling_profile_unsupported", 400),
    ("service.routing.bind", "request_key_payload_mismatch", 409),
    ("service.routing.bind", "routing_service_code_changed", 409),
    ("service.routing.bind", "routing_binding_conflict", 409),
    ("service.routing.bind", "routing_capacity_exceeded", 409),
];

/// The status and code a command's error answers with, when its text is a code
/// registered for the operation. Any other text is internal and stays here.
pub fn command_error_code(operation: &str, error: &Error) -> Option<(u16, &'static str)> {
    let (text, status) = match error {
        Error::Invalid(text) => (text, 400),
        Error::Conflict(text) => (text, 409),
        _ => return None,
    };
    ERROR_CODES
        .iter()
        .find(|row| row.0 == operation && row.1 == text && row.2 == status)
        .map(|row| (row.2, row.1))
}

/// For a synchronous command, the caller must have the role its registry entry
/// requires; this is decided before the payload is read and before whether the
/// command is wired. Other names are not judged here.
pub fn authorize_command(ctx: &Context, operation: &str) -> Result<()> {
    match lookup(operation) {
        Some(entry) if entry.execution == ExecutionKind::SyncCommand => match entry.role {
            RoleRequirement::Admin => ctx.require(&[Role::Admin]),
            _ => Err(Error::Forbidden),
        },
        _ => Ok(()),
    }
}

async fn run_family(
    ctx: Context,
    store: Store,
    operation: &'static str,
    payload: Value,
) -> Result<Value> {
    let (ctx, store) = (&ctx, &store);
    match operation {
        op if memory_bank::OPERATIONS.contains(&op) => {
            memory_bank::run(ctx, store, op, payload).await
        }
        op if memory_records_correct::OPERATIONS.contains(&op) => {
            memory_records_correct::run(ctx, store, op, payload).await
        }
        op if budget_amend::OPERATIONS.contains(&op) => {
            budget_amend::run(ctx, store, op, payload).await
        }
        op if service_routing::OPERATIONS.contains(&op) => {
            service_routing::run(ctx, store, op, payload).await
        }
        op if optimization_sources::OPERATIONS.contains(&op) => {
            optimization_sources::run(ctx, store, op, payload).await
        }
        op if memory_policy::OPERATIONS.contains(&op) => {
            memory_policy::run(ctx, store, op, payload).await
        }
        op if dev_channel::OPERATIONS.contains(&op) => {
            dev_channel::run(ctx, store, op, payload).await
        }
        op if findings_ack::OPERATIONS.contains(&op) => {
            findings_ack::run(ctx, store, op, payload).await
        }
        _ => Err(Error::Invalid("management_operation_not_wired".into())),
    }
}

impl ManagementDispatcher {
    /// The one entry for every management operation. The registry's execution
    /// kind decides between a synchronous command and the job path.
    pub async fn execute(
        &self,
        ctx: &Context,
        operation: &str,
        payload: Value,
    ) -> Result<ManagementOutcome> {
        self.execute_with(ctx, operation, payload, run_family).await
    }

    async fn execute_with<F, Fut>(
        &self,
        ctx: &Context,
        operation: &str,
        payload: Value,
        family: F,
    ) -> Result<ManagementOutcome>
    where
        F: FnOnce(Context, Store, &'static str, Value) -> Fut,
        Fut: Future<Output = Result<Value>>,
    {
        let Some(entry) =
            lookup(operation).filter(|entry| entry.execution == ExecutionKind::SyncCommand)
        else {
            let view = self.submit_status_view(ctx, operation, payload).await?;
            return Ok(ManagementOutcome::Job(Box::new(view)));
        };
        if entry.plane != Plane::Dispatch {
            return Err(Error::Invalid("management_operation_plane_mismatch".into()));
        }
        authorize_command(ctx, entry.name)?;
        self.require_trusted(ctx)?;
        family(ctx.clone(), self.store.clone(), entry.name, payload)
            .await
            .map(ManagementOutcome::Command)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use evo_core::management_registry::MANAGEMENT_CATALOG;
    use serde_json::json;

    const PROBE_KIND: &str = "improvement";
    const PROBE: &str = "findings.ack";

    /// A family for these tests only: it writes one row per `id`, the request key,
    /// decides a replay first, and with `stall` never reaches its commit.
    async fn probe(
        ctx: Context,
        store: Store,
        _operation: &'static str,
        payload: Value,
    ) -> Result<Value> {
        let key = payload["id"].as_str().unwrap_or_default().to_owned();
        let mut session = store.session().await?;
        if let Some(first) = session.get::<Value>(&ctx, PROBE_KIND, &key).await? {
            if first != payload {
                return Err(Error::Conflict("request_key_payload_mismatch".into()));
            }
            return Ok(json!({"replayed": true}));
        }
        session
            .put(&ctx, PROBE_KIND, &key, ctx.actor(), &payload)
            .await?;
        session.audit(&ctx, PROBE_KIND, &key).await?;
        if payload["stall"] == true {
            std::future::pending::<()>().await;
        }
        session.commit().await?;
        Ok(json!({"replayed": false}))
    }

    async fn fixture() -> (tempfile::TempDir, ManagementDispatcher, Context) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("command.sqlite3"))
            .await
            .unwrap();
        let admin = Context::new("n", "admin", Role::Admin).unwrap();
        let evaluator = Context::new("n", "evaluator", Role::Evaluator).unwrap();
        let dispatcher = ManagementDispatcher::new(store, vec![admin.clone(), evaluator]).unwrap();
        (dir, dispatcher, admin)
    }

    async fn count(dispatcher: &ManagementDispatcher, ctx: &Context, kind: &str) -> usize {
        let mut session = dispatcher.store.session().await.unwrap();
        let rows = session.object_rows_page(ctx, kind, None).await.unwrap();
        session.commit().await.unwrap();
        rows.len()
    }

    fn result_of(outcome: ManagementOutcome) -> Value {
        match outcome {
            ManagementOutcome::Command(value) => value,
            ManagementOutcome::Job(_) => panic!("a synchronous command made a job"),
        }
    }

    fn commands() -> Vec<&'static str> {
        MANAGEMENT_CATALOG
            .iter()
            .filter(|entry| entry.execution == ExecutionKind::SyncCommand)
            .map(|entry| entry.name)
            .collect()
    }

    #[test]
    fn every_command_has_one_family_and_an_admin_dispatch_entry() {
        let families: [&[&str]; 8] = [
            &memory_bank::OPERATIONS,
            &memory_records_correct::OPERATIONS,
            &budget_amend::OPERATIONS,
            &service_routing::OPERATIONS,
            &optimization_sources::OPERATIONS,
            &memory_policy::OPERATIONS,
            &dev_channel::OPERATIONS,
            &findings_ack::OPERATIONS,
        ];
        let mut owned = families.concat();
        let mut registered = commands();
        owned.sort_unstable();
        registered.sort_unstable();
        assert_eq!(owned, registered);
        assert_eq!(registered.len(), 14);
        for name in registered {
            let entry = lookup(name).unwrap();
            assert_eq!(entry.plane, Plane::Dispatch, "{name}");
            assert_eq!(entry.role, RoleRequirement::Admin, "{name}");
        }
    }

    #[tokio::test]
    async fn unwired_commands_refuse_by_role_first_and_write_nothing() {
        let (_dir, dispatcher, admin) = fixture().await;
        for name in commands() {
            assert!(matches!(
                dispatcher.execute(&admin, name, Value::Null).await,
                Err(Error::Invalid(code)) if code == "management_operation_not_wired"
            ));
            // The job path keeps refusing them.
            assert!(matches!(
                dispatcher.submit(&admin, name, Value::Null).await,
                Err(Error::Invalid(code)) if code == "management_operation_not_wired"
            ));
            for role in [Role::Agent, Role::Host, Role::Evaluator, Role::Worker] {
                let actor = if role == Role::Evaluator {
                    "evaluator"
                } else {
                    "other"
                };
                let ctx = Context::new("n", actor, role).unwrap();
                assert!(
                    matches!(
                        dispatcher.execute(&ctx, name, Value::Null).await,
                        Err(Error::Forbidden)
                    ),
                    "{name} {role:?}"
                );
            }
            let stranger = Context::new("other", "admin", Role::Admin).unwrap();
            assert!(matches!(
                dispatcher.execute(&stranger, name, Value::Null).await,
                Err(Error::Forbidden)
            ));
        }
        for kind in ["job", "management_private_input"] {
            assert_eq!(count(&dispatcher, &admin, kind).await, 0, "{kind}");
        }
    }

    #[tokio::test]
    async fn a_wired_command_answers_with_its_result_and_makes_no_job() {
        let (_dir, dispatcher, admin) = fixture().await;
        let run = async |value: u32| {
            let payload = json!({"id": "one", "value": value});
            dispatcher
                .execute_with(&admin, PROBE, payload, probe)
                .await
                .map(result_of)
        };
        assert_eq!(run(1).await.unwrap(), json!({"replayed": false}));
        assert_eq!(run(1).await.unwrap(), json!({"replayed": true}));
        assert!(matches!(
            run(2).await,
            Err(Error::Conflict(code)) if code == "request_key_payload_mismatch"
        ));
        assert_eq!(count(&dispatcher, &admin, PROBE_KIND).await, 1);
        for kind in ["job", "management_private_input"] {
            assert_eq!(count(&dispatcher, &admin, kind).await, 0, "{kind}");
        }

        let agent = Context::new("n", "agent", Role::Agent).unwrap();
        let refused = dispatcher
            .execute_with(&agent, PROBE, json!({"id": "two"}), probe)
            .await;
        assert!(matches!(refused, Err(Error::Forbidden)));
        assert_eq!(count(&dispatcher, &admin, PROBE_KIND).await, 1);
    }

    #[tokio::test]
    async fn a_command_dropped_before_its_commit_leaves_nothing() {
        let (_dir, dispatcher, admin) = fixture().await;
        let stalled = json!({"id": "one", "stall": true});
        let dropped = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            dispatcher.execute_with(&admin, PROBE, stalled, probe),
        )
        .await;
        assert!(dropped.is_err(), "the command must still be running");
        assert_eq!(count(&dispatcher, &admin, PROBE_KIND).await, 0);
        // The writer lock is free again and the request key was not used.
        let retried = dispatcher
            .execute_with(&admin, PROBE, json!({"id": "one"}), probe)
            .await
            .unwrap();
        assert_eq!(result_of(retried), json!({"replayed": false}));
    }

    #[test]
    fn only_an_exact_registered_code_passes_through() {
        let invalid = |text: &str| Error::Invalid(text.into());
        let conflict = |text: &str| Error::Conflict(text.into());
        let budget = |error: Error| command_error_code("budget.root.amend", &error);
        assert_eq!(
            budget(invalid("invalid_budget_amend_payload")),
            Some((400, "invalid_budget_amend_payload"))
        );
        assert_eq!(
            budget(conflict("root_budget_stopped")),
            Some((409, "root_budget_stopped"))
        );
        for refused in [
            conflict("invalid_budget_amend_payload"),
            invalid("root_budget_stopped"),
            invalid("invalid_budget_amend_payloads"),
            conflict("root_budget_stopped: scope-1"),
            conflict(" root_budget_stopped"),
            conflict("Root_budget_stopped"),
            conflict("management job physical binding differs"),
            invalid("routing_stage_missing"),
            Error::NotFound,
            Error::Internal,
        ] {
            assert_eq!(budget(refused), None);
        }
        assert_eq!(
            command_error_code("findings.ack", &conflict("request_key_payload_mismatch")),
            None
        );
    }

    /// Rows of the register: code, HTTP status when it has one, interfaces.
    fn registered_codes() -> Vec<(String, Option<u16>, Vec<String>)> {
        let text = include_str!("../../../../governance/error-codes.toml");
        let rows: Vec<_> = text
            .split("\n[[codes]]\n")
            .skip(1)
            .map(|block| {
                let field = |key: &str| {
                    block
                        .lines()
                        .find_map(|line| line.strip_prefix(key)?.strip_prefix(" = "))
                        .unwrap_or_else(|| panic!("{key} is missing in {block}"))
                };
                (
                    serde_json::from_str(field("code")).unwrap(),
                    field("http_status").parse().ok(),
                    serde_json::from_str(field("interfaces")).unwrap(),
                )
            })
            .collect();
        assert_eq!(rows.len(), text.matches("[[codes]]").count());
        rows
    }

    #[test]
    fn the_code_table_agrees_with_the_register() {
        let register = registered_codes();
        for (operation, code, status) in ERROR_CODES {
            assert!(commands().contains(operation), "{operation}");
            assert!(
                register.iter().any(|(name, http, interfaces)| {
                    name == code
                        && *http == Some(*status)
                        && interfaces.iter().any(|interface| {
                            interface == operation
                                || interface == "all-body-routes"
                                || interface == "POST /v1/manage/{operation}"
                        })
                }),
                "{operation} {code} {status} is not registered"
            );
        }
        // For an operation in the table, every 400 or 409 row that names it is in
        // the table.
        for (code, status, interfaces) in &register {
            let Some(status @ (400 | 409)) = status else {
                continue;
            };
            for operation in interfaces {
                if ERROR_CODES.iter().any(|row| row.0 == operation) {
                    assert!(
                        ERROR_CODES.contains(&(operation, code, *status)),
                        "{operation} {code} is registered but not in the table"
                    );
                }
            }
        }
    }
}
