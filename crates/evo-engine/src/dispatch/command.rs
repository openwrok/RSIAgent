//! Synchronous management commands (plan2:A0A-08): registry entries whose
//! execution is `SyncCommand`. Each completes inside one write transaction and
//! answers with its own result; none creates a job or private input, or uses
//! job capacity.
//!
//! A family module implements `run`: parse the payload strictly, then run the
//! family's function, which in one write transaction decides a replay of the
//! same request key before anything that depends on stored state.
//!
//! `run` executes inside the request future. A graceful stop waits for the
//! command and it is answered. A disconnect or a kill drops it: a transaction
//! whose commit has not started is rolled back and one whose commit has started
//! is applied whole. The caller learns which by sending the same request key
//! again, except for `development.edit_template.register`,
//! `development.improver_patch.register` and
//! `optimization.source_selection.grant`, which store no idempotency row.
use super::*;
use evo_core::management_registry::{ExecutionKind, Plane, RoleRequirement, lookup};
use evo_storage::memory::banks::InstanceKind;
use serde_json::Map;
use std::future::Future;

/// What one management operation answers with.
#[derive(Debug)]
pub enum ManagementOutcome {
    /// The status view of the accepted job.
    Job(Box<ManagementJobStatusV1>),
    /// The result of a synchronous command.
    Command(Value),
}

/// What a family's `run` answers with when it does not answer with a result.
#[derive(Debug)]
pub enum CommandError {
    /// A refusal with its own registered code and, for some codes, details.
    Refusal {
        code: &'static str,
        details: Option<Map<String, Value>>,
    },
    /// An engine error, answered as on every other route; its text stays here.
    Engine(Error),
}

impl CommandError {
    pub fn refusal(code: &'static str) -> Self {
        Self::Refusal {
            code,
            details: None,
        }
    }

    /// The keys are the ones the register lists for the code.
    pub fn detailed<const N: usize>(code: &'static str, details: [(&str, Value); N]) -> Self {
        let details = details.map(|(key, value)| (key.to_owned(), value));
        Self::Refusal {
            code,
            details: Some(details.into_iter().collect()),
        }
    }
}

impl From<Error> for CommandError {
    fn from(error: Error) -> Self {
        Self::Engine(error)
    }
}

/// A refusal as it is answered.
#[derive(Debug, PartialEq)]
pub struct CommandRefusal {
    pub status: u16,
    pub code: &'static str,
    pub details: Option<Map<String, Value>>,
}

/// Read-only process configuration that commands are judged under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandConfig {
    /// One identity per role and no host classes.
    pub single_identity: bool,
    /// Instance kind governing allowed memory bank `data_use` (plan2:D-36).
    pub instance_kind: InstanceKind,
}

impl Default for CommandConfig {
    fn default() -> Self {
        Self {
            single_identity: true,
            instance_kind: InstanceKind::PersistentDev,
        }
    }
}

/// The refusals that answer with their own code (plan2:D-107): operation, code,
/// HTTP status. The status of an answer comes from here only.
const ERROR_CODES: &[(&str, &str, u16)] = &[
    ("memory.bank.create", "invalid_input", 400),
    ("memory.bank.create", "data_use_instance_mismatch", 409),
    ("memory.bank.create", "bank_exists", 409),
    ("memory.bank.create", "memory_capacity_exceeded", 409),
    ("memory.bank.create", "write_deadline_exceeded", 503),
    ("memory.bank.configure", "invalid_input", 400),
    ("memory.bank.configure", "bank_archived", 409),
    ("memory.bank.configure", "write_deadline_exceeded", 503),
    ("memory.bank.archive", "invalid_input", 400),
    ("memory.bank.archive", "write_deadline_exceeded", 503),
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
    ("development.edit_template.register", "invalid_input", 400),
    ("development.edit_template.register", "already_exists", 409),
    (
        "development.edit_template.register",
        "dev_channel_forbidden_formal_instance",
        409,
    ),
    (
        "development.edit_template.register",
        "dev_parent_revoked",
        409,
    ),
    (
        "development.edit_template.register",
        "zero_skill_bundle_missing",
        409,
    ),
    (
        "development.edit_template.register",
        "parent_ambiguous",
        409,
    ),
    (
        "development.edit_template.register",
        "parent_release_unusable",
        409,
    ),
    (
        "development.edit_template.register",
        "step_inputs_mismatch",
        409,
    ),
    ("development.improver_patch.register", "invalid_input", 400),
    ("development.improver_patch.register", "already_exists", 409),
    ("optimization.source_selection.grant", "invalid_input", 400),
    ("optimization.source_selection.grant", "source_revoked", 409),
    ("optimization.source_selection.grant", "already_exists", 409),
    ("memory.policy.enable", "invalid_input", 400),
    ("memory.policy.enable", "policy_report_mismatch", 409),
    ("memory.policy.enable", "policy_not_shipped_default", 409),
    ("memory.policy.enable", "unverified_host_class", 409),
    ("memory.policy.enable", "memory_capacity_exceeded", 409),
    ("memory.policy.enable", "write_deadline_exceeded", 503),
    ("memory.policy.disable", "invalid_input", 400),
    ("memory.policy.disable", "policy_not_enabled", 409),
    ("memory.policy.disable", "write_deadline_exceeded", 503),
    ("findings.ack", "invalid_input", 400),
    ("findings.ack", "finding_not_ackable", 409),
    ("findings.ack", "finding_ack_capacity_exceeded", 409),
];

/// Submit-time structured refusals for wired `AsyncJob` operations whose
/// registered codes carry typed `details` (plan2:D-122, plan2:D-123).
const ASYNC_SUBMIT_ERROR_CODES: &[(&str, &str, u16)] = &[
    ("development.control.register", "invalid_input", 400),
    ("optimization.step", "invalid_input", 400),
    (
        "optimization.step",
        "dev_channel_forbidden_formal_instance",
        409,
    ),
    ("optimization.step", "dev_channel_not_enabled", 409),
    ("optimization.step", "dev_parent_revoked", 409),
    ("optimization.step", "zero_skill_bundle_missing", 409),
    ("optimization.step", "parent_ambiguous", 409),
    ("optimization.step", "parent_release_unusable", 409),
    ("optimization.step", "step_inputs_mismatch", 409),
    ("optimization.step", "lineage_limit_exceeded", 409),
    ("optimization.step", "trace_content_in_use", 409),
    ("optimization.step", "development_control_code_changed", 409),
    ("optimization.step", "source_revoked", 409),
];

/// The refusal an error of `operation` answers with: a registered refusal, or
/// an `Error::Invalid` (400) or `Error::Conflict` (409) whose text is exactly a
/// registered code. Anything else comes back as the engine error to answer; an
/// unregistered refusal is an internal error.
pub fn command_refusal(
    operation: &str,
    error: CommandError,
) -> std::result::Result<CommandRefusal, Error> {
    let row = |code: &str| {
        ERROR_CODES
            .iter()
            .chain(ASYNC_SUBMIT_ERROR_CODES.iter())
            .find(|row| row.0 == operation && row.1 == code)
    };
    match error {
        CommandError::Refusal { code, details } => {
            let &(_, code, status) = row(code).ok_or(Error::Internal)?;
            Ok(CommandRefusal {
                status,
                code,
                details,
            })
        }
        CommandError::Engine(error) => {
            let found = match &error {
                Error::Invalid(text) => row(text).filter(|row| row.2 == 400),
                Error::Conflict(text) => row(text).filter(|row| row.2 == 409),
                _ => None,
            };
            match found {
                Some(&(_, code, status)) => Ok(CommandRefusal {
                    status,
                    code,
                    details: None,
                }),
                None => Err(error),
            }
        }
    }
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
    config: CommandConfig,
    operation: &'static str,
    payload: Value,
    approval_presence: crate::host_certification::ApprovalPresence,
) -> std::result::Result<Value, CommandError> {
    let (ctx, store, config) = (&ctx, &store, &config);
    match operation {
        op if memory_bank::OPERATIONS.contains(&op) => {
            memory_bank::run(ctx, store, config, op, payload).await
        }
        op if memory_records_correct::OPERATIONS.contains(&op) => {
            memory_records_correct::run(ctx, store, config, op, payload).await
        }
        op if budget_amend::OPERATIONS.contains(&op) => {
            budget_amend::run(ctx, store, config, op, payload).await
        }
        op if service_routing::OPERATIONS.contains(&op) => {
            service_routing::run(ctx, store, config, op, payload).await
        }
        op if optimization_sources::OPERATIONS.contains(&op) => {
            optimization_sources::run(ctx, store, config, op, payload).await
        }
        op if memory_policy::OPERATIONS.contains(&op) => {
            memory_policy::run(ctx, store, config, op, payload, approval_presence).await
        }
        op if dev_channel::OPERATIONS.contains(&op) => {
            dev_channel::run(ctx, store, config, op, payload).await
        }
        op if findings_ack::OPERATIONS.contains(&op) => {
            findings_ack::run(ctx, store, config, op, payload).await
        }
        // Every `SyncCommand` entry has an arm above.
        _ => Err(Error::Internal.into()),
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
    ) -> std::result::Result<ManagementOutcome, CommandError> {
        let presence = self.current_approval_presence();
        let family = move |ctx, store, config, operation, payload| {
            run_family(ctx, store, config, operation, payload, presence)
        };
        self.execute_with(ctx, operation, payload, family).await
    }

    async fn execute_with<F, Fut>(
        &self,
        ctx: &Context,
        operation: &str,
        payload: Value,
        family: F,
    ) -> std::result::Result<ManagementOutcome, CommandError>
    where
        F: FnOnce(Context, Store, CommandConfig, &'static str, Value) -> Fut,
        Fut: Future<Output = std::result::Result<Value, CommandError>>,
    {
        let Some(entry) =
            lookup(operation).filter(|entry| entry.execution == ExecutionKind::SyncCommand)
        else {
            let view =
                crate::boxed(|| self.submit_status_view_detailed(ctx, operation, payload)).await?;
            return Ok(ManagementOutcome::Job(Box::new(view)));
        };
        if entry.plane != Plane::Dispatch {
            return Err(Error::Invalid("management_operation_plane_mismatch".into()).into());
        }
        authorize_command(ctx, entry.name)?;
        self.require_trusted(ctx)?;
        let store = self.store.clone();
        crate::boxed(|| family(ctx.clone(), store, self.command_config, entry.name, payload))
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
        _config: CommandConfig,
        _operation: &'static str,
        payload: Value,
    ) -> std::result::Result<Value, CommandError> {
        let key = payload["id"].as_str().unwrap_or_default().to_owned();
        let mut session = store.session().await?;
        if let Some(first) = session.get::<Value>(&ctx, PROBE_KIND, &key).await? {
            if first != payload {
                return Err(Error::Conflict("request_key_payload_mismatch".into()).into());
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

    /// The families whose `run` still refuses. Wiring one takes it out of this
    /// list, and the register check then asks for all of its codes.
    const UNWIRED: [&[&str]; 2] = [
        &memory_records_correct::OPERATIONS,
        &dev_channel::OPERATIONS,
    ];

    /// A missing family arm answers `Internal`, so it fails both branches.
    #[tokio::test]
    async fn every_command_reaches_its_family() {
        let (_dir, dispatcher, admin) = fixture().await;
        for name in commands() {
            let answer = dispatcher.execute(&admin, name, Value::Null).await;
            assert!(
                !matches!(answer, Err(CommandError::Engine(Error::Internal))),
                "{name} has no family arm"
            );
            let unwired = matches!(
                &answer,
                Err(CommandError::Engine(Error::Invalid(code)))
                    if code == "management_operation_not_wired"
            );
            assert_eq!(unwired, UNWIRED.concat().contains(&name), "{name}");
        }
    }

    #[tokio::test]
    async fn a_family_is_told_the_process_configuration() {
        let (_dir, dispatcher, admin) = fixture().await;
        let outcome = dispatcher
            .execute_with(&admin, PROBE, Value::Null, async |_, _, config, _, _| {
                Ok(json!({
                    "single_identity": config.single_identity,
                    "ephemeral": config.instance_kind == InstanceKind::EphemeralEval,
                }))
            })
            .await
            .unwrap();
        assert_eq!(
            result_of(outcome),
            json!({"single_identity": true, "ephemeral": false})
        );
        let configured = dispatcher.with_command_config(CommandConfig {
            single_identity: false,
            instance_kind: InstanceKind::EphemeralEval,
        });
        let outcome = configured
            .execute_with(&admin, PROBE, Value::Null, async |_, _, config, _, _| {
                Ok(json!({
                    "single_identity": config.single_identity,
                    "ephemeral": config.instance_kind == InstanceKind::EphemeralEval,
                }))
            })
            .await
            .unwrap();
        assert_eq!(
            result_of(outcome),
            json!({"single_identity": false, "ephemeral": true})
        );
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
    async fn commands_refuse_by_role_first_and_write_nothing() {
        let (_dir, dispatcher, admin) = fixture().await;
        for name in commands() {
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
                        Err(CommandError::Engine(Error::Forbidden))
                    ),
                    "{name} {role:?}"
                );
            }
            let stranger = Context::new("other", "admin", Role::Admin).unwrap();
            assert!(matches!(
                dispatcher.execute(&stranger, name, Value::Null).await,
                Err(CommandError::Engine(Error::Forbidden))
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
            Err(CommandError::Engine(Error::Conflict(code)))
                if code == "request_key_payload_mismatch"
        ));
        assert_eq!(count(&dispatcher, &admin, PROBE_KIND).await, 1);
        for kind in ["job", "management_private_input"] {
            assert_eq!(count(&dispatcher, &admin, kind).await, 0, "{kind}");
        }

        let agent = Context::new("n", "agent", Role::Agent).unwrap();
        let refused = dispatcher
            .execute_with(&agent, PROBE, json!({"id": "two"}), probe)
            .await;
        assert!(matches!(
            refused,
            Err(CommandError::Engine(Error::Forbidden))
        ));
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
        let invalid = |text: &str| CommandError::Engine(Error::Invalid(text.into()));
        let conflict = |text: &str| CommandError::Engine(Error::Conflict(text.into()));
        let budget = |error| command_refusal("budget.root.amend", error);
        let answered = |status, code| CommandRefusal {
            status,
            code,
            details: None,
        };
        assert_eq!(
            budget(invalid("invalid_budget_amend_payload")).unwrap(),
            answered(400, "invalid_budget_amend_payload")
        );
        assert_eq!(
            budget(conflict("root_budget_stopped")).unwrap(),
            answered(409, "root_budget_stopped")
        );
        assert_eq!(
            budget(CommandError::refusal("root_budget_stopped")).unwrap(),
            answered(409, "root_budget_stopped")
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
        ] {
            assert!(matches!(
                budget(refused),
                Err(Error::Invalid(_) | Error::Conflict(_))
            ));
        }
        assert!(matches!(
            budget(Error::NotFound.into()),
            Err(Error::NotFound)
        ));
        // A refusal under a code the operation does not have is a fault here.
        for code in ["routing_stage_missing", "no_such_code"] {
            assert!(matches!(
                budget(CommandError::refusal(code)),
                Err(Error::Internal)
            ));
        }
        assert!(matches!(
            command_refusal("findings.ack", conflict("request_key_payload_mismatch")),
            Err(Error::Conflict(_))
        ));
    }

    #[test]
    fn the_code_table_agrees_with_the_register() {
        let register = register::rows();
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
        // An operation that is wired, or already in the table, has every row
        // that names it, and `invalid_input`, which every operation may answer.
        for operation in commands() {
            if UNWIRED.concat().contains(&operation)
                && !ERROR_CODES.iter().any(|row| row.0 == operation)
            {
                continue;
            }
            for (code, status, interfaces) in &register {
                if code != "invalid_input" && !interfaces.iter().any(|name| name == operation) {
                    continue;
                }
                let status = status.unwrap_or_else(|| panic!("{code} has no HTTP status"));
                assert!(
                    ERROR_CODES.contains(&(operation, code, status)),
                    "{operation} {code} {status} is registered but not in the table"
                );
            }
        }
    }

    #[test]
    fn details_are_checked_against_the_register() {
        use register::details_problem as problem;
        let check = |code: &'static str, details: Value| {
            let Value::Object(details) = details else {
                return problem(code, None);
            };
            problem(code, Some(&details))
        };
        let capacity = json!({"limit_name": "bank_count", "used": 8, "limit": 8, "delta": 1});
        assert_eq!(check("memory_capacity_exceeded", capacity.clone()), None);
        for (key, value) in [
            ("limit_name", json!("banks")),
            ("used", json!("8")),
            ("delta", json!(1.5)),
            ("extra", json!(1)),
        ] {
            let mut wrong = capacity.clone();
            wrong[key] = value;
            assert!(check("memory_capacity_exceeded", wrong).is_some(), "{key}");
        }
        let mut missing = capacity;
        missing.as_object_mut().unwrap().remove("limit");
        assert!(check("memory_capacity_exceeded", missing).is_some());
        assert!(check("memory_capacity_exceeded", Value::Null).is_some());

        // Optional details, in one of two shapes.
        assert_eq!(check("invalid_input", Value::Null), None);
        assert_eq!(check("invalid_input", json!({"field": "pointer"})), None);
        let step = json!({"limit_name": "step_sources", "limit": 1, "actual": 2});
        assert_eq!(check("invalid_input", step), None);
        assert!(check("invalid_input", json!({"limit_name": "step_sources"})).is_some());

        // Listed `field` values, one of them a prefix.
        for (field, ok) in [
            ("policy", true),
            ("edit_template.name", true),
            ("edit_template.", false),
            ("other", false),
        ] {
            let details = json!({"field": field});
            assert_eq!(
                check("step_inputs_mismatch", details).is_none(),
                ok,
                "{field}"
            );
        }

        // A code without details in the register takes none.
        assert_eq!(check("bank_exists", Value::Null), None);
        assert!(check("bank_exists", json!({"field": "x"})).is_some());

        register::assert_details(&CommandError::detailed(
            "dev_channel_subject_not_pending",
            [("producer_job_state", json!("unknown"))],
        ));
        for field in [
            "task_selectors",
            "task_pool",
            "evaluator",
            "proposer_actor",
            "executor_actor",
            "grader_actor",
        ] {
            register::assert_details(&CommandError::detailed(
                "invalid_input",
                [("field", json!(field))],
            ));
        }
    }
}

/// The register, `governance/error-codes.toml`, as the tests of this module and
/// of the families read it.
#[cfg(test)]
pub(super) mod register {
    use super::CommandError;
    use serde_json::{Map, Value};

    const TEXT: &str = include_str!("../../../../governance/error-codes.toml");

    fn blocks() -> impl Iterator<Item = &'static str> {
        TEXT.split("\n[[codes]]\n").skip(1)
    }

    fn field<'a>(block: &'a str, key: &str) -> Option<&'a str> {
        block
            .lines()
            .find_map(|line| line.strip_prefix(key)?.strip_prefix(" = "))
    }

    fn json<T: serde::de::DeserializeOwned>(block: &str, key: &str) -> T {
        let value = field(block, key).unwrap_or_else(|| panic!("{key} is missing in {block}"));
        serde_json::from_str(value).unwrap()
    }

    /// Code, HTTP status when it has one, interfaces.
    pub fn rows() -> Vec<(String, Option<u16>, Vec<String>)> {
        let rows: Vec<_> = blocks()
            .map(|block| {
                (
                    json(block, "code"),
                    field(block, "http_status").and_then(|status| status.parse().ok()),
                    json(block, "interfaces"),
                )
            })
            .collect();
        assert_eq!(rows.len(), TEXT.matches("[[codes]]").count());
        rows
    }

    /// The `key = value` lines of each table of `block` headed `header`.
    fn tables(block: &str, header: &str) -> Vec<Vec<(String, Value)>> {
        block
            .split("\n[")
            .filter_map(|table| {
                let (first, body) = table.split_once('\n')?;
                (format!("[{first}") == header).then(|| {
                    body.lines()
                        .filter_map(|line| line.split_once(" = "))
                        .map(|(key, value)| (key.into(), serde_json::from_str(value).unwrap()))
                        .collect()
                })
            })
            .collect()
    }

    /// Whether `details` has every required key and no key the shape does not
    /// name, with integers and listed values where the shape says so.
    fn fits(shape: &[(String, Value)], details: &Map<String, Value>) -> bool {
        let list = |name: &str| -> Vec<&str> {
            shape
                .iter()
                .filter(|(key, _)| key == name)
                .filter_map(|(_, value)| value.as_array())
                .flatten()
                .filter_map(Value::as_str)
                .collect()
        };
        let (required, integers) = (list("required"), list("integer_fields"));
        required.iter().all(|key| details.contains_key(*key))
            && details.iter().all(|(key, value)| {
                if integers.contains(&key.as_str()) && !(value.is_i64() || value.is_u64()) {
                    return false;
                }
                let allowed = list(key);
                if allowed.is_empty() {
                    return required.contains(&key.as_str());
                }
                value.as_str().is_some_and(|value| {
                    // "a.<...>" stands for any non-empty name after "a.".
                    allowed.iter().any(|name| match name.split_once('<') {
                        Some((prefix, _)) => {
                            value.len() > prefix.len() && value.starts_with(prefix)
                        }
                        None => value == *name,
                    })
                })
            })
    }

    /// What is wrong with `details` for `code`, if anything.
    pub fn details_problem(code: &str, details: Option<&Map<String, Value>>) -> Option<String> {
        let block = blocks()
            .find(|block| json::<String>(block, "code") == code)
            .unwrap_or_else(|| panic!("{code} is not registered"));
        let top = tables(block, "[codes.details]").pop();
        let ok = match (top, details) {
            (None, details) => details.is_none(),
            (Some(top), None) => top
                .iter()
                .any(|(key, value)| key == "optional" && *value == true),
            (Some(top), Some(details)) => {
                let shapes = tables(block, "[[codes.details.shapes]]");
                if shapes.is_empty() {
                    fits(&top, details)
                } else {
                    shapes.iter().any(|shape| fits(shape, details))
                }
            }
        };
        (!ok).then(|| format!("{code}: details {details:?} differ from the register"))
    }

    /// For a family's own tests: the details of a refusal agree with the register.
    pub fn assert_details(error: &CommandError) {
        let CommandError::Refusal { code, details } = error else {
            panic!("not a refusal: {error:?}");
        };
        assert_eq!(details_problem(code, details.as_ref()), None);
    }
}
