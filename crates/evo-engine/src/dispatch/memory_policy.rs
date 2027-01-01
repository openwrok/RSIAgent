//! `memory.policy.enable` and `memory.policy.disable` (plan2:AM-51,
//! plan2:D-85, plan2:D-93, plan2:D-121, plan2:A2-24, plan2:A2-31).
//!
//! Both run in one write transaction: strict parsing, then the replay of the
//! same request key, then whatever depends on stored state or the approval
//! list. A refusal writes nothing; a success writes one enablement record, one
//! idempotency row and one audit row.
use super::memory_bank::{execute_within_deadline, map_memory_error};
use super::*;
use crate::host_certification::ApprovalPresence;
use evo_core::memory_policy::{
    DEFAULT_MEMORY_POLICY_SHA256, MemoryPolicyApproval, MemoryPolicyV1, compiled_approvals,
    is_sha256,
};
use evo_core::{identifier, text, validate_host_class};
use evo_storage::memory::policy::{
    BenefitEvidence, NewPolicyEnablement, PolicyAction, PolicyApprovalPresence, PolicyEnablement,
};
use serde::Serialize;
use serde_json::{Map, Value, json};

pub(super) const OPERATIONS: [&str; 2] = ["memory.policy.enable", "memory.policy.disable"];

#[derive(Debug, Serialize)]
struct Pointer {
    text: String,
    host_class: String,
    ingress: String,
}

#[derive(Debug, Serialize)]
enum Form {
    Report(String),
    Unverified,
}

#[derive(Debug, Serialize)]
enum Command {
    Enable {
        pointer: Pointer,
        expected_policy_digest: String,
        form: Form,
        unverified_host_class: bool,
    },
    Disable {
        pointer: Pointer,
        reason: String,
    },
}

fn invalid_input() -> CommandError {
    CommandError::refusal("invalid_input")
}

fn string<'a>(
    map: &'a Map<String, Value>,
    key: &str,
) -> std::result::Result<&'a str, CommandError> {
    map.get(key)
        .and_then(Value::as_str)
        .ok_or_else(invalid_input)
}

fn digest(map: &Map<String, Value>, key: &str) -> std::result::Result<String, CommandError> {
    let value = string(map, key)?;
    is_sha256(value)
        .then(|| value.to_owned())
        .ok_or_else(invalid_input)
}

/// A switch that only accepts `true`.
fn switch(map: &Map<String, Value>, key: &str) -> std::result::Result<bool, CommandError> {
    match map.get(key) {
        None => Ok(false),
        Some(Value::Bool(true)) => Ok(true),
        Some(_) => Err(invalid_input()),
    }
}

/// `<base>:<host_class>:<ingress>`, split at the last two colons.
fn pointer(map: &Map<String, Value>) -> std::result::Result<Pointer, CommandError> {
    let value = string(map, "pointer")?;
    let mut parts = value.rsplitn(3, ':');
    let (Some(ingress), Some(host_class), Some(base)) = (parts.next(), parts.next(), parts.next())
    else {
        return Err(invalid_input());
    };
    if identifier(base).is_err()
        || validate_host_class(host_class).is_err()
        || !matches!(ingress, "http" | "mcp_bridge")
    {
        return Err(invalid_input());
    }
    Ok(Pointer {
        text: value.to_owned(),
        host_class: host_class.to_owned(),
        ingress: ingress.to_owned(),
    })
}

fn parse(operation: &str, payload: &Value) -> std::result::Result<(String, Command), CommandError> {
    let map = payload.as_object().ok_or_else(invalid_input)?;
    let allowed: &[&str] = match operation {
        "memory.policy.enable" => &[
            "request_key",
            "pointer",
            "expected_policy_digest",
            "report_sha256",
            "unverified_benefit",
            "unverified_host_class",
        ],
        "memory.policy.disable" => &["request_key", "pointer", "reason"],
        _ => return Err(Error::Internal.into()),
    };
    if map.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err(invalid_input());
    }
    let request_key = string(map, "request_key")?;
    identifier(request_key).map_err(|_| invalid_input())?;
    // Kept for the disable records `rsia restore-scrub` appends itself.
    if request_key.starts_with("restore-scrub:") {
        return Err(invalid_input());
    }
    let command = if operation == "memory.policy.enable" {
        let unverified_benefit = switch(map, "unverified_benefit")?;
        let form = match (map.contains_key("report_sha256"), unverified_benefit) {
            (true, false) => Form::Report(digest(map, "report_sha256")?),
            (false, true) => Form::Unverified,
            _ => return Err(invalid_input()),
        };
        Command::Enable {
            pointer: pointer(map)?,
            expected_policy_digest: digest(map, "expected_policy_digest")?,
            form,
            unverified_host_class: switch(map, "unverified_host_class")?,
        }
    } else {
        let reason = string(map, "reason")?;
        text(reason, "reason", 512).map_err(|_| invalid_input())?;
        Command::Disable {
            pointer: pointer(map)?,
            reason: reason.to_owned(),
        }
    };
    Ok((request_key.to_owned(), command))
}

/// The record a command asks for, judged against the approval list and the
/// stored state.
async fn decide(
    session: &mut Session,
    ctx: &Context,
    approvals: &[MemoryPolicyApproval],
    approval_presence: PolicyApprovalPresence,
    request_key: &str,
    command: &Command,
) -> std::result::Result<NewPolicyEnablement, CommandError> {
    let request_key = request_key.to_owned();
    match command {
        Command::Enable {
            pointer,
            expected_policy_digest,
            form,
            unverified_host_class,
        } => {
            let (policy, report_sha256, benefit_evidence) = match form {
                Form::Report(report) => {
                    let matching: Vec<_> = approvals
                        .iter()
                        .filter(|entry| {
                            entry.policy_digest == *expected_policy_digest
                                && entry.report_sha256 == *report
                        })
                        .collect();
                    let Some(first) = matching.first() else {
                        return Err(CommandError::refusal("policy_report_mismatch"));
                    };
                    let approved_host = matching.iter().any(|entry| {
                        entry.host_class == pointer.host_class && entry.ingress == pointer.ingress
                    });
                    if !approved_host && !unverified_host_class {
                        return Err(CommandError::refusal("unverified_host_class"));
                    }
                    (
                        first.policy.clone(),
                        Some(report.clone()),
                        BenefitEvidence::Report,
                    )
                }
                // No entry to compare with, so the host class is not checked.
                Form::Unverified => {
                    if expected_policy_digest != DEFAULT_MEMORY_POLICY_SHA256 {
                        return Err(CommandError::refusal("policy_not_shipped_default"));
                    }
                    (
                        MemoryPolicyV1::shipped_default(),
                        None,
                        BenefitEvidence::None,
                    )
                }
            };
            Ok(NewPolicyEnablement {
                pointer: pointer.text.clone(),
                request_key,
                action: PolicyAction::Enable,
                policy,
                report_sha256,
                benefit_evidence,
                unverified_host_class: *unverified_host_class,
                approval_presence,
            })
        }
        Command::Disable { pointer, .. } => {
            let held = session
                .latest_memory_policy_enablement(ctx, &pointer.text)
                .await?;
            let Some(held) = held.filter(|held| held.action == PolicyAction::Enable) else {
                return Err(CommandError::refusal("policy_not_enabled"));
            };
            // The record says which enablement it ends.
            let PolicyEnablement {
                policy,
                report_sha256,
                benefit_evidence,
                unverified_host_class,
                ..
            } = held;
            Ok(NewPolicyEnablement {
                pointer: pointer.text.clone(),
                request_key,
                action: PolicyAction::Disable,
                policy,
                report_sha256,
                benefit_evidence,
                unverified_host_class,
                approval_presence,
            })
        }
    }
}

/// The command under a given approval list. Only [`run`] and the tests of this
/// module call it, so a built program always judges by the compiled list.
async fn run_with(
    ctx: &Context,
    store: &Store,
    approvals: &[MemoryPolicyApproval],
    approval_presence: ApprovalPresence,
    operation: &str,
    payload: Value,
) -> std::result::Result<Value, CommandError> {
    let (request_key, command) = parse(operation, &payload)?;
    let approval_presence = match approval_presence {
        ApprovalPresence::Enforced => PolicyApprovalPresence::Enforced,
        ApprovalPresence::Unenforced => PolicyApprovalPresence::Unenforced,
    };
    execute_within_deadline(
        || store.write_session(),
        |mut session| async move {
            if let Some(mut first) = session
                .cached::<Value, _>(ctx, operation, &request_key, &command)
                .await?
            {
                first["replayed"] = json!(true);
                return Ok((session, first, true));
            }
            let new = decide(
                &mut session,
                ctx,
                approvals,
                approval_presence,
                &request_key,
                &command,
            )
            .await?;
            let record = session
                .append_memory_policy_enablement(ctx, new)
                .await
                .map_err(map_memory_error)?;
            let response = json!({"id": record.id, "seq": record.seq, "replayed": false});
            session
                .cache(
                    ctx,
                    operation,
                    &request_key,
                    &command,
                    &record.id,
                    &response,
                )
                .await?;
            session.audit(ctx, operation, &record.id).await?;
            Ok((session, response, false))
        },
    )
    .await
}

/// Only enabling reads the approval list, so a list that cannot be read never
/// stands in the way of a disable.
fn approvals_for<E>(
    operation: &str,
    load: impl FnOnce() -> std::result::Result<Vec<MemoryPolicyApproval>, E>,
) -> Result<Vec<MemoryPolicyApproval>> {
    if operation == "memory.policy.disable" {
        return Ok(Vec::new());
    }
    load().map_err(|_| Error::Internal)
}

pub(super) async fn run(
    ctx: &Context,
    store: &Store,
    _config: &CommandConfig,
    operation: &str,
    payload: Value,
    approval_presence: ApprovalPresence,
) -> std::result::Result<Value, CommandError> {
    let approvals = approvals_for(operation, compiled_approvals)?;
    run_with(
        ctx,
        store,
        &approvals,
        approval_presence,
        operation,
        payload,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dispatch::command::register;
    use evo_storage::sqlx::{self, Connection, SqliteConnection};
    use std::path::PathBuf;

    const ENABLE: &str = "memory.policy.enable";

    struct Fixture {
        _dir: tempfile::TempDir,
        path: PathBuf,
        store: Store,
        admin: Context,
    }

    async fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.sqlite3");
        let store = Store::open(&path).await.unwrap();
        let admin = Context::new("ns", "admin", Role::Admin).unwrap();
        Fixture {
            _dir: dir,
            path,
            store,
            admin,
        }
    }

    /// A released policy that differs from the shipped default, approved for
    /// one host class and ingress.
    fn approved() -> MemoryPolicyApproval {
        let mut policy = MemoryPolicyV1::shipped_default();
        policy.max_delivered = 3;
        MemoryPolicyApproval {
            policy_digest: policy.digest().unwrap(),
            policy,
            report_sha256: "a".repeat(64),
            host_class: "claude-code".into(),
            ingress: "http".into(),
        }
    }

    fn request(key: &str, pointer: &str) -> Value {
        json!({
            "request_key": key,
            "pointer": pointer,
            "expected_policy_digest": approved().policy_digest,
            "report_sha256": "a".repeat(64),
        })
    }

    impl Fixture {
        async fn enable(
            &self,
            approvals: &[MemoryPolicyApproval],
            payload: Value,
        ) -> std::result::Result<Value, &'static str> {
            run_with(
                &self.admin,
                &self.store,
                approvals,
                ApprovalPresence::Unenforced,
                ENABLE,
                payload,
            )
            .await
            .map_err(|error| {
                register::assert_details(&error);
                command_refusal(ENABLE, error).unwrap().code
            })
        }

        async fn rows(&self) -> i64 {
            let mut conn = SqliteConnection::connect(&format!("sqlite://{}", self.path.display()))
                .await
                .unwrap();
            sqlx::query_scalar(
                "SELECT (SELECT COUNT(*) FROM objects) + (SELECT COUNT(*) FROM idempotency) \
                 + (SELECT COUNT(*) FROM audit)",
            )
            .fetch_one(&mut conn)
            .await
            .unwrap()
        }

        async fn in_force(&self, pointer: &str) -> PolicyEnablement {
            let mut session = self.store.session().await.unwrap();
            session
                .latest_memory_policy_enablement(&self.admin, pointer)
                .await
                .unwrap()
                .unwrap()
        }
    }

    #[tokio::test]
    async fn an_approved_policy_is_enabled_only_when_both_digests_match_one_entry() {
        let f = fixture().await;
        let pointer = "base:claude-code:http";
        let mut second = approved();
        second.report_sha256 = "b".repeat(64);
        second.policy.max_delivered = 2;
        second.policy_digest = second.policy.digest().unwrap();
        let list = [approved(), second.clone()];
        let before = f.rows().await;
        for (approvals, payload) in [
            (&[][..], request("e1", pointer)),
            (&list[..], {
                let mut payload = request("e1", pointer);
                payload["report_sha256"] = json!("c".repeat(64));
                payload
            }),
            // Each digest is listed, but in different entries.
            (&list[..], {
                let mut payload = request("e1", pointer);
                payload["report_sha256"] = json!(second.report_sha256);
                payload
            }),
        ] {
            assert_eq!(
                f.enable(approvals, payload).await,
                Err("policy_report_mismatch")
            );
        }
        assert_eq!(f.rows().await, before);

        f.enable(&list, request("e1", pointer)).await.unwrap();
        let record = f.in_force(pointer).await;
        assert_eq!(record.policy, approved().policy);
        assert_eq!(record.benefit_evidence, BenefitEvidence::Report);
        assert_eq!(record.report_sha256, Some("a".repeat(64)));
        assert!(!record.unverified_host_class);

        // A replay answers the first result even after the entry is gone.
        let replayed = f.enable(&[], request("e1", pointer)).await.unwrap();
        assert_eq!(replayed["replayed"], true);
    }

    #[tokio::test]
    async fn another_host_class_or_ingress_needs_the_mark() {
        let f = fixture().await;
        let list = [approved()];
        let before = f.rows().await;
        for pointer in ["base:codex:http", "base:claude-code:mcp_bridge"] {
            assert_eq!(
                f.enable(&list, request("e1", pointer)).await,
                Err("unverified_host_class")
            );
        }
        assert_eq!(f.rows().await, before);
        for (key, pointer) in [
            ("e1", "base:codex:http"),
            ("e2", "base:claude-code:mcp_bridge"),
        ] {
            let mut payload = request(key, pointer);
            payload["unverified_host_class"] = json!(true);
            f.enable(&list, payload).await.unwrap();
            assert!(f.in_force(pointer).await.unverified_host_class);
        }
    }

    #[tokio::test]
    async fn a_later_evidence_enable_supersedes_the_unverified_one_and_keeps_it() {
        let f = fixture().await;
        let pointer = "base:claude-code:http";
        let mut default = approved();
        default.policy = MemoryPolicyV1::shipped_default();
        default.policy_digest = DEFAULT_MEMORY_POLICY_SHA256.into();
        let unverified = json!({
            "request_key": "e1",
            "pointer": pointer,
            "expected_policy_digest": DEFAULT_MEMORY_POLICY_SHA256,
            "unverified_benefit": true,
        });
        let first = f.enable(&[], unverified).await.unwrap();
        let mut payload = request("e2", pointer);
        payload["expected_policy_digest"] = json!(DEFAULT_MEMORY_POLICY_SHA256);
        let second = f.enable(&[default], payload).await.unwrap();
        assert_eq!(second["seq"], 2);
        assert_eq!(
            f.in_force(pointer).await.benefit_evidence,
            BenefitEvidence::Report
        );
        let mut session = f.store.session().await.unwrap();
        let kept: Option<PolicyEnablement> = session
            .get(&f.admin, "artifact", first["id"].as_str().unwrap())
            .await
            .unwrap();
        assert_eq!(kept.unwrap().benefit_evidence, BenefitEvidence::None);
    }

    #[test]
    fn an_unreadable_approval_list_stops_an_enable_but_not_a_disable() {
        assert!(matches!(
            approvals_for(ENABLE, || Err(())),
            Err(Error::Internal)
        ));
        assert_eq!(
            approvals_for("memory.policy.disable", || Err(())).unwrap(),
            Vec::new()
        );
    }

    #[tokio::test]
    async fn an_unreadable_record_is_not_taken_for_none() {
        let f = fixture().await;
        let mut session = f.store.session().await.unwrap();
        let broken = json!({"schema_version": "rsia.memory_policy_enablement.v1"});
        session
            .put(&f.admin, "artifact", "mpe-broken", "admin", &broken)
            .await
            .unwrap();
        session.commit().await.unwrap();
        let before = f.rows().await;
        let mut payload = request("e1", "base:claude-code:http");
        payload["expected_policy_digest"] = json!(approved().policy_digest);
        let error = run_with(
            &f.admin,
            &f.store,
            &[approved()],
            ApprovalPresence::Unenforced,
            ENABLE,
            payload,
        )
        .await
        .unwrap_err();
        assert!(matches!(error, CommandError::Engine(Error::Conflict(_))));
        assert_eq!(f.rows().await, before);
    }
}
