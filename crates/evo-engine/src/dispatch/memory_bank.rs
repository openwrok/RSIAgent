//! Memory bank administration (`memory.bank.create`, `memory.bank.configure`,
//! `memory.bank.archive`; plan2:AM-16, plan2:D-36, plan2:D-84, plan2:D-121,
//! plan2:A1-14).
use super::*;
use evo_storage::memory::banks::{ArchiveBankRequest, ConfigureBankRequest, CreateBankRequest};
use evo_storage::memory::error::MemoryError;
use std::future::Future;
use std::time::{Duration, Instant};

pub(super) const OPERATIONS: [&str; 3] = [
    "memory.bank.create",
    "memory.bank.configure",
    "memory.bank.archive",
];

/// Total write-phase deadline for synchronous memory commands (plan2:D-121).
const WRITE_DEADLINE: Duration = Duration::from_millis(1_000);

fn bounded(value: &str) -> bool {
    !value.is_empty() && value.chars().count() <= 128 && !value.contains('\0')
}

pub(super) fn map_memory_error(error: MemoryError) -> CommandError {
    match error {
        MemoryError::Refused(refusal) => {
            let details = match refusal.details {
                None => None,
                Some(Value::Object(map)) => Some(map),
                Some(_) => return CommandError::Engine(Error::Internal),
            };
            CommandError::Refusal {
                code: refusal.code,
                details,
            }
        }
        MemoryError::Store(error) => CommandError::Engine(error),
    }
}

enum BankCommand {
    Create(CreateBankRequest),
    Configure(ConfigureBankRequest),
    Archive(ArchiveBankRequest),
}

fn parse_command(
    operation: &str,
    payload: Value,
) -> std::result::Result<BankCommand, CommandError> {
    match operation {
        "memory.bank.create" => {
            let request: CreateBankRequest = serde_json::from_value(payload)
                .map_err(|_| CommandError::refusal("invalid_input"))?;
            if identifier(&request.request_key).is_err()
                || !bounded(&request.repo_id)
                || !bounded(&request.bank_label)
            {
                return Err(CommandError::refusal("invalid_input"));
            }
            Ok(BankCommand::Create(request))
        }
        "memory.bank.configure" => {
            let request: ConfigureBankRequest = serde_json::from_value(payload)
                .map_err(|_| CommandError::refusal("invalid_input"))?;
            if identifier(&request.request_key).is_err() || !bounded(&request.bank_id) {
                return Err(CommandError::refusal("invalid_input"));
            }
            Ok(BankCommand::Configure(request))
        }
        "memory.bank.archive" => {
            let request: ArchiveBankRequest = serde_json::from_value(payload)
                .map_err(|_| CommandError::refusal("invalid_input"))?;
            if identifier(&request.request_key).is_err() || !bounded(&request.bank_id) {
                return Err(CommandError::refusal("invalid_input"));
            }
            Ok(BankCommand::Archive(request))
        }
        _ => Err(Error::Internal.into()),
    }
}

async fn apply_command(
    session: &mut Session,
    ctx: &Context,
    config: &CommandConfig,
    command: &BankCommand,
) -> std::result::Result<(Value, bool), CommandError> {
    match command {
        BankCommand::Create(request) => {
            let response = session
                .create_memory_bank(ctx, config.instance_kind, request)
                .await
                .map_err(map_memory_error)?;
            let serialized = serde_json::to_value(&response)
                .map_err(|_| CommandError::Engine(Error::Internal))?;
            Ok((serialized, response.replayed))
        }
        BankCommand::Configure(request) => {
            let response = session
                .configure_memory_bank(ctx, request)
                .await
                .map_err(map_memory_error)?;
            let serialized = serde_json::to_value(&response)
                .map_err(|_| CommandError::Engine(Error::Internal))?;
            Ok((serialized, response.replayed))
        }
        BankCommand::Archive(request) => {
            let response = session
                .archive_memory_bank(ctx, request)
                .await
                .map_err(map_memory_error)?;
            let serialized = serde_json::to_value(&response)
                .map_err(|_| CommandError::Engine(Error::Internal))?;
            Ok((serialized, response.replayed))
        }
    }
}

pub(super) async fn execute_within_deadline<A, AFut, E, EFut>(
    acquire: A,
    execute: E,
) -> std::result::Result<Value, CommandError>
where
    A: FnOnce() -> AFut,
    AFut: Future<Output = Result<Session>>,
    E: FnOnce(Session) -> EFut,
    EFut: Future<Output = std::result::Result<(Session, Value, bool), CommandError>>,
{
    let started = Instant::now();
    let session = tokio::time::timeout(WRITE_DEADLINE, acquire())
        .await
        .map_err(|_| CommandError::refusal("write_deadline_exceeded"))??;
    let remaining = WRITE_DEADLINE
        .checked_sub(started.elapsed())
        .filter(|duration| !duration.is_zero())
        .ok_or_else(|| CommandError::refusal("write_deadline_exceeded"))?;
    let outcome = tokio::time::timeout(remaining, execute(session))
        .await
        .map_err(|_| CommandError::refusal("write_deadline_exceeded"))?;
    match outcome {
        Ok((session, serialized, replayed)) => {
            if !replayed {
                if started.elapsed() >= WRITE_DEADLINE {
                    drop(session);
                    return Err(CommandError::refusal("write_deadline_exceeded"));
                }
                session.commit().await?;
            } else {
                drop(session);
            }
            Ok(serialized)
        }
        Err(error) => Err(error),
    }
}

pub(super) async fn run(
    ctx: &Context,
    store: &Store,
    config: &CommandConfig,
    operation: &str,
    payload: Value,
) -> std::result::Result<Value, CommandError> {
    let command = parse_command(operation, payload)?;
    execute_within_deadline(
        || store.session(),
        |mut session| async move {
            let (serialized, replayed) = apply_command(&mut session, ctx, config, &command).await?;
            Ok((session, serialized, replayed))
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dispatch::command::register;
    use evo_storage::memory::banks::InstanceKind;
    use evo_storage::memory::error::MemoryRefusal;
    use evo_storage::sqlx::{self, Connection, SqliteConnection};
    use serde_json::json;
    use std::path::{Path, PathBuf};

    async fn test_fixture() -> (tempfile::TempDir, PathBuf, Store, Context, CommandConfig) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("memory-bank-deadline.sqlite3");
        let store = Store::open(&path).await.unwrap();
        let admin = Context::new("ns-deadline", "admin", Role::Admin).unwrap();
        let config = CommandConfig {
            single_identity: true,
            instance_kind: InstanceKind::PersistentDev,
        };
        (dir, path, store, admin, config)
    }

    async fn bank_and_audit_counts(path: &Path) -> (i64, i64) {
        let mut conn = SqliteConnection::connect(&format!("sqlite://{}", path.display()))
            .await
            .unwrap();
        let banks: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM memory_banks")
            .fetch_one(&mut conn)
            .await
            .unwrap();
        let audits: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit")
            .fetch_one(&mut conn)
            .await
            .unwrap();
        (banks, audits)
    }

    fn create_payload(request_key: &str, label: &str) -> Value {
        json!({
            "request_key": request_key,
            "repo_id": "repo-deadline",
            "bank_label": label,
            "data_use": "development",
        })
    }

    fn assert_deadline_refusal(operation: &str, error: CommandError) {
        let refusal = command_refusal(operation, error).expect("registered refusal");
        assert_eq!(refusal.status, 503);
        assert_eq!(refusal.code, "write_deadline_exceeded");
        assert!(refusal.details.is_none());
    }

    async fn assert_store_healthy_after_timeout(
        path: &Path,
        store: &Store,
        admin: &Context,
        config: &CommandConfig,
        request_key: &str,
        label: &str,
    ) {
        let created = run(
            admin,
            store,
            config,
            "memory.bank.create",
            create_payload(request_key, label),
        )
        .await
        .expect("store must remain writable after a timed-out command");
        assert_eq!(created["replayed"], json!(false));
        let bank_id = created["bank_id"].as_str().unwrap().to_owned();

        let configured = run(
            admin,
            store,
            config,
            "memory.bank.configure",
            json!({
                "request_key": format!("{request_key}-cfg"),
                "bank_id": bank_id,
                "allow_host_scope_promotion": true,
            }),
        )
        .await
        .expect("subsequent configure must succeed on the same store");
        assert_eq!(configured["replayed"], json!(false));

        let mut session = store.session().await.unwrap();
        let bank = session.memory_bank(admin, &bank_id).await.unwrap();
        assert_eq!(bank.bank_label, label);
        assert!(bank.allow_host_scope_promotion);
        drop(session);

        assert_eq!(bank_and_audit_counts(path).await, (1, 2));
    }

    #[test]
    fn memory_bank_refusal_details_agree_with_the_register() {
        let cases = [
            CommandError::refusal("invalid_input"),
            CommandError::refusal("write_deadline_exceeded"),
            map_memory_error(MemoryError::Refused(MemoryRefusal {
                code: "data_use_instance_mismatch",
                details: None,
            })),
            map_memory_error(MemoryError::Refused(MemoryRefusal {
                code: "bank_exists",
                details: None,
            })),
            map_memory_error(MemoryError::Refused(MemoryRefusal {
                code: "bank_archived",
                details: None,
            })),
            map_memory_error(MemoryError::Refused(MemoryRefusal {
                code: "memory_capacity_exceeded",
                details: Some(json!({
                    "limit_name": "bank_count",
                    "used": 100,
                    "limit": 100,
                    "delta": 1,
                })),
            })),
        ];
        for error in &cases {
            register::assert_details(error);
        }
    }

    #[test]
    fn write_deadline_constant_is_exactly_one_thousand_milliseconds() {
        assert_eq!(WRITE_DEADLINE, Duration::from_millis(1_000));
    }

    #[tokio::test]
    async fn acquire_phase_honors_exact_one_thousand_millisecond_budget() {
        let (_dir, path, store, admin, config) = test_fixture().await;

        // Holding the write session for 250 ms fits well inside the 1,000 ms budget (fails if lowered to 100 ms).
        let held = store.session().await.unwrap();
        let release = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(250)).await;
            drop(held);
        });
        let ok = run(
            &admin,
            &store,
            &config,
            "memory.bank.create",
            create_payload("k-under-budget", "under"),
        )
        .await
        .expect("250 ms acquire must succeed under the 1,000 ms deadline");
        release.await.unwrap();
        assert_eq!(ok["replayed"], json!(false));
        assert_eq!(bank_and_audit_counts(&path).await, (1, 1));

        // Holding the write session for 1,500 ms exceeds 1,000 ms (fails if raised to 1,900 ms).
        let held = store.session().await.unwrap();
        let release = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(1_500)).await;
            drop(held);
        });
        let started = Instant::now();
        let err = run(
            &admin,
            &store,
            &config,
            "memory.bank.create",
            create_payload("k-over-budget", "over"),
        )
        .await
        .unwrap_err();
        let elapsed = started.elapsed();
        release.await.unwrap();
        assert_deadline_refusal("memory.bank.create", err);
        assert!(
            elapsed >= Duration::from_millis(950),
            "acquire timeout fired too early: {elapsed:?}"
        );
        assert_eq!(bank_and_audit_counts(&path).await, (1, 1));
    }

    #[tokio::test]
    async fn acquire_and_execute_share_one_budget_and_keep_store_healthy() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let (_dir, path, store, admin, config) = test_fixture().await;
        let command =
            parse_command("memory.bank.create", create_payload("k-shared", "shared")).unwrap();

        // 600 ms acquire leaves ~400 ms for execute, so an 850 ms execute sleep must be cancelled
        // before it finishes (each phase alone is < 1,000 ms, so two separate budgets would let
        // execute finish and set `execute_finished = true`).
        let execute_finished = Arc::new(AtomicBool::new(false));
        let execute_finished_inner = execute_finished.clone();
        let started = Instant::now();
        let err = execute_within_deadline(
            || async {
                tokio::time::sleep(Duration::from_millis(600)).await;
                store.session().await
            },
            |mut session| {
                let admin = admin.clone();
                let command = &command;
                async move {
                    let (serialized, replayed) =
                        apply_command(&mut session, &admin, &config, command).await?;
                    tokio::time::sleep(Duration::from_millis(850)).await;
                    execute_finished_inner.store(true, Ordering::SeqCst);
                    Ok((session, serialized, replayed))
                }
            },
        )
        .await
        .unwrap_err();
        let elapsed = started.elapsed();
        assert_deadline_refusal("memory.bank.create", err);
        assert!(
            !execute_finished.load(Ordering::SeqCst),
            "execute phase must be interrupted by remaining shared budget, not a fresh 1,000 ms budget"
        );
        assert!(
            elapsed >= Duration::from_millis(950),
            "shared budget timeout fired too early: {elapsed:?}"
        );
        assert_eq!(bank_and_audit_counts(&path).await, (0, 0));

        // After the interrupted execution transaction is dropped, the same store reads and writes cleanly.
        assert_store_healthy_after_timeout(&path, &store, &admin, &config, "k-shared", "shared")
            .await;

        // 150 ms acquire + 150 ms execute = 300 ms < 1,000 ms shared budget succeeds and commits.
        let ok_cmd = parse_command(
            "memory.bank.create",
            create_payload("k-shared-ok", "ok-label"),
        )
        .unwrap();
        let ok = execute_within_deadline(
            || async {
                tokio::time::sleep(Duration::from_millis(150)).await;
                store.session().await
            },
            |mut session| {
                let admin = admin.clone();
                let ok_cmd = &ok_cmd;
                async move {
                    let (serialized, replayed) =
                        apply_command(&mut session, &admin, &config, ok_cmd).await?;
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    Ok((session, serialized, replayed))
                }
            },
        )
        .await
        .expect("150 ms + 150 ms must fit inside the 1,000 ms shared budget");
        assert_eq!(ok["replayed"], json!(false));
        assert_eq!(bank_and_audit_counts(&path).await, (2, 3));
    }

    #[tokio::test]
    async fn execution_phase_timeout_interrupts_stalled_write_and_leaves_store_healthy() {
        let (_dir, path, store, admin, config) = test_fixture().await;
        let command =
            parse_command("memory.bank.create", create_payload("k-stall", "stalled")).unwrap();

        let started = Instant::now();
        let err = tokio::time::timeout(
            Duration::from_millis(5_000),
            execute_within_deadline(
                || store.session(),
                |mut session| {
                    let admin = admin.clone();
                    let command = &command;
                    async move {
                        let _ = apply_command(&mut session, &admin, &config, command).await?;
                        std::future::pending::<()>().await;
                        unreachable!()
                    }
                },
            ),
        )
        .await
        .expect("execution-phase timeout must interrupt stalled command at 1,000 ms")
        .unwrap_err();
        let elapsed = started.elapsed();
        assert_deadline_refusal("memory.bank.create", err);
        assert!(
            elapsed >= Duration::from_millis(950),
            "execution timeout fired too early: {elapsed:?}"
        );
        assert_eq!(bank_and_audit_counts(&path).await, (0, 0));

        // Same store must remain healthy with no lingering transaction after execution timeout.
        assert_store_healthy_after_timeout(&path, &store, &admin, &config, "k-stall", "stalled")
            .await;
    }

    #[tokio::test]
    async fn pre_commit_recheck_refuses_without_committing_when_budget_elapsed() {
        let (_dir, path, store, admin, config) = test_fixture().await;
        let command =
            parse_command("memory.bank.create", create_payload("k-precommit", "pre")).unwrap();

        // A synchronous delay right before returning `Ok` completes inside the inner future's poll
        // without yielding back to `tokio::time::timeout`, so only the pre-commit recheck stops commit.
        let err = execute_within_deadline(
            || store.session(),
            |mut session| {
                let admin = admin.clone();
                let command = &command;
                async move {
                    let (serialized, replayed) =
                        apply_command(&mut session, &admin, &config, command).await?;
                    std::thread::sleep(WRITE_DEADLINE + Duration::from_millis(50));
                    Ok((session, serialized, replayed))
                }
            },
        )
        .await
        .unwrap_err();
        assert_deadline_refusal("memory.bank.create", err);
        assert_eq!(bank_and_audit_counts(&path).await, (0, 0));

        // Same store remains usable after the pre-commit rollback.
        assert_store_healthy_after_timeout(&path, &store, &admin, &config, "k-precommit", "pre")
            .await;
    }
}
