//! Memory bank administration (`memory.bank.create`, `memory.bank.configure`,
//! `memory.bank.archive`; plan2:AM-16, plan2:D-36, plan2:D-84, plan2:D-121,
//! plan2:A1-14).
use super::*;
use evo_storage::memory::banks::{ArchiveBankRequest, ConfigureBankRequest, CreateBankRequest};
use evo_storage::memory::error::MemoryError;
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

fn map_memory_error(error: MemoryError) -> CommandError {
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

pub(super) async fn run(
    ctx: &Context,
    store: &Store,
    config: &CommandConfig,
    operation: &str,
    payload: Value,
) -> std::result::Result<Value, CommandError> {
    let command = parse_command(operation, payload)?;
    let started = Instant::now();
    let mut session = tokio::time::timeout(WRITE_DEADLINE, store.session())
        .await
        .map_err(|_| CommandError::refusal("write_deadline_exceeded"))??;
    let remaining = WRITE_DEADLINE
        .checked_sub(started.elapsed())
        .filter(|duration| !duration.is_zero())
        .ok_or_else(|| CommandError::refusal("write_deadline_exceeded"))?;
    let outcome = tokio::time::timeout(
        remaining,
        apply_command(&mut session, ctx, config, &command),
    )
    .await
    .map_err(|_| CommandError::refusal("write_deadline_exceeded"))?;
    match outcome {
        Ok((serialized, replayed)) => {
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
        Err(error) => {
            drop(session);
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dispatch::command::register;
    use evo_storage::memory::error::MemoryRefusal;
    use serde_json::json;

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
}
