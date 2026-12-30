//! Finite trusted host/grader entry point. A deterministic probe remains a
//! ProgramFixture. All formal-plane operations execute as pure Unix-socket
//! clients against `PrincipalAuthorityService::serve_owned` (plan2:AM-43,
//! plan2:LC-05); this binary never calls `mount_gate` or `Store::open` directly.
use evo_core::{Error, Result};
use evo_engine::formal_authority::{
    CaptureCostResponse, CommitExecutionOutcome, CommitGradeResponse, FormalOperatorCommand,
    FormalOperatorRefusal, FormalStateConflictState, HostMeterFailureKind,
    MAX_COMMIT_EXECUTION_REQUEST_FRAME_BYTES, MAX_DEFAULT_REQUEST_FRAME_BYTES,
    MAX_RESPONSE_FRAME_BYTES, PrepareExecutionResponse, PrepareGradeResponse, RecordCostResponse,
    RegisteredExternalProviderV3, build_registered_chat_http_request_v3, fetch_host_meter_response,
    format_call_uncertain_reconciliation_line, format_host_meter_failure_stderr_line,
    observe_current_formal_client_self, project_formal_chat_v1,
    read_registered_provider_credential_v3, validate_submitted_provider_response_bytes,
};
#[cfg(test)]
use evo_engine::formal_authority::{
    HOST_METER_MAX_BODY_BYTES, HostMeterClientError, validate_host_meter_response_bytes,
};
use evo_engine::streaming_evaluator::ExecutionSide;
use serde::Deserialize;
use std::io::Read;
use std::time::{Duration, Instant};

const AUTHORITY_CONNECT_MAX_ATTEMPTS: usize = 2;
const AUTHORITY_CONNECT_BACKOFF: Duration = Duration::from_millis(50);
const PROVIDER_PRE_WRITE_MAX_RETRIES: usize = 5;
const PROVIDER_PRE_WRITE_BACKOFF: Duration = Duration::from_millis(25);
const PROVIDER_MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Command {
    Fixture {
        input: String,
    },
    /// Run as the registered authority OS user in its private registered workspace.
    /// The finite socket ingress authenticates Admin/Evaluator/Host/Worker peers.
    Authority {
        database: String,
        host: Box<evo_engine::formal_authority::LoadedRegisteredFormalHost>,
        principals: Box<evo_engine::formal_authority::RegisteredPrincipalSet>,
        socket: String,
        connections: u16,
    },
    /// Run as the actual operator/worker OS user. Check the authority's kernel
    /// UID before sending the credential from this subject's private environment.
    Operator {
        socket: String,
        expected_authority_uid: u32,
        #[serde(default)]
        credential_environment_key: Option<String>,
        #[serde(default)]
        credential_keychain_entry: Option<String>,
        #[serde(default)]
        expected_command_sha256: Option<String>,
        command: FormalOperatorCommand,
    },
    /// Pure-socket Host execution client (plan2:AM-43, plan2:D-113):
    /// PrepareExecution -> bounded provider HTTP (<=5 pre-write reconnects,
    /// zero post-write retries, secret leak guard) -> CommitExecution.
    ExecuteTask {
        socket: String,
        expected_authority_uid: u32,
        credential_environment_key: String,
        #[serde(default)]
        forbidden_secret_environment_keys: Vec<String>,
        ticket_id: String,
        target_id: String,
        side: ExecutionSide,
        mandatory_context: String,
        task_input_utf8: String,
        max_cost_micros: i64,
        lease_seconds: i64,
    },
    /// Pure-socket Grader confirmation client (plan2:AM-43, plan2:D-113):
    /// PrepareGrade (read-only, score-free) -> CommitGrade (live self-observed
    /// process identity, score-free; authority computes scores inside data_dir).
    GradeTarget {
        socket: String,
        expected_authority_uid: u32,
        credential_environment_key: String,
        ticket_id: String,
        target_id: String,
    },
    /// Pure-socket Host resource-metering client (plan2:AM-43, plan2:D-113,
    /// plan2:D-121): CaptureCost -> local meter HTTP fetch (120s, 512 KiB,
    /// secret leak guard, single-line sanitized stderr on failure with zero
    /// RecordCost) -> RecordCost.
    CaptureAndRecordCost {
        socket: String,
        expected_authority_uid: u32,
        credential_environment_key: String,
        #[serde(default)]
        forbidden_secret_environment_keys: Vec<String>,
        ticket_id: String,
        profile_registration_id: String,
    },
}

fn main() -> std::process::ExitCode {
    match evo_storage::initialize_private_process_umask() {
        Ok(()) => async_main(),
        // The initializer performs no I/O; its only error is Unsupported.
        Err(_) => {
            eprintln!("{{\"status\":\"refused\",\"reason\":\"unsupported\"}}");
            std::process::ExitCode::from(2)
        }
    }
}

#[derive(Debug)]
enum HostFailure {
    Engine(Error),
    CodedOperatorRefusal(FormalOperatorRefusal),
    AuthorityUnavailable,
}

impl From<Error> for HostFailure {
    fn from(error: Error) -> Self {
        Self::Engine(error)
    }
}

#[tokio::main]
async fn async_main() -> std::process::ExitCode {
    match run().await {
        Ok(value) => {
            println!("{value}");
            std::process::ExitCode::SUCCESS
        }
        Err(HostFailure::CodedOperatorRefusal(refusal)) => {
            eprintln!("{}", refusal.to_client_refusal());
            std::process::ExitCode::from(2)
        }
        Err(HostFailure::AuthorityUnavailable) => {
            eprintln!(
                "{}",
                FormalOperatorRefusal::authority_unavailable_client_refusal()
            );
            std::process::ExitCode::from(2)
        }
        Err(HostFailure::Engine(error)) => {
            // Error variants carry no credentials, protected inputs or oracle.
            let code = match &error {
                Error::Forbidden => "forbidden",
                Error::NotFound => "missing",
                Error::Budget => "budget",
                Error::Invalid(reason) if reason == "data_directory_insecure" => {
                    "data_directory_insecure"
                }
                Error::Invalid(_) => "invalid",
                Error::Conflict(_) | Error::Capacity(_) => "conflict",
                Error::Cancelled => "cancelled",
                Error::ClockRegressed => "clock_regressed",
                Error::OccurrenceTimeColumnInvalid => "occurrence_time_column_invalid",
                Error::Internal => "internal",
            };
            let mut body = serde_json::json!({"status":"refused","reason":code});
            if let Error::Capacity(details) = error {
                body["details"] = serde_json::json!(details);
            }
            eprintln!("{body}");
            std::process::ExitCode::from(2)
        }
    }
}

fn max_stdin_bytes_for_command(command: &Command) -> usize {
    match command {
        Command::Operator { command, .. } => command.max_request_frame_bytes(),
        _ => MAX_DEFAULT_REQUEST_FRAME_BYTES,
    }
}

async fn run() -> std::result::Result<serde_json::Value, HostFailure> {
    let mut bytes = Vec::new();
    std::io::stdin()
        .take((MAX_COMMIT_EXECUTION_REQUEST_FRAME_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Internal)?;
    if bytes.len() > MAX_COMMIT_EXECUTION_REQUEST_FRAME_BYTES {
        return Err(HostFailure::Engine(Error::Invalid(
            "host command exceeds bound".into(),
        )));
    }
    let command: Command = serde_json::from_slice(&bytes)
        .map_err(|_| Error::Invalid("invalid host command".into()))?;
    if bytes.len() > max_stdin_bytes_for_command(&command) {
        return Err(HostFailure::Engine(Error::Invalid(
            "host command exceeds bound".into(),
        )));
    }
    match command {
        Command::Fixture { input } => {
            evo_core::text(&input, "fixture input", 128 * 1024)?;
            Ok(
                serde_json::json!({"schema_version":"rsia.local_host_fixture.v1","output":input,
                "evidence_scope":"program_fixture","ordinary_p_eligible":false,"promotion_eligible":false}),
            )
        }
        Command::Authority {
            database,
            host,
            principals,
            socket,
            connections,
        } => authority(database, *host, *principals, socket, connections)
            .await
            .map_err(HostFailure::from),
        Command::Operator {
            socket,
            expected_authority_uid,
            credential_environment_key,
            credential_keychain_entry,
            expected_command_sha256,
            command,
        } => {
            operator(
                socket,
                expected_authority_uid,
                credential_environment_key,
                credential_keychain_entry,
                expected_command_sha256,
                command,
            )
            .await
        }
        Command::ExecuteTask {
            socket,
            expected_authority_uid,
            credential_environment_key,
            forbidden_secret_environment_keys,
            ticket_id,
            target_id,
            side,
            mandatory_context,
            task_input_utf8,
            max_cost_micros,
            lease_seconds,
        } => {
            execute_task(ExecuteTaskInput {
                socket,
                expected_authority_uid,
                credential_environment_key,
                forbidden_secret_environment_keys,
                ticket_id,
                target_id,
                side,
                mandatory_context,
                task_input_utf8,
                max_cost_micros,
                lease_seconds,
            })
            .await
        }
        Command::GradeTarget {
            socket,
            expected_authority_uid,
            credential_environment_key,
            ticket_id,
            target_id,
        } => {
            grade_target(GradeTargetInput {
                socket,
                expected_authority_uid,
                credential_environment_key,
                ticket_id,
                target_id,
            })
            .await
        }
        Command::CaptureAndRecordCost {
            socket,
            expected_authority_uid,
            credential_environment_key,
            forbidden_secret_environment_keys,
            ticket_id,
            profile_registration_id,
        } => {
            capture_and_record_cost(CaptureAndRecordCostInput {
                socket,
                expected_authority_uid,
                credential_environment_key,
                forbidden_secret_environment_keys,
                ticket_id,
                profile_registration_id,
            })
            .await
        }
    }
}

async fn authority(
    database: String,
    host: evo_engine::formal_authority::LoadedRegisteredFormalHost,
    principals: evo_engine::formal_authority::RegisteredPrincipalSet,
    socket: String,
    connections: u16,
) -> Result<serde_json::Value> {
    evo_engine::formal_authority::PrincipalAuthorityService::serve_owned(
        std::path::PathBuf::from(database),
        host,
        principals,
        std::path::PathBuf::from(socket),
        connections,
    )
    .await
}

fn read_socket_credential_from_env(credential_environment_key: &str) -> Result<String> {
    evo_core::identifier(credential_environment_key)?;
    let credential = std::env::var(credential_environment_key).map_err(|_| Error::Forbidden)?;
    if credential.len() < 32 || credential.len() > 4096 {
        return Err(Error::Forbidden);
    }
    Ok(credential)
}

async fn connect_authority_socket_with_backoff(
    socket: &str,
    expected_authority_uid: u32,
    backoff: Duration,
) -> std::result::Result<tokio::net::UnixStream, HostFailure> {
    let mut last_err = None;
    for attempt in 0..AUTHORITY_CONNECT_MAX_ATTEMPTS {
        match tokio::net::UnixStream::connect(socket).await {
            Ok(stream) => {
                let peer = stream.peer_cred().map_err(|_| Error::Forbidden)?;
                if peer.uid() != expected_authority_uid {
                    return Err(Error::Forbidden.into());
                }
                return Ok(stream);
            }
            Err(err) => {
                last_err = Some(err);
                if attempt + 1 < AUTHORITY_CONNECT_MAX_ATTEMPTS && !backoff.is_zero() {
                    tokio::time::sleep(backoff).await;
                }
            }
        }
    }
    let _ = last_err;
    Err(HostFailure::AuthorityUnavailable)
}

async fn operator_exchange_with_credential(
    socket: &str,
    expected_authority_uid: u32,
    credential: &str,
    command: &FormalOperatorCommand,
    connect_backoff: Duration,
) -> std::result::Result<serde_json::Value, HostFailure> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    if credential.len() < 32 || credential.len() > 4096 {
        return Err(Error::Forbidden.into());
    }
    let max_frame_bytes = command.max_request_frame_bytes();
    let mut bytes =
        serde_json::to_vec(&serde_json::json!({"credential": credential, "command": command}))
            .map_err(|_| Error::Internal)?;
    if bytes.len() > max_frame_bytes {
        bytes.fill(0);
        return Err(Error::Forbidden.into());
    }
    let mut stream = match connect_authority_socket_with_backoff(
        socket,
        expected_authority_uid,
        connect_backoff,
    )
    .await
    {
        Ok(stream) => stream,
        Err(err) => {
            bytes.fill(0);
            return Err(err);
        }
    };
    let write_res: Result<()> = async {
        stream
            .write_u32(u32::try_from(bytes.len()).map_err(|_| Error::Internal)?)
            .await
            .map_err(|_| Error::Internal)?;
        stream
            .write_all(&bytes)
            .await
            .map_err(|_| Error::Internal)?;
        Ok(())
    }
    .await;
    bytes.fill(0);
    write_res?;
    let size = tokio::time::timeout(Duration::from_secs(300), stream.read_u32())
        .await
        .map_err(|_| Error::Cancelled)?
        .map_err(|_| Error::Internal)? as usize;
    if size == 0 || size > MAX_RESPONSE_FRAME_BYTES {
        return Err(Error::Forbidden.into());
    }
    let mut response = vec![0; size];
    stream
        .read_exact(&mut response)
        .await
        .map_err(|_| Error::Internal)?;
    let is_approve = matches!(command, FormalOperatorCommand::Approve { .. });
    match evo_engine::formal_authority::decode_formal_operator_response_typed(&response) {
        Ok(value) => {
            if is_approve
                && let Some(inner) = value.get("value")
                && let Some(notice) =
                    evo_engine::formal_authority::approve_supersedes_non_parent_notice(inner)
            {
                eprintln!("{notice}");
            }
            Ok(value)
        }
        Err(evo_engine::formal_authority::DecodedOperatorError::ClockRegressed) => {
            Err(Error::ClockRegressed.into())
        }
        Err(evo_engine::formal_authority::DecodedOperatorError::Capacity(details)) => {
            Err(Error::Capacity(details).into())
        }
        Err(evo_engine::formal_authority::DecodedOperatorError::Coded(refusal)) => {
            Err(HostFailure::CodedOperatorRefusal(refusal))
        }
        Err(
            evo_engine::formal_authority::DecodedOperatorError::BareRefused
            | evo_engine::formal_authority::DecodedOperatorError::Malformed,
        ) => Err(Error::Forbidden.into()),
    }
}

async fn operator(
    socket: String,
    expected_authority_uid: u32,
    credential_environment_key: Option<String>,
    credential_keychain_entry: Option<String>,
    expected_command_sha256: Option<String>,
    command: FormalOperatorCommand,
) -> std::result::Result<serde_json::Value, HostFailure> {
    if let Some(expected) = expected_command_sha256 {
        if expected.len() != 64
            || !expected
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Error::Invalid("expected_command_sha256 must be hex64".into()).into());
        }
        let actual = evo_core::canonical_fingerprint(&command)?;
        if actual != expected {
            return Err(Error::Forbidden.into());
        }
    }
    let credential = match (credential_environment_key, credential_keychain_entry) {
        (Some(env_key), None) => read_socket_credential_from_env(&env_key)?,
        (None, Some(entry)) => {
            evo_core::text(&entry, "credential_keychain_entry", 256)?;
            return Err(Error::Forbidden.into());
        }
        _ => {
            return Err(Error::Invalid(
                "specify exactly one of credential_environment_key or credential_keychain_entry"
                    .into(),
            )
            .into());
        }
    };
    operator_exchange_with_credential(
        &socket,
        expected_authority_uid,
        &credential,
        &command,
        AUTHORITY_CONNECT_BACKOFF,
    )
    .await
}

struct ExecuteTaskInput {
    socket: String,
    expected_authority_uid: u32,
    credential_environment_key: String,
    forbidden_secret_environment_keys: Vec<String>,
    ticket_id: String,
    target_id: String,
    side: ExecutionSide,
    mandatory_context: String,
    task_input_utf8: String,
    max_cost_micros: i64,
    lease_seconds: i64,
}

#[derive(Debug, PartialEq, Eq)]
enum ProviderCallOutcome {
    Body(Vec<u8>),
    Failed(&'static str),
}

fn is_strict_pre_write_connect_error(err: &reqwest::Error) -> bool {
    err.is_connect() && !err.is_timeout() && !err.is_body() && !err.is_decode() && !err.is_status()
}

async fn send_provider_request_with_pre_write_retries(
    provider: &RegisteredExternalProviderV3,
    provider_credential: &str,
    projected: &evo_core::model_protocol::ProjectedChatRequest,
    retry_backoff: Duration,
    test_endpoint_override: Option<&str>,
) -> (ProviderCallOutcome, usize) {
    let timeout = Duration::from_secs(u64::from(provider.request_timeout_seconds));
    let mut effective_provider = provider.clone();
    if let Some(override_url) = test_endpoint_override {
        effective_provider.endpoint = override_url.into();
    }
    let mut attempts = 0usize;
    for attempt in 0..=PROVIDER_PRE_WRITE_MAX_RETRIES {
        attempts += 1;
        // Brand-new client and connection per attempt: no pooling, no redirects, no 0-RTT (plan2:D-113).
        let client = match reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .pool_max_idle_per_host(0)
            .timeout(timeout)
            .build()
        {
            Ok(client) => client,
            Err(_) => return (ProviderCallOutcome::Failed("client_build_failed"), attempts),
        };
        let req = match build_registered_chat_http_request_v3(
            &effective_provider,
            provider_credential,
            projected,
        ) {
            Ok(req) => req,
            Err(_) => {
                return (
                    ProviderCallOutcome::Failed("request_build_failed"),
                    attempts,
                );
            }
        };
        match client.execute(req).await {
            Ok(mut response) => {
                // Connection established and request bytes written: never retry after this point.
                if !response.status().is_success() {
                    return (
                        ProviderCallOutcome::Failed("provider_http_non_2xx"),
                        attempts,
                    );
                }
                if response
                    .content_length()
                    .is_some_and(|n| n > PROVIDER_MAX_RESPONSE_BYTES as u64)
                {
                    return (
                        ProviderCallOutcome::Failed("provider_response_over_2mib"),
                        attempts,
                    );
                }
                let mut body = Vec::new();
                loop {
                    match response.chunk().await {
                        Ok(Some(chunk)) => {
                            if body
                                .len()
                                .checked_add(chunk.len())
                                .is_none_or(|n| n > PROVIDER_MAX_RESPONSE_BYTES)
                            {
                                return (
                                    ProviderCallOutcome::Failed("provider_response_over_2mib"),
                                    attempts,
                                );
                            }
                            if body.try_reserve(chunk.len()).is_err() {
                                return (
                                    ProviderCallOutcome::Failed("provider_body_alloc_failed"),
                                    attempts,
                                );
                            }
                            body.extend_from_slice(&chunk);
                        }
                        Ok(None) => return (ProviderCallOutcome::Body(body), attempts),
                        Err(_) => {
                            return (
                                ProviderCallOutcome::Failed("provider_body_interrupted"),
                                attempts,
                            );
                        }
                    }
                }
            }
            Err(err) => {
                if is_strict_pre_write_connect_error(&err)
                    && attempt < PROVIDER_PRE_WRITE_MAX_RETRIES
                {
                    if !retry_backoff.is_zero() {
                        tokio::time::sleep(retry_backoff).await;
                    }
                    continue;
                }
                return (
                    ProviderCallOutcome::Failed("provider_transport_failed"),
                    attempts,
                );
            }
        }
    }
    (
        ProviderCallOutcome::Failed("provider_connect_retries_exhausted"),
        attempts,
    )
}

async fn execute_task_inner(
    input: ExecuteTaskInput,
    connect_backoff: Duration,
    provider_retry_backoff: Duration,
    test_endpoint_override: Option<&str>,
    stderr_sink: &mut Vec<String>,
) -> std::result::Result<serde_json::Value, HostFailure> {
    let socket_credential = read_socket_credential_from_env(&input.credential_environment_key)?;
    let mut extra_forbidden_secrets = Vec::new();
    for env_key in &input.forbidden_secret_environment_keys {
        evo_core::identifier(env_key)?;
        if let Ok(val) = std::env::var(env_key)
            && !val.is_empty()
        {
            extra_forbidden_secrets.push(val);
        }
    }
    // Self-observe running Host process (never copy code digest or workspace from config).
    let self_report = observe_current_formal_client_self()?;

    // Phase 1: PrepareExecution over Unix socket.
    let prepare_cmd = FormalOperatorCommand::PrepareExecution {
        ticket_id: input.ticket_id.clone(),
        target_id: input.target_id.clone(),
        side: input.side,
        mandatory_context: input.mandatory_context.clone(),
        task_input_utf8: input.task_input_utf8.clone(),
        max_cost_micros: input.max_cost_micros,
        lease_seconds: input.lease_seconds,
        client_code_digest: self_report.code_digest.clone(),
        client_workspace: self_report.workspace.clone(),
    };
    let prepare_envelope = operator_exchange_with_credential(
        &input.socket,
        input.expected_authority_uid,
        &socket_credential,
        &prepare_cmd,
        connect_backoff,
    )
    .await?;
    let prep_value = prepare_envelope
        .get("value")
        .cloned()
        .ok_or(Error::Internal)?;
    let prep: PrepareExecutionResponse =
        serde_json::from_value(prep_value).map_err(|_| Error::Internal)?;
    prep.validate_shape()?;

    // Phase 2: Never re-dispatch when new_dispatch is false (plan2:D-113, plan2:H2-12).
    let (commit_outcome, latency_micros, validated_response_for_reconcile) = if !prep.new_dispatch {
        (CommitExecutionOutcome::Failed {}, 0u64, None)
    } else {
        let started = Instant::now();
        let outcome_and_body = match read_registered_provider_credential_v3(
            &prep.provider_registration,
        ) {
            Err(_) => {
                stderr_sink.push(
                    serde_json::json!({
                        "event": "formal_host_provider_credential_unavailable",
                        "ticket_id": &input.ticket_id,
                        "dispatch_id": &prep.dispatch_id,
                    })
                    .to_string(),
                );
                (CommitExecutionOutcome::Failed {}, None)
            }
            Ok(provider_secret) => {
                if provider_secret == socket_credential {
                    stderr_sink.push(
                        serde_json::json!({
                            "event": "formal_host_credential_alias_refused",
                            "ticket_id": &input.ticket_id,
                            "dispatch_id": &prep.dispatch_id,
                        })
                        .to_string(),
                    );
                    (CommitExecutionOutcome::Failed {}, None)
                } else {
                    match project_formal_chat_v1(
                        &input.mandatory_context,
                        &prep.projection,
                        &input.task_input_utf8,
                        &prep.provider_registration,
                    ) {
                        Err(_) => (CommitExecutionOutcome::Failed {}, None),
                        Ok(projected) => {
                            let (call_outcome, _attempts) =
                                send_provider_request_with_pre_write_retries(
                                    &prep.provider_registration,
                                    &provider_secret,
                                    &projected,
                                    provider_retry_backoff,
                                    test_endpoint_override,
                                )
                                .await;
                            match call_outcome {
                                ProviderCallOutcome::Body(bytes) => {
                                    let mut forbidden: Vec<&str> =
                                        Vec::with_capacity(2 + extra_forbidden_secrets.len());
                                    forbidden.push(provider_secret.as_str());
                                    forbidden.push(socket_credential.as_str());
                                    for s in &extra_forbidden_secrets {
                                        forbidden.push(s.as_str());
                                    }
                                    match validate_submitted_provider_response_bytes(
                                        &bytes, &forbidden,
                                    ) {
                                        Ok(response_utf8) => (
                                            CommitExecutionOutcome::Response {
                                                response_utf8: response_utf8.clone(),
                                            },
                                            Some(response_utf8),
                                        ),
                                        Err(Error::Forbidden) => {
                                            stderr_sink.push(
                                                serde_json::json!({
                                                    "event": "formal_host_secret_redacted_to_failed",
                                                    "ticket_id": &input.ticket_id,
                                                    "dispatch_id": &prep.dispatch_id,
                                                })
                                                .to_string(),
                                            );
                                            (CommitExecutionOutcome::Failed {}, None)
                                        }
                                        Err(_) => (CommitExecutionOutcome::Failed {}, None),
                                    }
                                }
                                ProviderCallOutcome::Failed(_) => {
                                    (CommitExecutionOutcome::Failed {}, None)
                                }
                            }
                        }
                    }
                }
            }
        };
        let latency = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        (outcome_and_body.0, latency, outcome_and_body.1)
    };

    // Phase 3: CommitExecution over Unix socket (up to 5 MiB frame bound).
    let commit_cmd = FormalOperatorCommand::CommitExecution {
        ticket_id: input.ticket_id.clone(),
        target_id: input.target_id.clone(),
        side: input.side,
        dispatch_id: prep.dispatch_id.clone(),
        latency_micros,
        client_code_digest: self_report.code_digest,
        client_workspace: self_report.workspace,
        outcome: commit_outcome,
    };
    match operator_exchange_with_credential(
        &input.socket,
        input.expected_authority_uid,
        &socket_credential,
        &commit_cmd,
        connect_backoff,
    )
    .await
    {
        Ok(value) => Ok(value),
        Err(HostFailure::CodedOperatorRefusal(FormalOperatorRefusal::StateConflict(
            FormalStateConflictState::CallUncertain,
        ))) => {
            if let Some(ref response_utf8) = validated_response_for_reconcile
                && let Some(line) = format_call_uncertain_reconciliation_line(
                    &input.ticket_id,
                    &prep.dispatch_id,
                    response_utf8,
                    &prep.provider_registration,
                )
            {
                stderr_sink.push(line);
            }
            Err(HostFailure::CodedOperatorRefusal(
                FormalOperatorRefusal::StateConflict(FormalStateConflictState::CallUncertain),
            ))
        }
        Err(err) => Err(err),
    }
}

async fn execute_task(
    input: ExecuteTaskInput,
) -> std::result::Result<serde_json::Value, HostFailure> {
    let mut stderr_lines = Vec::new();
    let result = execute_task_inner(
        input,
        AUTHORITY_CONNECT_BACKOFF,
        PROVIDER_PRE_WRITE_BACKOFF,
        None,
        &mut stderr_lines,
    )
    .await;
    for line in stderr_lines {
        eprintln!("{line}");
    }
    result
}

struct GradeTargetInput {
    socket: String,
    expected_authority_uid: u32,
    credential_environment_key: String,
    ticket_id: String,
    target_id: String,
}

async fn grade_target_inner(
    input: GradeTargetInput,
    connect_backoff: Duration,
) -> std::result::Result<serde_json::Value, HostFailure> {
    let socket_credential = read_socket_credential_from_env(&input.credential_environment_key)?;
    // Self-observe running Grader process (never copy code digest or workspace from config).
    let self_report = observe_current_formal_client_self()?;

    // Phase 1: PrepareGrade (read-only, score-free) over Unix socket.
    let prepare_cmd = FormalOperatorCommand::PrepareGrade {
        ticket_id: input.ticket_id.clone(),
        target_id: input.target_id.clone(),
    };
    let prepare_envelope = operator_exchange_with_credential(
        &input.socket,
        input.expected_authority_uid,
        &socket_credential,
        &prepare_cmd,
        connect_backoff,
    )
    .await?;
    let prep_value = prepare_envelope
        .get("value")
        .cloned()
        .ok_or(Error::Internal)?;
    let prep: PrepareGradeResponse =
        serde_json::from_value(prep_value).map_err(|_| Error::Internal)?;
    prep.validate_shape()?;

    // Phase 2: CommitGrade (score-free confirmation) over Unix socket.
    let commit_cmd = FormalOperatorCommand::CommitGrade {
        ticket_id: input.ticket_id,
        target_id: input.target_id,
        candidate_execution_receipt_id: prep.candidate_execution_receipt_id,
        baseline_execution_receipt_id: prep.baseline_execution_receipt_id,
        client_code_digest: self_report.code_digest,
        client_workspace: self_report.workspace,
    };
    let commit_envelope = operator_exchange_with_credential(
        &input.socket,
        input.expected_authority_uid,
        &socket_credential,
        &commit_cmd,
        connect_backoff,
    )
    .await?;
    let commit_value = commit_envelope
        .get("value")
        .cloned()
        .ok_or(Error::Internal)?;
    let commit_resp: CommitGradeResponse =
        serde_json::from_value(commit_value).map_err(|_| Error::Internal)?;
    commit_resp.validate_shape()?;
    Ok(commit_envelope)
}

async fn grade_target(
    input: GradeTargetInput,
) -> std::result::Result<serde_json::Value, HostFailure> {
    grade_target_inner(input, AUTHORITY_CONNECT_BACKOFF).await
}

struct CaptureAndRecordCostInput {
    socket: String,
    expected_authority_uid: u32,
    credential_environment_key: String,
    forbidden_secret_environment_keys: Vec<String>,
    ticket_id: String,
    profile_registration_id: String,
}

#[cfg(test)]
async fn fetch_host_meter_response_loopback_for_test(
    ticket_id: &str,
    capture: &CaptureCostResponse,
    endpoint_override: &str,
    timeout: Duration,
    meter_credential: Option<&str>,
    forbidden_secrets: &[&str],
    now_unix_seconds: i64,
) -> std::result::Result<String, HostMeterClientError> {
    let make_err = |kind: HostMeterFailureKind| HostMeterClientError {
        kind,
        stderr_line: format_host_meter_failure_stderr_line(
            ticket_id,
            &capture.request_digest,
            now_unix_seconds,
            kind,
        ),
    };
    let Some(credential) = meter_credential else {
        return Err(make_err(
            HostMeterFailureKind::MeterCredentialMissingOrDigestMismatch,
        ));
    };
    if credential.is_empty()
        || evo_core::hash(credential.as_bytes()) != capture.meter.credential_principal
    {
        return Err(make_err(
            HostMeterFailureKind::MeterCredentialMissingOrDigestMismatch,
        ));
    }
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .build()
        .map_err(|_| make_err(HostMeterFailureKind::ConnectFailed))?;
    let mut response = client
        .post(endpoint_override)
        .bearer_auth(credential)
        .json(&serde_json::json!({
            "request": &capture.request,
            "request_digest": &capture.request_digest,
        }))
        .send()
        .await
        .map_err(|err| {
            if err.is_timeout() {
                make_err(HostMeterFailureKind::Timeout)
            } else {
                make_err(HostMeterFailureKind::ConnectFailed)
            }
        })?;
    if !response.status().is_success() {
        return Err(make_err(HostMeterFailureKind::HttpNon2xx));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|err| {
        if err.is_timeout() {
            make_err(HostMeterFailureKind::Timeout)
        } else {
            make_err(HostMeterFailureKind::ConnectFailed)
        }
    })? {
        if bytes.len().saturating_add(chunk.len()) > HOST_METER_MAX_BODY_BYTES {
            return Err(make_err(HostMeterFailureKind::BodyOverLimit));
        }
        bytes.extend_from_slice(&chunk);
    }
    let mut all_secrets = Vec::with_capacity(forbidden_secrets.len() + 1);
    all_secrets.extend_from_slice(forbidden_secrets);
    all_secrets.push(credential);
    validate_host_meter_response_bytes(&bytes, &all_secrets).map_err(make_err)
}

async fn capture_and_record_cost_inner(
    input: CaptureAndRecordCostInput,
    connect_backoff: Duration,
    #[cfg(test)] test_meter_override: Option<(&str, Duration)>,
    stderr_sink: &mut Vec<String>,
) -> std::result::Result<serde_json::Value, HostFailure> {
    let socket_credential = read_socket_credential_from_env(&input.credential_environment_key)?;
    let mut extra_forbidden_secrets = Vec::new();
    for env_key in &input.forbidden_secret_environment_keys {
        evo_core::identifier(env_key)?;
        if let Ok(val) = std::env::var(env_key)
            && !val.is_empty()
        {
            extra_forbidden_secrets.push(val);
        }
    }
    // Self-observe running Host process (never copy code digest or workspace from config).
    let self_report = observe_current_formal_client_self()?;

    // Phase 1: CaptureCost (read-only) over Unix socket.
    let capture_cmd = FormalOperatorCommand::CaptureCost {
        ticket_id: input.ticket_id.clone(),
        profile_registration_id: input.profile_registration_id.clone(),
        client_code_digest: self_report.code_digest.clone(),
        client_workspace: self_report.workspace.clone(),
    };
    let capture_envelope = operator_exchange_with_credential(
        &input.socket,
        input.expected_authority_uid,
        &socket_credential,
        &capture_cmd,
        connect_backoff,
    )
    .await?;
    let capture_value = capture_envelope
        .get("value")
        .cloned()
        .ok_or(Error::Internal)?;
    let capture: CaptureCostResponse =
        serde_json::from_value(capture_value).map_err(|_| Error::Internal)?;
    capture.validate_shape()?;

    // Phase 2: Query registered resource meter locally from Host process (120s, 512 KiB).
    // On ANY failure: emit exactly one sanitized stderr line, send ZERO RecordCost, exit non-zero!
    let now_unix_seconds = evo_core::now()?;
    let meter_credential = std::env::var(&capture.meter.credential_environment_key).ok();
    if meter_credential.as_deref() == Some(socket_credential.as_str()) {
        stderr_sink.push(format_host_meter_failure_stderr_line(
            &input.ticket_id,
            &capture.request_digest,
            now_unix_seconds,
            HostMeterFailureKind::MeterCredentialMissingOrDigestMismatch,
        ));
        return Err(Error::Forbidden.into());
    }
    let mut forbidden_refs: Vec<&str> = Vec::with_capacity(1 + extra_forbidden_secrets.len());
    forbidden_refs.push(socket_credential.as_str());
    for secret in &extra_forbidden_secrets {
        forbidden_refs.push(secret.as_str());
    }
    #[cfg(test)]
    let meter_result = match test_meter_override {
        Some((endpoint_override, timeout)) => {
            fetch_host_meter_response_loopback_for_test(
                &input.ticket_id,
                &capture,
                endpoint_override,
                timeout,
                meter_credential.as_deref(),
                &forbidden_refs,
                now_unix_seconds,
            )
            .await
        }
        None => {
            fetch_host_meter_response(
                &input.ticket_id,
                &capture,
                meter_credential.as_deref(),
                &forbidden_refs,
                now_unix_seconds,
            )
            .await
        }
    };
    #[cfg(not(test))]
    let meter_result = fetch_host_meter_response(
        &input.ticket_id,
        &capture,
        meter_credential.as_deref(),
        &forbidden_refs,
        now_unix_seconds,
    )
    .await;

    let meter_response_utf8 = match meter_result {
        Ok(body) => body,
        Err(err) => {
            stderr_sink.push(err.stderr_line);
            return Err(Error::Forbidden.into());
        }
    };

    // Phase 3: RecordCost over Unix socket (up to 2 MiB frame bound).
    let record_cmd = FormalOperatorCommand::RecordCost {
        ticket_id: input.ticket_id,
        profile_registration_id: input.profile_registration_id,
        meter_response_utf8,
        client_code_digest: self_report.code_digest,
        client_workspace: self_report.workspace,
    };
    let record_envelope = operator_exchange_with_credential(
        &input.socket,
        input.expected_authority_uid,
        &socket_credential,
        &record_cmd,
        connect_backoff,
    )
    .await?;
    let record_value = record_envelope
        .get("value")
        .cloned()
        .ok_or(Error::Internal)?;
    let record_resp: RecordCostResponse =
        serde_json::from_value(record_value).map_err(|_| Error::Internal)?;
    record_resp.validate_shape()?;
    Ok(record_envelope)
}

async fn capture_and_record_cost(
    input: CaptureAndRecordCostInput,
) -> std::result::Result<serde_json::Value, HostFailure> {
    let mut stderr_lines = Vec::new();
    #[cfg(test)]
    let result =
        capture_and_record_cost_inner(input, AUTHORITY_CONNECT_BACKOFF, None, &mut stderr_lines)
            .await;
    #[cfg(not(test))]
    let result =
        capture_and_record_cost_inner(input, AUTHORITY_CONNECT_BACKOFF, &mut stderr_lines).await;
    for line in stderr_lines {
        eprintln!("{line}");
    }
    result
}

#[cfg(test)]
mod local_host_execution_client_tests {
    use super::*;
    use evo_core::contract::RunProjection;
    use evo_engine::formal_authority::{
        ExternalServiceCategory, PROVIDER_CURRENT_SCHEMA, RegisteredExternalProviderV2,
    };
    use serde_json::{Value, json};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn current_euid() -> u32 {
        let out = std::process::Command::new("/usr/bin/id")
            .arg("-u")
            .env_clear()
            .output()
            .unwrap();
        assert!(out.status.success());
        std::str::from_utf8(&out.stdout)
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }

    fn sample_provider_v3(
        provider_env_key: &str,
        provider_secret: &str,
    ) -> RegisteredExternalProviderV3 {
        let protocol = evo_core::model_protocol::ModelProtocolId::ChatCompletionsNonstreamV1;
        let sampling = evo_core::model_protocol::SamplingProfileId::TemperatureZeroV1;
        RegisteredExternalProviderV3::from_configuration(RegisteredExternalProviderV2 {
            id: "prov-exec-client-1".into(),
            schema_version: PROVIDER_CURRENT_SCHEMA.into(),
            namespace: "ns-exec-client".into(),
            host_registration_id: "formal-host-v3-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            endpoint: "https://provider.fixture.invalid/v1/chat/completions".into(),
            provider_model: "model-client-v1".into(),
            model_digest: evo_core::hash(b"model-client-v1"),
            transport_code_digest: evo_core::hash(b"transport"),
            credential_environment_key: provider_env_key.into(),
            credential_principal: evo_core::hash(provider_secret.as_bytes()),
            currency: "USD".into(),
            pricing_version: "pricing-v1".into(),
            input_micros_per_million_tokens: 1_000_000,
            output_micros_per_million_tokens: 2_000_000,
            max_output_tokens: 64,
            authorized_by: "admin-a".into(),
            service_category: ExternalServiceCategory::Model,
            protocol_id: protocol,
            sampling_profile: sampling,
            sampling_digest: evo_core::model_protocol::sampling_digest_v1(protocol, sampling)
                .unwrap(),
            request_timeout_seconds: 5,
        })
        .unwrap()
    }

    async fn read_one_framed_json(stream: &mut tokio::net::UnixStream, max_bytes: usize) -> Value {
        let len = stream.read_u32().await.unwrap() as usize;
        assert!(len > 0 && len <= max_bytes, "unexpected frame len {len}");
        let mut buf = vec![0u8; len];
        stream.read_exact(&mut buf).await.unwrap();
        serde_json::from_slice(&buf).unwrap()
    }

    async fn write_one_framed_json(stream: &mut tokio::net::UnixStream, value: &Value) {
        let raw = serde_json::to_vec(value).unwrap();
        stream.write_u32(raw.len() as u32).await.unwrap();
        stream.write_all(&raw).await.unwrap();
        stream.flush().await.unwrap();
    }

    #[tokio::test]
    async fn operator_connect_unavailable_uid_mismatch_sha256_and_frame_limits() {
        let uid = current_euid();
        let dir = tempfile::Builder::new()
            .permissions(
                <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
            )
            .tempdir()
            .unwrap();
        let sock_path = dir.path().join("authority.sock");
        let missing_sock = dir.path().join("missing.sock");

        // 1) Missing socket retries twice and yields formal_authority_unavailable (exact client refusal JSON).
        let err = connect_authority_socket_with_backoff(
            missing_sock.to_str().unwrap(),
            uid,
            Duration::from_millis(1),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, HostFailure::AuthorityUnavailable),
            "expected AuthorityUnavailable, got {err:?}"
        );
        assert_eq!(
            FormalOperatorRefusal::authority_unavailable_client_refusal(),
            json!({
                "status": "refused",
                "reason": "conflict",
                "details": {
                    "error_code": "formal_authority_unavailable"
                }
            })
        );

        // 2) Live Unix socket with wrong expected_authority_uid -> Forbidden (NOT formal_authority_unavailable).
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let wrong_uid_server = tokio::spawn(async move {
            let (_s, _) = listener.accept().await.unwrap();
        });
        let wrong_uid_err = connect_authority_socket_with_backoff(
            sock_path.to_str().unwrap(),
            uid.wrapping_add(1),
            Duration::from_millis(1),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(wrong_uid_err, HostFailure::Engine(Error::Forbidden)),
            "wrong authority UID must fail Forbidden, got {wrong_uid_err:?}"
        );
        wrong_uid_server.await.unwrap();
        let _ = std::fs::remove_file(&sock_path);

        // 3) expected_command_sha256 mismatch refuses Forbidden BEFORE credential/mode checks
        //    (passing None/None would otherwise return Invalid); credential_environment_key and
        //    credential_keychain_entry are mutually exclusive.
        let status_cmd = FormalOperatorCommand::Status {
            ticket_id: None,
            pointer_profile_id: None,
        };
        let wrong_sha_err = operator(
            missing_sock.to_str().unwrap().into(),
            uid,
            None,
            None,
            Some(evo_core::hash(b"wrong-command-digest")),
            status_cmd.clone(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(wrong_sha_err, HostFailure::Engine(Error::Forbidden)),
            "expected_command_sha256 mismatch must return Forbidden before credential check, got {wrong_sha_err:?}"
        );

        let both_set_err = operator(
            missing_sock.to_str().unwrap().into(),
            uid,
            Some("KEY_A".into()),
            Some("rsia-formal:ns".into()),
            None,
            status_cmd.clone(),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            both_set_err,
            HostFailure::Engine(Error::Invalid(_))
        ));

        let neither_set_err = operator(
            missing_sock.to_str().unwrap().into(),
            uid,
            None,
            None,
            None,
            status_cmd.clone(),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            neither_set_err,
            HostFailure::Engine(Error::Invalid(_))
        ));

        // 4) Per-command client outbound frame bounds:
        //    - CommitExecution 2.1 MiB succeeds (<= 5 MiB), > 5 MiB refused locally before connect.
        //    - RecordCost 1.1 MiB succeeds (<= 2 MiB), > 2 MiB refused locally before connect.
        //    - Status/other > 1 MiB refused locally before connect.
        //    - Coded refusal from server renders exact client refusal JSON.
        let cred = "socket-operator-secret-32-bytes-min!!";
        let digest_a = evo_core::hash(b"code-a");
        let over_5m_cmd = FormalOperatorCommand::CommitExecution {
            ticket_id: "t1".into(),
            target_id: "g1".into(),
            side: ExecutionSide::Candidate,
            dispatch_id: "d1".into(),
            latency_micros: 1,
            client_code_digest: digest_a.clone(),
            client_workspace: "/w".into(),
            outcome: CommitExecutionOutcome::Response {
                response_utf8: "x".repeat(MAX_COMMIT_EXECUTION_REQUEST_FRAME_BYTES + 16),
            },
        };
        assert!(matches!(
            operator_exchange_with_credential(
                missing_sock.to_str().unwrap(),
                uid,
                cred,
                &over_5m_cmd,
                Duration::ZERO,
            )
            .await,
            Err(HostFailure::Engine(Error::Forbidden))
        ));

        let over_2m_record_cost = FormalOperatorCommand::RecordCost {
            ticket_id: "t1".into(),
            profile_registration_id: "p1".into(),
            meter_response_utf8: "m"
                .repeat(evo_engine::formal_authority::MAX_RECORD_COST_REQUEST_FRAME_BYTES + 16),
            client_code_digest: digest_a.clone(),
            client_workspace: "/w".into(),
        };
        assert!(matches!(
            operator_exchange_with_credential(
                missing_sock.to_str().unwrap(),
                uid,
                cred,
                &over_2m_record_cost,
                Duration::ZERO,
            )
            .await,
            Err(HostFailure::Engine(Error::Forbidden))
        ));

        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let server = tokio::spawn(async move {
            // Conn 1: CommitExecution (> 2 MiB, <= 5 MiB) -> complete
            let (mut s1, _) = listener.accept().await.unwrap();
            let req1 =
                read_one_framed_json(&mut s1, MAX_COMMIT_EXECUTION_REQUEST_FRAME_BYTES).await;
            assert_eq!(req1["command"]["operation"], "commit_execution");
            write_one_framed_json(&mut s1, &json!({"status": "complete", "value": {"ok": 1}}))
                .await;

            // Conn 2: RecordCost (> 1 MiB, <= 2 MiB) -> complete
            let (mut s2, _) = listener.accept().await.unwrap();
            let req2 = read_one_framed_json(
                &mut s2,
                evo_engine::formal_authority::MAX_RECORD_COST_REQUEST_FRAME_BYTES,
            )
            .await;
            assert_eq!(req2["command"]["operation"], "record_cost");
            write_one_framed_json(&mut s2, &json!({"status": "complete", "value": {"ok": 2}}))
                .await;

            // Conn 3: Status -> coded refusal formal_state_conflict(root_call_open)
            let (mut s3, _) = listener.accept().await.unwrap();
            let _req3 = read_one_framed_json(&mut s3, MAX_DEFAULT_REQUEST_FRAME_BYTES).await;
            write_one_framed_json(
                &mut s3,
                &json!({
                    "status": "refused",
                    "error": {
                        "schema_version": "rsia.formal_operator_refusal.v1",
                        "code": "formal_state_conflict",
                        "details": {"state": "root_call_open"}
                    }
                }),
            )
            .await;
        });

        let ok_commit_2_1m = FormalOperatorCommand::CommitExecution {
            ticket_id: "t1".into(),
            target_id: "g1".into(),
            side: ExecutionSide::Candidate,
            dispatch_id: "d1".into(),
            latency_micros: 1,
            client_code_digest: digest_a.clone(),
            client_workspace: "/w".into(),
            outcome: CommitExecutionOutcome::Response {
                response_utf8: "y".repeat(2 * 1024 * 1024 + 4096),
            },
        };
        let r1 = operator_exchange_with_credential(
            sock_path.to_str().unwrap(),
            uid,
            cred,
            &ok_commit_2_1m,
            Duration::ZERO,
        )
        .await
        .unwrap();
        assert_eq!(r1["value"]["ok"], 1);

        let ok_record_cost_1_1m = FormalOperatorCommand::RecordCost {
            ticket_id: "t1".into(),
            profile_registration_id: "p1".into(),
            meter_response_utf8: "z".repeat(MAX_DEFAULT_REQUEST_FRAME_BYTES + 4096),
            client_code_digest: digest_a,
            client_workspace: "/w".into(),
        };
        let r2 = operator_exchange_with_credential(
            sock_path.to_str().unwrap(),
            uid,
            cred,
            &ok_record_cost_1_1m,
            Duration::ZERO,
        )
        .await
        .unwrap();
        assert_eq!(r2["value"]["ok"], 2);

        let r3 = operator_exchange_with_credential(
            sock_path.to_str().unwrap(),
            uid,
            cred,
            &status_cmd,
            Duration::ZERO,
        )
        .await
        .unwrap_err();
        match r3 {
            HostFailure::CodedOperatorRefusal(refusal) => {
                assert_eq!(
                    refusal.to_client_refusal(),
                    json!({
                        "status": "refused",
                        "reason": "conflict",
                        "details": {
                            "error_code": "formal_state_conflict",
                            "state": "root_call_open"
                        }
                    })
                );
            }
            other => panic!("expected coded refusal, got {other:?}"),
        }
        server.await.unwrap();

        // 5) Real subprocess check: missing socket prints exact formal_authority_unavailable JSON and exits 2;
        //    > 1 MiB valid Fixture JSON on stdin is refused before execution (max_stdin_bytes_for_command).
        let bin = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("target/debug/formal_local_host");
        if bin.is_file() {
            use std::io::Write;
            let mut child = std::process::Command::new(&bin)
                .env("RSIA_TEST_UNAVAIL_KEY", cred)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let req = serde_json::to_vec(&json!({
                "operation": "operator",
                "socket": missing_sock.to_str().unwrap(),
                "expected_authority_uid": uid,
                "credential_environment_key": "RSIA_TEST_UNAVAIL_KEY",
                "command": {"operation": "status", "ticket_id": null, "pointer_profile_id": null}
            }))
            .unwrap();
            child.stdin.take().unwrap().write_all(&req).unwrap();
            let out = child.wait_with_output().unwrap();
            assert_eq!(out.status.code(), Some(2));
            assert!(out.stdout.is_empty());
            assert_eq!(
                serde_json::from_slice::<Value>(&out.stderr).unwrap(),
                json!({
                    "status": "refused",
                    "reason": "conflict",
                    "details": {"error_code": "formal_authority_unavailable"}
                })
            );
        }
        // Per-command stdin limit helper must cap non-Operator commands at 1 MiB.
        assert_eq!(
            max_stdin_bytes_for_command(&Command::Fixture { input: "hi".into() }),
            MAX_DEFAULT_REQUEST_FRAME_BYTES
        );
        assert_eq!(
            max_stdin_bytes_for_command(&Command::Operator {
                socket: "s".into(),
                expected_authority_uid: uid,
                credential_environment_key: Some("K".into()),
                credential_keychain_entry: None,
                expected_command_sha256: None,
                command: ok_commit_2_1m,
            }),
            MAX_COMMIT_EXECUTION_REQUEST_FRAME_BYTES
        );
    }

    #[tokio::test]
    async fn execute_task_e2e_retries_drop_secret_guard_no_redispatch_2mib_and_call_uncertain() {
        const CHILD: &str = "RSIA_LOCAL_HOST_EXEC_CLIENT_CHILD";
        const SOCKET_KEY: &str = "RSIA_TEST_EXEC_CLIENT_SOCK_KEY";
        const SOCKET_SECRET: &str = "host-socket-bearer-secret-32-bytes!!";
        const PROVIDER_KEY: &str = "RSIA_TEST_EXEC_CLIENT_PROV_KEY";
        const PROVIDER_SECRET: &str = "provider-api-secret-must-never-leak!!";
        const METER_KEY: &str = "RSIA_TEST_EXEC_CLIENT_METER_KEY";
        const METER_SECRET: &str = "meter-api-secret-must-never-leak-99!!";
        const DONE: &str = "LOCAL-HOST-EXEC-CLIENT-OK";

        if std::env::var(CHILD).as_deref() != Ok("1") {
            use std::os::unix::fs::PermissionsExt;
            let directory = tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "local_host_execution_client_tests::execute_task_e2e_retries_drop_secret_guard_no_redispatch_2mib_and_call_uncertain",
                    "--nocapture",
                ])
                .current_dir(directory.path())
                .env(CHILD, "1")
                .env(SOCKET_KEY, SOCKET_SECRET)
                .env(PROVIDER_KEY, PROVIDER_SECRET)
                .env(METER_KEY, METER_SECRET)
                .output()
                .unwrap();
            assert!(
                output.status.success() && String::from_utf8_lossy(&output.stdout).contains(DONE),
                "{} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let uid = current_euid();
        let cwd = std::env::current_dir().unwrap();
        let expected_self = observe_current_formal_client_self().unwrap();
        assert_eq!(expected_self.workspace, cwd.to_string_lossy());
        let expected_exe_digest =
            evo_core::hash(&std::fs::read(std::env::current_exe().unwrap()).unwrap());
        assert_eq!(expected_self.code_digest, expected_exe_digest);

        let projection = RunProjection {
            bundle_digest: evo_core::hash(b"bundle"),
            instructions: vec!["solve task".into()],
            tools: vec![],
        };

        // Helper: spawn a two-command mock formal authority Unix socket (PrepareExecution -> CommitExecution)
        // capturing both received frames and returning the configured responses.
        let spawn_mock_authority = |sock: std::path::PathBuf,
                                    prep_resp: Value,
                                    commit_resp: Value| {
            let _ = std::fs::remove_file(&sock);
            let listener = tokio::net::UnixListener::bind(&sock).unwrap();
            tokio::spawn(async move {
                let (mut s1, _) = listener.accept().await.unwrap();
                let req1 = read_one_framed_json(&mut s1, MAX_DEFAULT_REQUEST_FRAME_BYTES).await;
                write_one_framed_json(&mut s1, &json!({"status": "complete", "value": prep_resp}))
                    .await;
                let (mut s2, _) = listener.accept().await.unwrap();
                let req2 =
                    read_one_framed_json(&mut s2, MAX_COMMIT_EXECUTION_REQUEST_FRAME_BYTES).await;
                write_one_framed_json(&mut s2, &commit_resp).await;
                (req1, req2)
            })
        };

        let make_prep_value =
            |dispatch_id: &str, new_dispatch: bool, provider: &RegisteredExternalProviderV3| {
                json!({
                    "call_id": "formal-call-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "dispatch_id": dispatch_id,
                    "new_dispatch": new_dispatch,
                    "projection": projection,
                    "model_digest": provider.model_digest,
                    "provider_registration": provider,
                })
            };

        let ok_commit_envelope = json!({
            "status": "complete",
            "value": {
                "receipt_id": "rec-1",
                "capture_id": "cap-1",
                "call_state": "finalized",
                "response_usable": true,
                "block_reason": null,
            }
        });
        let failed_commit_envelope = json!({
            "status": "complete",
            "value": {
                "receipt_id": null,
                "capture_id": null,
                "call_state": "uncertain",
                "response_usable": null,
                "block_reason": null,
            }
        });

        let make_input = |sock: &std::path::Path, ticket_id: &str| ExecuteTaskInput {
            socket: sock.to_string_lossy().into_owned(),
            expected_authority_uid: uid,
            credential_environment_key: SOCKET_KEY.into(),
            forbidden_secret_environment_keys: vec![METER_KEY.into()],
            ticket_id: ticket_id.into(),
            target_id: "target-1".into(),
            side: ExecutionSide::Candidate,
            mandatory_context: "ctx".into(),
            task_input_utf8: "input-task".into(),
            max_cost_micros: 100,
            lease_seconds: 3600,
        };

        // Case 1: Happy path (new_dispatch = true) — provider receives ONLY provider bearer secret
        //         (never socket secret); authority receives ONLY socket secret (never provider secret)
        //         plus live self-observed client_code_digest and client_workspace!
        {
            let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = tcp.local_addr().unwrap();
            let hits = Arc::new(AtomicUsize::new(0));
            let hits_c = hits.clone();
            let provider_srv = tokio::spawn(async move {
                let (mut s, _) = tcp.accept().await.unwrap();
                hits_c.fetch_add(1, Ordering::SeqCst);
                let mut buf = vec![0u8; 64 * 1024];
                let n = s.read(&mut buf).await.unwrap();
                let req_text = String::from_utf8_lossy(&buf[..n]);
                assert!(req_text.contains(&format!("Bearer {PROVIDER_SECRET}")));
                assert!(!req_text.contains(SOCKET_SECRET));
                let body = json!({
                    "id": "chatcmpl-happy-1",
                    "model": "model-client-v1",
                    "choices": [{"message": {"role": "assistant", "content": "{\"answer\":\"ok\"}"}}],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 50}
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                s.write_all(resp.as_bytes()).await.unwrap();
            });
            let prov = sample_provider_v3(PROVIDER_KEY, PROVIDER_SECRET);
            let endpoint_url = format!("http://{addr}/v1/chat/completions");
            let sock = cwd.join("auth-case1.sock");
            let auth = spawn_mock_authority(
                sock.clone(),
                make_prep_value("disp-case-1", true, &prov),
                ok_commit_envelope.clone(),
            );
            let mut stderr = Vec::new();
            let out = execute_task_inner(
                make_input(&sock, "ticket-case-1"),
                Duration::ZERO,
                Duration::ZERO,
                Some(&endpoint_url),
                &mut stderr,
            )
            .await
            .unwrap();
            assert_eq!(out["value"]["call_state"], "finalized");
            assert_eq!(hits.load(Ordering::SeqCst), 1);
            let (req1, req2) = auth.await.unwrap();
            provider_srv.await.unwrap();
            assert_eq!(req1["credential"], SOCKET_SECRET);
            assert_eq!(req1["command"]["operation"], "prepare_execution");
            assert_eq!(
                req1["command"]["client_code_digest"],
                expected_self.code_digest
            );
            assert_eq!(req1["command"]["client_workspace"], expected_self.workspace);
            assert_eq!(req2["credential"], SOCKET_SECRET);
            assert_eq!(req2["command"]["operation"], "commit_execution");
            assert_eq!(req2["command"]["outcome"]["kind"], "response");
            assert!(
                !serde_json::to_string(&req2)
                    .unwrap()
                    .contains(PROVIDER_SECRET)
            );
            assert!(stderr.is_empty());
        }

        // Case 2: Near-2 MiB provider response with quotes (escaped wire frame > 2 MiB, <= 5 MiB) succeeds!
        {
            let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = tcp.local_addr().unwrap();
            // Fill ~1.6 MiB of JSON containing escaped quotes so outer CommitExecution frame > 2 MiB and <= 5 MiB.
            let big_content = "a".repeat(1_800_000);
            let body = json!({
                "id": "chatcmpl-big-2m",
                "model": "model-client-v1",
                "choices": [{"message": {"role": "assistant", "content": big_content}}],
                "usage": {"prompt_tokens": 100, "completion_tokens": 50}
            })
            .to_string();
            assert!(body.len() > 1_800_000 && body.len() <= PROVIDER_MAX_RESPONSE_BYTES);
            let body_c = body.clone();
            let provider_srv = tokio::spawn(async move {
                let (mut s, _) = tcp.accept().await.unwrap();
                let mut buf = vec![0u8; 64 * 1024];
                let _ = s.read(&mut buf).await.unwrap();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body_c.len(),
                    body_c
                );
                s.write_all(resp.as_bytes()).await.unwrap();
            });
            let prov = sample_provider_v3(PROVIDER_KEY, PROVIDER_SECRET);
            let endpoint_url = format!("http://{addr}/v1/chat/completions");
            let sock = cwd.join("auth-case2.sock");
            let auth = spawn_mock_authority(
                sock.clone(),
                make_prep_value("disp-case-2", true, &prov),
                ok_commit_envelope.clone(),
            );
            let mut stderr = Vec::new();
            let out = execute_task_inner(
                make_input(&sock, "ticket-case-2"),
                Duration::ZERO,
                Duration::ZERO,
                Some(&endpoint_url),
                &mut stderr,
            )
            .await
            .unwrap();
            assert_eq!(out["value"]["call_state"], "finalized");
            let (_req1, req2) = auth.await.unwrap();
            provider_srv.await.unwrap();
            assert_eq!(req2["command"]["outcome"]["kind"], "response");
            assert_eq!(
                req2["command"]["outcome"]["response_utf8"].as_str(),
                Some(body.as_str())
            );
        }

        // Case 3: Provider response > 2 MiB -> rejected at HTTP streaming layer with 0 retries (and commits Failed).
        {
            let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = tcp.local_addr().unwrap();
            let hits = Arc::new(AtomicUsize::new(0));
            let hits_c = hits.clone();
            let provider_srv = tokio::spawn(async move {
                for _ in 0..2 {
                    let (mut s, _) = tcp.accept().await.unwrap();
                    hits_c.fetch_add(1, Ordering::SeqCst);
                    let mut buf = vec![0u8; 64 * 1024];
                    let _ = s.read(&mut buf).await.unwrap();
                    let oversized = "x".repeat(2 * 1024 * 1024 + 128);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        oversized.len(),
                        oversized
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                }
            });
            let prov = sample_provider_v3(PROVIDER_KEY, PROVIDER_SECRET);
            let endpoint_url = format!("http://{addr}/v1/chat/completions");
            // Direct streaming-layer bound assertion (must fail before buffering > 2 MiB).
            let projected =
                project_formal_chat_v1("ctx", &projection, "input-task", &prov).unwrap();
            let (direct_outcome, direct_attempts) = send_provider_request_with_pre_write_retries(
                &prov,
                PROVIDER_SECRET,
                &projected,
                Duration::ZERO,
                Some(&endpoint_url),
            )
            .await;
            assert_eq!(
                direct_outcome,
                ProviderCallOutcome::Failed("provider_response_over_2mib")
            );
            assert_eq!(direct_attempts, 1);

            let sock = cwd.join("auth-case3.sock");
            let auth = spawn_mock_authority(
                sock.clone(),
                make_prep_value("disp-case-3", true, &prov),
                failed_commit_envelope.clone(),
            );
            let mut stderr = Vec::new();
            let out = execute_task_inner(
                make_input(&sock, "ticket-case-3"),
                Duration::ZERO,
                Duration::ZERO,
                Some(&endpoint_url),
                &mut stderr,
            )
            .await
            .unwrap();
            assert_eq!(out["value"]["call_state"], "uncertain");
            let (_req1, req2) = auth.await.unwrap();
            provider_srv.await.unwrap();
            assert_eq!(req2["command"]["outcome"]["kind"], "failed");
            assert_eq!(hits.load(Ordering::SeqCst), 2);
        }

        // Case 4: Pre-write TCP connect retry (port closed initially, opens during retry window):
        //         succeeds and provider receives EXACTLY 1 request!
        {
            let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = probe.local_addr().unwrap();
            drop(probe); // Port is closed right now -> initial connects fail with ECONNREFUSED!
            let hits = Arc::new(AtomicUsize::new(0));
            let hits_c = hits.clone();
            let provider_srv = tokio::spawn(async move {
                // Keep port closed long enough for ~2 connect attempts (with 40ms backoff -> ~80ms), then bind!
                tokio::time::sleep(Duration::from_millis(75)).await;
                let tcp = tokio::net::TcpListener::bind(addr).await.unwrap();
                let (mut s, _) = tokio::time::timeout(Duration::from_secs(2), tcp.accept())
                    .await
                    .expect("expected pre-write retry to connect once port opened")
                    .unwrap();
                hits_c.fetch_add(1, Ordering::SeqCst);
                let mut buf = vec![0u8; 64 * 1024];
                let _ = s.read(&mut buf).await.unwrap();
                let body = json!({
                    "id": "chatcmpl-retry-ok",
                    "model": "model-client-v1",
                    "choices": [{"message": {"role": "assistant", "content": "{\"answer\":\"ok\"}"}}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 5}
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                s.write_all(resp.as_bytes()).await.unwrap();
            });
            let prov = sample_provider_v3(PROVIDER_KEY, PROVIDER_SECRET);
            let endpoint_url = format!("http://{addr}/v1/chat/completions");
            let sock = cwd.join("auth-case4.sock");
            let auth = spawn_mock_authority(
                sock.clone(),
                make_prep_value("disp-case-4", true, &prov),
                ok_commit_envelope.clone(),
            );
            let mut stderr = Vec::new();
            let out = execute_task_inner(
                make_input(&sock, "ticket-case-4"),
                Duration::ZERO,
                Duration::from_millis(40),
                Some(&endpoint_url),
                &mut stderr,
            )
            .await
            .unwrap();
            assert_eq!(out["value"]["call_state"], "finalized");
            let (_req1, req2) = auth.await.unwrap();
            assert_eq!(req2["command"]["outcome"]["kind"], "response");
            provider_srv.await.unwrap();
            assert_eq!(hits.load(Ordering::SeqCst), 1);
        }

        // Case 5: Pre-write connect retry cap = 5 retries (6 total attempts, never > 6).
        {
            let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = probe.local_addr().unwrap();
            drop(probe);
            let prov = sample_provider_v3(PROVIDER_KEY, PROVIDER_SECRET);
            let endpoint_url = format!("http://{addr}/v1/chat/completions");
            let projected =
                project_formal_chat_v1("ctx", &projection, "input-task", &prov).unwrap();
            let (outcome, attempts) = send_provider_request_with_pre_write_retries(
                &prov,
                PROVIDER_SECRET,
                &projected,
                Duration::ZERO,
                Some(&endpoint_url),
            )
            .await;
            assert!(matches!(outcome, ProviderCallOutcome::Failed(_)));
            assert_eq!(
                attempts,
                PROVIDER_PRE_WRITE_MAX_RETRIES + 1,
                "must perform 1 initial + 5 pre-write retries = 6 total attempts"
            );
        }

        // Case 6: Server accepts connection, reads request bytes, then drops TCP immediately:
        //         MUST NOT retry (exact 1 attempt, exact 1 server hit), immediately commits Failed!
        {
            let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = tcp.local_addr().unwrap();
            let hits = Arc::new(AtomicUsize::new(0));
            let hits_c = hits.clone();
            let provider_srv = tokio::spawn(async move {
                // Accept up to 2 connections with timeout to detect any illegal retry!
                let (mut s, _) = tcp.accept().await.unwrap();
                hits_c.fetch_add(1, Ordering::SeqCst);
                let mut buf = vec![0u8; 64 * 1024];
                let _ = s.read(&mut buf).await;
                drop(s); // Disconnect immediately after receiving request!
                if let Ok(Ok((_s2, _))) =
                    tokio::time::timeout(Duration::from_millis(120), tcp.accept()).await
                {
                    hits_c.fetch_add(1, Ordering::SeqCst);
                }
            });
            let prov = sample_provider_v3(PROVIDER_KEY, PROVIDER_SECRET);
            let endpoint_url = format!("http://{addr}/v1/chat/completions");
            let sock = cwd.join("auth-case6.sock");
            let auth = spawn_mock_authority(
                sock.clone(),
                make_prep_value("disp-case-6", true, &prov),
                failed_commit_envelope.clone(),
            );
            let mut stderr = Vec::new();
            let out = execute_task_inner(
                make_input(&sock, "ticket-case-6"),
                Duration::ZERO,
                Duration::ZERO,
                Some(&endpoint_url),
                &mut stderr,
            )
            .await
            .unwrap();
            assert_eq!(out["value"]["call_state"], "uncertain");
            let (_req1, req2) = auth.await.unwrap();
            provider_srv.await.unwrap();
            assert_eq!(req2["command"]["outcome"]["kind"], "failed");
            assert_eq!(
                hits.load(Ordering::SeqCst),
                1,
                "server disconnect after request must NOT retry"
            );
        }

        // Case 7a & 7b: Secret leak guard — raw provider secret AND JSON \uXXXX-escaped meter secret
        //               MUST be converted to CommitExecution(Failed) with ZERO secret leaked to socket or stderr!
        for (tag, leaked_body) in [
            (
                "raw-provider-secret",
                json!({
                    "id": "chatcmpl-leak-raw",
                    "model": "model-client-v1",
                    "choices": [{"message": {"role": "assistant", "content": format!("leaked: {PROVIDER_SECRET}")}}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 5}
                })
                .to_string(),
            ),
            (
                "escaped-meter-secret",
                r#"{"id":"chatcmpl-leak-esc","model":"model-client-v1","choices":[{"message":{"role":"assistant","content":"\u006deter-api-secret-must-never-leak-99!!"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}"#
                    .to_string(),
            ),
        ] {
            let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = tcp.local_addr().unwrap();
            let body_c = leaked_body.clone();
            let provider_srv = tokio::spawn(async move {
                let (mut s, _) = tcp.accept().await.unwrap();
                let mut buf = vec![0u8; 64 * 1024];
                let _ = s.read(&mut buf).await.unwrap();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body_c.len(),
                    body_c
                );
                s.write_all(resp.as_bytes()).await.unwrap();
            });
            let prov = sample_provider_v3(PROVIDER_KEY, PROVIDER_SECRET);
            let endpoint_url = format!("http://{addr}/v1/chat/completions");
            let sock = cwd.join("c7.sock");
            let auth = spawn_mock_authority(
                sock.clone(),
                make_prep_value(&format!("disp-case-7-{tag}"), true, &prov),
                failed_commit_envelope.clone(),
            );
            let mut stderr = Vec::new();
            let out = execute_task_inner(
                make_input(&sock, &format!("ticket-case-7-{tag}")),
                Duration::ZERO,
                Duration::ZERO,
                Some(&endpoint_url),
                &mut stderr,
            )
            .await
            .unwrap();
            assert_eq!(out["value"]["call_state"], "uncertain", "{tag}");
            let (_req1, req2) = auth.await.unwrap();
            provider_srv.await.unwrap();
            assert_eq!(
                req2["command"]["outcome"]["kind"], "failed",
                "{tag} must submit failed instead of leaking secret"
            );
            let req2_str = serde_json::to_string(&req2).unwrap();
            assert!(!req2_str.contains(PROVIDER_SECRET));
            assert!(!req2_str.contains(METER_SECRET));
            assert_eq!(stderr.len(), 1);
            assert!(stderr[0].contains("formal_host_secret_redacted_to_failed"));
            assert!(!stderr[0].contains(PROVIDER_SECRET));
            assert!(!stderr[0].contains(METER_SECRET));
        }

        // Case 8: Replay with new_dispatch = false -> ZERO HTTP requests sent to provider, commits Failed!
        {
            let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = tcp.local_addr().unwrap();
            let hits = Arc::new(AtomicUsize::new(0));
            let hits_c = hits.clone();
            let provider_srv = tokio::spawn(async move {
                if let Ok(Ok((_s, _))) =
                    tokio::time::timeout(Duration::from_millis(120), tcp.accept()).await
                {
                    hits_c.fetch_add(1, Ordering::SeqCst);
                }
            });
            let prov = sample_provider_v3(PROVIDER_KEY, PROVIDER_SECRET);
            let endpoint_url = format!("http://{addr}/v1/chat/completions");
            let sock = cwd.join("c8.sock");
            let auth = spawn_mock_authority(
                sock.clone(),
                make_prep_value("disp-case-8", false, &prov),
                failed_commit_envelope.clone(),
            );
            let mut stderr = Vec::new();
            let out = execute_task_inner(
                make_input(&sock, "ticket-case-8"),
                Duration::ZERO,
                Duration::ZERO,
                Some(&endpoint_url),
                &mut stderr,
            )
            .await
            .unwrap();
            assert_eq!(out["value"]["call_state"], "uncertain");
            let (_req1, req2) = auth.await.unwrap();
            provider_srv.await.unwrap();
            assert_eq!(req2["command"]["outcome"]["kind"], "failed");
            assert_eq!(
                hits.load(Ordering::SeqCst),
                0,
                "new_dispatch=false must send ZERO provider requests"
            );
        }

        // Case 9: CommitExecution returns call_uncertain -> client emits sanitized local reconciliation
        //         summary (provider_request_id, tokens, registered_cost_micros) and returns coded refusal!
        {
            let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = tcp.local_addr().unwrap();
            let provider_srv = tokio::spawn(async move {
                let (mut s, _) = tcp.accept().await.unwrap();
                let mut buf = vec![0u8; 64 * 1024];
                let _ = s.read(&mut buf).await.unwrap();
                let body = json!({
                    "id": "chatcmpl-uncertain-42",
                    "model": "model-client-v1",
                    "choices": [{"message": {"role": "assistant", "content": "private-output-never-printed"}}],
                    "usage": {"prompt_tokens": 2500, "completion_tokens": 1000}
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                s.write_all(resp.as_bytes()).await.unwrap();
            });
            let prov = sample_provider_v3(PROVIDER_KEY, PROVIDER_SECRET);
            let endpoint_url = format!("http://{addr}/v1/chat/completions");
            let sock = cwd.join("c9.sock");
            let uncertain_refusal = json!({
                "status": "refused",
                "error": {
                    "schema_version": "rsia.formal_operator_refusal.v1",
                    "code": "formal_state_conflict",
                    "details": {"state": "call_uncertain"}
                }
            });
            let auth = spawn_mock_authority(
                sock.clone(),
                make_prep_value("disp-case-9", true, &prov),
                uncertain_refusal,
            );
            let mut stderr = Vec::new();
            let err = execute_task_inner(
                make_input(&sock, "ticket-case-9"),
                Duration::ZERO,
                Duration::ZERO,
                Some(&endpoint_url),
                &mut stderr,
            )
            .await
            .unwrap_err();
            let (_req1, _req2) = auth.await.unwrap();
            provider_srv.await.unwrap();
            match err {
                HostFailure::CodedOperatorRefusal(refusal) => {
                    assert_eq!(
                        refusal.to_client_refusal(),
                        json!({
                            "status": "refused",
                            "reason": "conflict",
                            "details": {
                                "error_code": "formal_state_conflict",
                                "state": "call_uncertain"
                            }
                        })
                    );
                }
                other => panic!("expected call_uncertain, got {other:?}"),
            }
            assert_eq!(stderr.len(), 1);
            let rec: Value = serde_json::from_str(&stderr[0]).unwrap();
            assert_eq!(rec["event"], "formal_call_uncertain_reconcile");
            assert_eq!(rec["provider_request_id"], "chatcmpl-uncertain-42");
            assert_eq!(rec["input_tokens"], 2500);
            assert_eq!(rec["output_tokens"], 1000);
            // ceil((2500 * 1_000_000 + 1000 * 2_000_000) / 1_000_000) = 4500 micros!
            assert_eq!(rec["registered_cost_micros"], 4500);
            assert!(!stderr[0].contains("private-output-never-printed"));
            assert!(!stderr[0].contains(PROVIDER_SECRET));
        }

        println!("{DONE}");
    }

    #[tokio::test]
    async fn grade_target_and_seal_budget_e2e_client_flows() {
        const CHILD: &str = "RSIA_LOCAL_HOST_GRADE_CLIENT_CHILD";
        const GRADER_KEY: &str = "RSIA_TEST_GRADE_CLIENT_SOCK_KEY";
        const GRADER_SECRET: &str = "grader-socket-bearer-secret-32-bytes!";
        const ADMIN_KEY: &str = "RSIA_TEST_SEAL_CLIENT_SOCK_KEY";
        const ADMIN_SECRET: &str = "admin-socket-bearer-secret-32-bytes!!";
        const DONE: &str = "LOCAL-HOST-GRADE-SEAL-CLIENT-OK";

        if std::env::var(CHILD).as_deref() != Ok("1") {
            use std::os::unix::fs::PermissionsExt;
            let directory = tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "local_host_execution_client_tests::grade_target_and_seal_budget_e2e_client_flows",
                    "--nocapture",
                ])
                .current_dir(directory.path())
                .env(CHILD, "1")
                .env(GRADER_KEY, GRADER_SECRET)
                .env(ADMIN_KEY, ADMIN_SECRET)
                .output()
                .unwrap();
            assert!(
                output.status.success() && String::from_utf8_lossy(&output.stdout).contains(DONE),
                "{} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let uid = current_euid();
        let cwd = std::env::current_dir().unwrap();
        let expected_self = observe_current_formal_client_self().unwrap();

        let prep_grade_value = json!({
            "candidate_execution_receipt_id": "exec-cand-1",
            "baseline_execution_receipt_id": "exec-base-1",
            "candidate_output_digest": evo_core::hash(b"cand-out"),
            "baseline_output_digest": evo_core::hash(b"base-out"),
            "grader_digest": evo_core::hash(b"grader-spec"),
        });

        // 1) Happy path GradeTarget (both Some(grade_capture_id) and ProgramFixture null grade_capture_id).
        for (tag, capture_id, lifecycle) in [
            (
                "external",
                json!("formal-grade-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                "ready_for_final",
            ),
            ("fixture", Value::Null, "running"),
        ] {
            let sock = cwd.join(format!("g1-{tag}.sock"));
            let _ = std::fs::remove_file(&sock);
            let listener = tokio::net::UnixListener::bind(&sock).unwrap();
            let prep_v = prep_grade_value.clone();
            let commit_v = json!({
                "status": "complete",
                "value": {
                    "grader_receipt_id": "formal-grader-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    "grade_capture_id": capture_id,
                    "ticket_lifecycle": lifecycle,
                }
            });
            let server = tokio::spawn(async move {
                let (mut s1, _) = listener.accept().await.unwrap();
                let req1 = read_one_framed_json(&mut s1, MAX_DEFAULT_REQUEST_FRAME_BYTES).await;
                write_one_framed_json(&mut s1, &json!({"status": "complete", "value": prep_v}))
                    .await;
                let (mut s2, _) = listener.accept().await.unwrap();
                let req2 = read_one_framed_json(&mut s2, MAX_DEFAULT_REQUEST_FRAME_BYTES).await;
                write_one_framed_json(&mut s2, &commit_v).await;
                (req1, req2)
            });

            let out = grade_target_inner(
                GradeTargetInput {
                    socket: sock.to_string_lossy().into_owned(),
                    expected_authority_uid: uid,
                    credential_environment_key: GRADER_KEY.into(),
                    ticket_id: "ticket-grade-1".into(),
                    target_id: "target-grade-1".into(),
                },
                Duration::ZERO,
            )
            .await
            .unwrap();
            let (req1, req2) = server.await.unwrap();
            assert_eq!(req1["credential"], GRADER_SECRET);
            assert_eq!(req1["command"]["operation"], "prepare_grade");
            assert_eq!(req2["credential"], GRADER_SECRET);
            assert_eq!(req2["command"]["operation"], "commit_grade");
            assert_eq!(
                req2["command"]["candidate_execution_receipt_id"],
                "exec-cand-1"
            );
            assert_eq!(
                req2["command"]["baseline_execution_receipt_id"],
                "exec-base-1"
            );
            assert_eq!(
                req2["command"]["client_code_digest"],
                expected_self.code_digest
            );
            assert_eq!(req2["command"]["client_workspace"], expected_self.workspace);
            // Score-free contract: neither CommitGrade request nor response carries score keys.
            let req2_str = serde_json::to_string(&req2).unwrap();
            assert!(!req2_str.contains("score"));
            assert_eq!(out["value"]["ticket_lifecycle"], lifecycle);
            assert_eq!(out["value"]["grade_capture_id"], capture_id);
        }

        // 2) PrepareGrade coded refusal stops immediately -> ZERO CommitGrade sent!
        {
            let sock = cwd.join("g2.sock");
            let _ = std::fs::remove_file(&sock);
            let listener = tokio::net::UnixListener::bind(&sock).unwrap();
            let commits_seen = Arc::new(AtomicUsize::new(0));
            let commits_seen_c = commits_seen.clone();
            let server = tokio::spawn(async move {
                let (mut s1, _) = listener.accept().await.unwrap();
                let _req1 = read_one_framed_json(&mut s1, MAX_DEFAULT_REQUEST_FRAME_BYTES).await;
                write_one_framed_json(
                    &mut s1,
                    &json!({
                        "status": "refused",
                        "error": {
                            "schema_version": "rsia.formal_operator_refusal.v1",
                            "code": "formal_state_conflict",
                            "details": {"state": "running"}
                        }
                    }),
                )
                .await;
                if let Ok(Ok((_s2, _))) =
                    tokio::time::timeout(Duration::from_millis(80), listener.accept()).await
                {
                    commits_seen_c.fetch_add(1, Ordering::SeqCst);
                }
            });
            let err = grade_target_inner(
                GradeTargetInput {
                    socket: sock.to_string_lossy().into_owned(),
                    expected_authority_uid: uid,
                    credential_environment_key: GRADER_KEY.into(),
                    ticket_id: "ticket-grade-2".into(),
                    target_id: "target-grade-2".into(),
                },
                Duration::ZERO,
            )
            .await
            .unwrap_err();
            server.await.unwrap();
            assert_eq!(commits_seen.load(Ordering::SeqCst), 0);
            match err {
                HostFailure::CodedOperatorRefusal(refusal) => {
                    assert_eq!(
                        refusal.to_client_refusal(),
                        json!({
                            "status": "refused",
                            "reason": "conflict",
                            "details": {"error_code": "formal_state_conflict", "state": "running"}
                        })
                    );
                }
                other => panic!("expected coded running conflict, got {other:?}"),
            }
        }

        // 3) CommitGrade coded refusals (formal_grader_not_independent, invalid) + invalid CommitGrade response shape.
        for (tag, err_wire, expected_client) in [
            (
                "not-indep",
                json!({
                    "status": "refused",
                    "error": {
                        "schema_version": "rsia.formal_operator_refusal.v1",
                        "code": "formal_grader_not_independent"
                    }
                }),
                json!({
                    "status": "refused",
                    "reason": "conflict",
                    "details": {"error_code": "formal_grader_not_independent"}
                }),
            ),
            (
                "invalid",
                json!({
                    "status": "refused",
                    "error": {
                        "schema_version": "rsia.formal_operator_refusal.v1",
                        "code": "formal_state_conflict",
                        "details": {"state": "invalid"}
                    }
                }),
                json!({
                    "status": "refused",
                    "reason": "conflict",
                    "details": {"error_code": "formal_state_conflict", "state": "invalid"}
                }),
            ),
        ] {
            let sock = cwd.join(format!("g3-{tag}.sock"));
            let _ = std::fs::remove_file(&sock);
            let listener = tokio::net::UnixListener::bind(&sock).unwrap();
            let prep_v = prep_grade_value.clone();
            let server = tokio::spawn(async move {
                let (mut s1, _) = listener.accept().await.unwrap();
                let _ = read_one_framed_json(&mut s1, MAX_DEFAULT_REQUEST_FRAME_BYTES).await;
                write_one_framed_json(&mut s1, &json!({"status": "complete", "value": prep_v}))
                    .await;
                let (mut s2, _) = listener.accept().await.unwrap();
                let _ = read_one_framed_json(&mut s2, MAX_DEFAULT_REQUEST_FRAME_BYTES).await;
                write_one_framed_json(&mut s2, &err_wire).await;
            });
            let err = grade_target_inner(
                GradeTargetInput {
                    socket: sock.to_string_lossy().into_owned(),
                    expected_authority_uid: uid,
                    credential_environment_key: GRADER_KEY.into(),
                    ticket_id: "ticket-grade-3".into(),
                    target_id: "target-grade-3".into(),
                },
                Duration::ZERO,
            )
            .await
            .unwrap_err();
            server.await.unwrap();
            match err {
                HostFailure::CodedOperatorRefusal(refusal) => {
                    assert_eq!(refusal.to_client_refusal(), expected_client);
                }
                other => panic!("expected coded refusal for {tag}, got {other:?}"),
            }
        }

        // 4) Missing socket on GradeTarget yields AuthorityUnavailable; malformed PrepareGradeResponse refuses with 0 CommitGrade.
        {
            let sock = cwd.join("g-badprep.sock");
            let _ = std::fs::remove_file(&sock);
            let listener = tokio::net::UnixListener::bind(&sock).unwrap();
            let server = tokio::spawn(async move {
                let (mut s1, _) = listener.accept().await.unwrap();
                let _ = read_one_framed_json(&mut s1, MAX_DEFAULT_REQUEST_FRAME_BYTES).await;
                write_one_framed_json(
                    &mut s1,
                    &json!({
                        "status": "complete",
                        "value": {
                            "candidate_execution_receipt_id": "exec-cand-1",
                            "baseline_execution_receipt_id": "exec-base-1",
                            "candidate_output_digest": "not-hex64",
                            "baseline_output_digest": evo_core::hash(b"base-out"),
                            "grader_digest": evo_core::hash(b"grader-spec"),
                        }
                    }),
                )
                .await;
            });
            let bad_prep_err = grade_target_inner(
                GradeTargetInput {
                    socket: sock.to_string_lossy().into_owned(),
                    expected_authority_uid: uid,
                    credential_environment_key: GRADER_KEY.into(),
                    ticket_id: "ticket-grade-badprep".into(),
                    target_id: "target-grade-badprep".into(),
                },
                Duration::ZERO,
            )
            .await
            .unwrap_err();
            server.await.unwrap();
            assert!(
                matches!(bad_prep_err, HostFailure::Engine(Error::Invalid(_))),
                "malformed PrepareGradeResponse must be rejected before CommitGrade, got {bad_prep_err:?}"
            );
        }
        // 4b) Malformed CommitGradeResponse (invalid ticket_lifecycle) is rejected by validate_shape.
        {
            let sock = cwd.join("g-badcommit.sock");
            let _ = std::fs::remove_file(&sock);
            let listener = tokio::net::UnixListener::bind(&sock).unwrap();
            let prep_v = prep_grade_value.clone();
            let server = tokio::spawn(async move {
                let (mut s1, _) = listener.accept().await.unwrap();
                let _ = read_one_framed_json(&mut s1, MAX_DEFAULT_REQUEST_FRAME_BYTES).await;
                write_one_framed_json(&mut s1, &json!({"status": "complete", "value": prep_v}))
                    .await;
                let (mut s2, _) = listener.accept().await.unwrap();
                let _ = read_one_framed_json(&mut s2, MAX_DEFAULT_REQUEST_FRAME_BYTES).await;
                write_one_framed_json(
                    &mut s2,
                    &json!({
                        "status": "complete",
                        "value": {
                            "grader_receipt_id": "bad receipt id with spaces",
                            "grade_capture_id": null,
                            "ticket_lifecycle": "running"
                        }
                    }),
                )
                .await;
            });
            let bad_commit_err = grade_target_inner(
                GradeTargetInput {
                    socket: sock.to_string_lossy().into_owned(),
                    expected_authority_uid: uid,
                    credential_environment_key: GRADER_KEY.into(),
                    ticket_id: "ticket-grade-badcommit".into(),
                    target_id: "target-grade-badcommit".into(),
                },
                Duration::ZERO,
            )
            .await
            .unwrap_err();
            server.await.unwrap();
            assert!(
                matches!(bad_commit_err, HostFailure::Engine(Error::Invalid(_))),
                "malformed CommitGradeResponse must fail validate_shape, got {bad_commit_err:?}"
            );
        }
        let missing = cwd.join("g-missing.sock");
        let err = grade_target_inner(
            GradeTargetInput {
                socket: missing.to_string_lossy().into_owned(),
                expected_authority_uid: uid,
                credential_environment_key: GRADER_KEY.into(),
                ticket_id: "ticket-grade-4".into(),
                target_id: "target-grade-4".into(),
            },
            Duration::ZERO,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, HostFailure::AuthorityUnavailable));

        // 5) SealBudget via Command::Operator (happy path + root_unresolved coded refusal).
        {
            let sock = cwd.join("seal.sock");
            let _ = std::fs::remove_file(&sock);
            let listener = tokio::net::UnixListener::bind(&sock).unwrap();
            let server = tokio::spawn(async move {
                let (mut s1, _) = listener.accept().await.unwrap();
                let req1 = read_one_framed_json(&mut s1, MAX_DEFAULT_REQUEST_FRAME_BYTES).await;
                assert_eq!(req1["command"]["operation"], "seal_budget");
                assert_eq!(req1["credential"], ADMIN_SECRET);
                write_one_framed_json(
                    &mut s1,
                    &json!({
                        "status": "complete",
                        "value": {
                            "sealed_at": 100,
                            "snapshot_digest": evo_core::hash(b"snap"),
                            "monetary_complete": true,
                            "call_count": 2
                        }
                    }),
                )
                .await;
                let (mut s2, _) = listener.accept().await.unwrap();
                let _req2 = read_one_framed_json(&mut s2, MAX_DEFAULT_REQUEST_FRAME_BYTES).await;
                write_one_framed_json(
                    &mut s2,
                    &json!({
                        "status": "refused",
                        "error": {
                            "schema_version": "rsia.formal_operator_refusal.v1",
                            "code": "formal_state_conflict",
                            "details": {"state": "root_unresolved"}
                        }
                    }),
                )
                .await;
            });
            let seal_cmd = FormalOperatorCommand::SealBudget {
                ticket_id: "ticket-seal-1".into(),
                reason: "episode-complete".into(),
            };
            let ok = operator(
                sock.to_string_lossy().into_owned(),
                uid,
                Some(ADMIN_KEY.into()),
                None,
                None,
                seal_cmd.clone(),
            )
            .await
            .unwrap();
            assert_eq!(ok["value"]["monetary_complete"], true);

            let err = operator(
                sock.to_string_lossy().into_owned(),
                uid,
                Some(ADMIN_KEY.into()),
                None,
                None,
                seal_cmd,
            )
            .await
            .unwrap_err();
            server.await.unwrap();
            match err {
                HostFailure::CodedOperatorRefusal(refusal) => {
                    assert_eq!(
                        refusal.to_client_refusal(),
                        json!({
                            "status": "refused",
                            "reason": "conflict",
                            "details": {"error_code": "formal_state_conflict", "state": "root_unresolved"}
                        })
                    );
                }
                other => panic!("expected root_unresolved, got {other:?}"),
            }
        }

        println!("{DONE}");
    }

    #[tokio::test]
    async fn capture_and_record_cost_e2e_happy_path_all_meter_failures_and_refusals() {
        const CHILD: &str = "RSIA_LOCAL_HOST_COST_CLIENT_CHILD";
        const SOCKET_KEY: &str = "RSIA_TEST_COST_CLIENT_SOCK_KEY";
        const SOCKET_SECRET: &str = "host-cost-socket-bearer-secret-32b!!";
        const METER_KEY: &str = "RSIA_TEST_COST_CLIENT_METER_KEY";
        const METER_SECRET: &str = "meter-bearer-secret-must-never-leak!";
        const WRONG_METER_KEY: &str = "RSIA_TEST_COST_CLIENT_WRONG_METER";
        const WRONG_METER_SECRET: &str = "wrong-meter-bearer-secret-32-bytes!!";
        const PROV_KEY: &str = "RSIA_TEST_COST_CLIENT_PROV_KEY";
        const PROV_SECRET: &str = "provider-api-secret-cost-guard-32b!!";
        const DONE: &str = "LOCAL-HOST-COST-CLIENT-OK";

        if std::env::var(CHILD).as_deref() != Ok("1") {
            use std::os::unix::fs::PermissionsExt;
            let directory = tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "local_host_execution_client_tests::capture_and_record_cost_e2e_happy_path_all_meter_failures_and_refusals",
                    "--nocapture",
                ])
                .current_dir(directory.path())
                .env(CHILD, "1")
                .env(SOCKET_KEY, SOCKET_SECRET)
                .env(METER_KEY, METER_SECRET)
                .env(WRONG_METER_KEY, WRONG_METER_SECRET)
                .env(PROV_KEY, PROV_SECRET)
                .output()
                .unwrap();
            assert!(
                output.status.success() && String::from_utf8_lossy(&output.stdout).contains(DONE),
                "{} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let uid = current_euid();
        let cwd = std::env::current_dir().unwrap();
        let expected_self = observe_current_formal_client_self().unwrap();

        let make_capture_value = |ticket_id: &str, meter_env_key: &str, meter_principal: &str| {
            let request_obj = json!({
                "schema_version": "rsia.episode_resource_measurement_request.v1",
                "namespace": "ns-cost-client",
                "ticket_id": ticket_id,
                "episode_id": "attempt-cost-1",
                "billing_scope": "billing-cost-1",
                "root_budget_id": "root-cost-1",
                "root_snapshot_digest": evo_core::hash(b"root-snap"),
                "host_registration_id": "formal-host-v3-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "call_count": 2,
                "dispatch_group_count": 1,
                "stage_totals": [],
            });
            let req_digest = evo_core::canonical_fingerprint(&request_obj).unwrap();
            json!({
                "request": request_obj,
                "request_digest": req_digest,
                "meter": {
                    "id": "meter-client-1",
                    "endpoint": "https://meter.fixture.invalid/v1/measure",
                    "credential_environment_key": meter_env_key,
                    "credential_principal": meter_principal,
                    "instrumentation_code_digest": evo_core::hash(b"meter-code"),
                }
            })
        };
        let meter_principal = evo_core::hash(METER_SECRET.as_bytes());
        let ok_record_envelope = |ticket_id: &str| {
            json!({
                "status": "complete",
                "value": {
                    "episode_cost_id": format!("formal-cost-{ticket_id}"),
                    "measurement_source_ids": [
                        format!("formal-meter-{ticket_id}-cpu"),
                        format!("formal-meter-{ticket_id}-storage"),
                        format!("formal-meter-{ticket_id}-history"),
                        format!("formal-meter-{ticket_id}-human"),
                        format!("formal-meter-{ticket_id}-gray_release"),
                    ]
                }
            })
        };
        let make_input = |sock: &std::path::Path, ticket_id: &str| CaptureAndRecordCostInput {
            socket: sock.to_string_lossy().into_owned(),
            expected_authority_uid: uid,
            credential_environment_key: SOCKET_KEY.into(),
            forbidden_secret_environment_keys: vec![PROV_KEY.into()],
            ticket_id: ticket_id.into(),
            profile_registration_id: "profile-reg-1".into(),
        };

        // 1) Happy path CaptureAndRecordCost (including a ~350 KiB valid JSON with quotes so
        //    escaped RecordCost frame stays <= 2 MiB; verifies meter gets ONLY meter secret and
        //    authority gets ONLY socket secret + live self-observation!).
        {
            let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = tcp.local_addr().unwrap();
            let meter_body = json!({
                "schema_version": "rsia.episode_resource_measurements.v1",
                "id": "meter-resp-1",
                "pad": "q".repeat(350_000),
            })
            .to_string();
            let meter_body_c = meter_body.clone();
            let meter_srv = tokio::spawn(async move {
                let (mut s, _) = tcp.accept().await.unwrap();
                let mut buf = vec![0u8; 64 * 1024];
                let n = s.read(&mut buf).await.unwrap();
                let req_text = String::from_utf8_lossy(&buf[..n]);
                assert!(req_text.contains(&format!("Bearer {METER_SECRET}")));
                assert!(!req_text.contains(SOCKET_SECRET));
                assert!(!req_text.contains(PROV_SECRET));
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    meter_body_c.len(),
                    meter_body_c
                );
                s.write_all(resp.as_bytes()).await.unwrap();
            });
            let sock = cwd.join("mc1.sock");
            let _ = std::fs::remove_file(&sock);
            let listener = tokio::net::UnixListener::bind(&sock).unwrap();
            let cap_v = make_capture_value("ticket-cost-1", METER_KEY, &meter_principal);
            let rec_v = ok_record_envelope("ticket-cost-1");
            let auth = tokio::spawn(async move {
                let (mut s1, _) = listener.accept().await.unwrap();
                let req1 = read_one_framed_json(&mut s1, MAX_DEFAULT_REQUEST_FRAME_BYTES).await;
                write_one_framed_json(&mut s1, &json!({"status": "complete", "value": cap_v}))
                    .await;
                let (mut s2, _) = listener.accept().await.unwrap();
                let req2 = read_one_framed_json(
                    &mut s2,
                    evo_engine::formal_authority::MAX_RECORD_COST_REQUEST_FRAME_BYTES,
                )
                .await;
                write_one_framed_json(&mut s2, &rec_v).await;
                (req1, req2)
            });

            let url = format!("http://{addr}/v1/measure");
            let mut stderr = Vec::new();
            let out = capture_and_record_cost_inner(
                make_input(&sock, "ticket-cost-1"),
                Duration::ZERO,
                Some((&url, Duration::from_secs(5))),
                &mut stderr,
            )
            .await
            .unwrap();
            let (req1, req2) = auth.await.unwrap();
            meter_srv.await.unwrap();
            assert_eq!(out["value"]["episode_cost_id"], "formal-cost-ticket-cost-1");
            assert_eq!(req1["command"]["operation"], "capture_cost");
            assert_eq!(
                req1["command"]["client_code_digest"],
                expected_self.code_digest
            );
            assert_eq!(req1["command"]["client_workspace"], expected_self.workspace);
            assert_eq!(req2["command"]["operation"], "record_cost");
            assert_eq!(
                req2["command"]["client_code_digest"],
                expected_self.code_digest
            );
            assert_eq!(req2["command"]["client_workspace"], expected_self.workspace);
            assert_eq!(
                req2["command"]["meter_response_utf8"].as_str(),
                Some(meter_body.as_str())
            );
            assert!(!serde_json::to_string(&req2).unwrap().contains(METER_SECRET));
            assert!(stderr.is_empty());
        }

        // 2) CaptureCost coded refusal (profile_registration_mismatch) -> ZERO meter HTTP hits, ZERO RecordCost!
        {
            let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = tcp.local_addr().unwrap();
            let meter_hits = Arc::new(AtomicUsize::new(0));
            let meter_hits_c = meter_hits.clone();
            let meter_srv = tokio::spawn(async move {
                if let Ok(Ok((_s, _))) =
                    tokio::time::timeout(Duration::from_millis(80), tcp.accept()).await
                {
                    meter_hits_c.fetch_add(1, Ordering::SeqCst);
                }
            });
            let sock = cwd.join("mc2.sock");
            let _ = std::fs::remove_file(&sock);
            let listener = tokio::net::UnixListener::bind(&sock).unwrap();
            let rec_hits = Arc::new(AtomicUsize::new(0));
            let rec_hits_c = rec_hits.clone();
            let auth = tokio::spawn(async move {
                let (mut s1, _) = listener.accept().await.unwrap();
                let _ = read_one_framed_json(&mut s1, MAX_DEFAULT_REQUEST_FRAME_BYTES).await;
                write_one_framed_json(
                    &mut s1,
                    &json!({
                        "status": "refused",
                        "error": {
                            "schema_version": "rsia.formal_operator_refusal.v1",
                            "code": "formal_state_conflict",
                            "details": {"state": "profile_registration_mismatch"}
                        }
                    }),
                )
                .await;
                if let Ok(Ok((_s2, _))) =
                    tokio::time::timeout(Duration::from_millis(80), listener.accept()).await
                {
                    rec_hits_c.fetch_add(1, Ordering::SeqCst);
                }
            });
            let url = format!("http://{addr}/v1/measure");
            let mut stderr = Vec::new();
            let err = capture_and_record_cost_inner(
                make_input(&sock, "ticket-cost-2"),
                Duration::ZERO,
                Some((&url, Duration::from_secs(5))),
                &mut stderr,
            )
            .await
            .unwrap_err();
            auth.await.unwrap();
            meter_srv.await.unwrap();
            assert_eq!(meter_hits.load(Ordering::SeqCst), 0);
            assert_eq!(rec_hits.load(Ordering::SeqCst), 0);
            assert!(stderr.is_empty());
            match err {
                HostFailure::CodedOperatorRefusal(refusal) => {
                    assert_eq!(
                        refusal.to_client_refusal(),
                        json!({
                            "status": "refused",
                            "reason": "conflict",
                            "details": {
                                "error_code": "formal_state_conflict",
                                "state": "profile_registration_mismatch"
                            }
                        })
                    );
                }
                other => panic!("expected profile_registration_mismatch, got {other:?}"),
            }
        }

        // 3) ALL meter failure classes -> ZERO RecordCost sent, Forbidden (exit 2), exact 1 sanitized stderr line
        //    containing ZERO body text and ZERO secrets!
        #[derive(Clone, Copy)]
        enum MeterFault {
            MissingEnv,
            SocketCredAlias,
            WrongDigest,
            Non2xx,
            Timeout,
            Over512KiB,
            NotJson,
            RawProviderSecret,
            RawSocketSecret,
            EscapedMeterSecretInId,
        }
        let faults = [
            (
                "missing_env",
                MeterFault::MissingEnv,
                "meter_credential_missing_or_digest_mismatch",
            ),
            (
                "alias",
                MeterFault::SocketCredAlias,
                "meter_credential_missing_or_digest_mismatch",
            ),
            (
                "wrong_digest",
                MeterFault::WrongDigest,
                "meter_credential_missing_or_digest_mismatch",
            ),
            ("non2xx", MeterFault::Non2xx, "http_non_2xx"),
            ("timeout", MeterFault::Timeout, "timeout"),
            ("over512k", MeterFault::Over512KiB, "body_over_524288_bytes"),
            ("not_json", MeterFault::NotJson, "body_not_json"),
            (
                "raw_prov_secret",
                MeterFault::RawProviderSecret,
                "body_contains_provider_key_or_meter_credential",
            ),
            (
                "raw_sock_secret",
                MeterFault::RawSocketSecret,
                "body_contains_provider_key_or_meter_credential",
            ),
            (
                "esc_meter_id",
                MeterFault::EscapedMeterSecretInId,
                "body_contains_provider_key_or_meter_credential",
            ),
        ];
        for (tag, fault, expected_kind) in faults {
            let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = tcp.local_addr().unwrap();
            let meter_srv = tokio::spawn(async move {
                match fault {
                    MeterFault::MissingEnv
                    | MeterFault::SocketCredAlias
                    | MeterFault::WrongDigest => {}
                    MeterFault::Non2xx => {
                        let (mut s, _) = tcp.accept().await.unwrap();
                        let mut buf = vec![0u8; 32 * 1024];
                        let _ = s.read(&mut buf).await;
                        let body = "secret-error-body-must-not-appear";
                        let resp = format!(
                            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    }
                    MeterFault::Timeout => {
                        let (mut s, _) = tcp.accept().await.unwrap();
                        let mut buf = vec![0u8; 32 * 1024];
                        let _ = s.read(&mut buf).await;
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        drop(s);
                    }
                    MeterFault::Over512KiB => {
                        let (mut s, _) = tcp.accept().await.unwrap();
                        let mut buf = vec![0u8; 32 * 1024];
                        let _ = s.read(&mut buf).await;
                        // Advertise 10 MiB, write 512 KiB + 1024 bytes, and hold open until
                        // the client aborts on the streaming chunk limit (not on timeout).
                        let prefix = format!("{{\"pad\":\"{}", "x".repeat(512 * 1024 + 1024));
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            10 * 1024 * 1024
                        );
                        let _ = s.write_all(header.as_bytes()).await;
                        let _ = s.write_all(prefix.as_bytes()).await;
                        let mut drain = [0u8; 16];
                        let _ =
                            tokio::time::timeout(Duration::from_millis(400), s.read(&mut drain))
                                .await;
                        drop(s);
                    }
                    MeterFault::NotJson => {
                        let (mut s, _) = tcp.accept().await.unwrap();
                        let mut buf = vec![0u8; 32 * 1024];
                        let _ = s.read(&mut buf).await;
                        let body = "not-json-raw-sentinel";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    }
                    MeterFault::RawProviderSecret => {
                        let (mut s, _) = tcp.accept().await.unwrap();
                        let mut buf = vec![0u8; 32 * 1024];
                        let _ = s.read(&mut buf).await;
                        let body =
                            json!({"id": "m1", "note": format!("oops {PROV_SECRET}")}).to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    }
                    MeterFault::RawSocketSecret => {
                        let (mut s, _) = tcp.accept().await.unwrap();
                        let mut buf = vec![0u8; 32 * 1024];
                        let _ = s.read(&mut buf).await;
                        let body = json!({"id": "m2", "note": format!("oops {SOCKET_SECRET}")})
                            .to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    }
                    MeterFault::EscapedMeterSecretInId => {
                        let (mut s, _) = tcp.accept().await.unwrap();
                        let mut buf = vec![0u8; 32 * 1024];
                        let _ = s.read(&mut buf).await;
                        let body = r#"{"id":"\u006deter-bearer-secret-must-never-leak!"}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    }
                }
            });

            let (env_key, principal) = match fault {
                MeterFault::MissingEnv => (
                    "RSIA_TEST_COST_NONEXISTENT_METER_KEY",
                    meter_principal.clone(),
                ),
                MeterFault::SocketCredAlias => {
                    (SOCKET_KEY, evo_core::hash(SOCKET_SECRET.as_bytes()))
                }
                MeterFault::WrongDigest => (WRONG_METER_KEY, meter_principal.clone()),
                _ => (METER_KEY, meter_principal.clone()),
            };
            let tid = format!("ticket-fault-{tag}");
            let cap_v = make_capture_value(&tid, env_key, &principal);
            let sock = cwd.join("mf.sock");
            let _ = std::fs::remove_file(&sock);
            let listener = tokio::net::UnixListener::bind(&sock).unwrap();
            let rec_hits = Arc::new(AtomicUsize::new(0));
            let rec_hits_c = rec_hits.clone();
            let auth = tokio::spawn(async move {
                let (mut s1, _) = listener.accept().await.unwrap();
                let _ = read_one_framed_json(&mut s1, MAX_DEFAULT_REQUEST_FRAME_BYTES).await;
                write_one_framed_json(&mut s1, &json!({"status": "complete", "value": cap_v}))
                    .await;
                if let Ok(Ok((_s2, _))) =
                    tokio::time::timeout(Duration::from_millis(80), listener.accept()).await
                {
                    rec_hits_c.fetch_add(1, Ordering::SeqCst);
                }
            });
            let url = format!("http://{addr}/v1/measure");
            let timeout = match fault {
                MeterFault::Timeout => Duration::from_millis(60),
                MeterFault::Over512KiB => Duration::from_millis(200),
                _ => Duration::from_secs(5),
            };
            let mut stderr = Vec::new();
            let err = capture_and_record_cost_inner(
                make_input(&sock, &tid),
                Duration::ZERO,
                Some((&url, timeout)),
                &mut stderr,
            )
            .await
            .unwrap_err();
            auth.await.unwrap();
            meter_srv.await.unwrap();
            assert!(
                matches!(err, HostFailure::Engine(Error::Forbidden)),
                "{tag}: meter failure must fail Forbidden, got {err:?}"
            );
            assert_eq!(
                rec_hits.load(Ordering::SeqCst),
                0,
                "{tag}: meter failure must send ZERO RecordCost"
            );
            assert_eq!(stderr.len(), 1, "{tag}: expected exact 1 stderr line");
            assert!(
                stderr[0].contains(&format!("failure_kind={expected_kind}")),
                "{tag}: stderr line was {}",
                stderr[0]
            );
            assert!(stderr[0].contains(&format!("ticket_id={tid}")));
            assert!(!stderr[0].contains('\n'));
            assert!(!stderr[0].contains(METER_SECRET));
            assert!(!stderr[0].contains(PROV_SECRET));
            assert!(!stderr[0].contains(SOCKET_SECRET));
            assert!(!stderr[0].contains("secret-error-body-must-not-appear"));
            assert!(!stderr[0].contains("not-json-raw-sentinel"));
        }

        // 4) RecordCost coded refusal (formal_idempotency_conflict) propagates exact client JSON.
        {
            let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = tcp.local_addr().unwrap();
            let meter_srv = tokio::spawn(async move {
                let (mut s, _) = tcp.accept().await.unwrap();
                let mut buf = vec![0u8; 32 * 1024];
                let _ = s.read(&mut buf).await;
                let body = r#"{"id":"m-idem"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
            let sock = cwd.join("mc4.sock");
            let _ = std::fs::remove_file(&sock);
            let listener = tokio::net::UnixListener::bind(&sock).unwrap();
            let cap_v = make_capture_value("ticket-cost-idem", METER_KEY, &meter_principal);
            let auth = tokio::spawn(async move {
                let (mut s1, _) = listener.accept().await.unwrap();
                let _ = read_one_framed_json(&mut s1, MAX_DEFAULT_REQUEST_FRAME_BYTES).await;
                write_one_framed_json(&mut s1, &json!({"status": "complete", "value": cap_v}))
                    .await;
                let (mut s2, _) = listener.accept().await.unwrap();
                let _ = read_one_framed_json(
                    &mut s2,
                    evo_engine::formal_authority::MAX_RECORD_COST_REQUEST_FRAME_BYTES,
                )
                .await;
                write_one_framed_json(
                    &mut s2,
                    &json!({
                        "status": "refused",
                        "error": {
                            "schema_version": "rsia.formal_operator_refusal.v1",
                            "code": "formal_idempotency_conflict"
                        }
                    }),
                )
                .await;
            });
            let url = format!("http://{addr}/v1/measure");
            let mut stderr = Vec::new();
            let err = capture_and_record_cost_inner(
                make_input(&sock, "ticket-cost-idem"),
                Duration::ZERO,
                Some((&url, Duration::from_secs(5))),
                &mut stderr,
            )
            .await
            .unwrap_err();
            auth.await.unwrap();
            meter_srv.await.unwrap();
            assert!(stderr.is_empty());
            match err {
                HostFailure::CodedOperatorRefusal(refusal) => {
                    assert_eq!(
                        refusal.to_client_refusal(),
                        json!({
                            "status": "refused",
                            "reason": "conflict",
                            "details": {"error_code": "formal_idempotency_conflict"}
                        })
                    );
                }
                other => panic!("expected formal_idempotency_conflict, got {other:?}"),
            }
        }

        // 5) Malformed CaptureCostResponse (non-https meter endpoint) fails validate_shape before contacting meter.
        {
            let sock = cwd.join("mc5.sock");
            let _ = std::fs::remove_file(&sock);
            let listener = tokio::net::UnixListener::bind(&sock).unwrap();
            let mut bad_cap = make_capture_value("ticket-cost-badcap", METER_KEY, &meter_principal);
            bad_cap["meter"]["endpoint"] = json!("http://insecure.meter.invalid/v1/measure");
            let auth = tokio::spawn(async move {
                let (mut s1, _) = listener.accept().await.unwrap();
                let _ = read_one_framed_json(&mut s1, MAX_DEFAULT_REQUEST_FRAME_BYTES).await;
                write_one_framed_json(&mut s1, &json!({"status": "complete", "value": bad_cap}))
                    .await;
            });
            let mut stderr = Vec::new();
            let err = capture_and_record_cost_inner(
                make_input(&sock, "ticket-cost-badcap"),
                Duration::ZERO,
                Some(("http://127.0.0.1:1/v1/measure", Duration::from_secs(1))),
                &mut stderr,
            )
            .await
            .unwrap_err();
            auth.await.unwrap();
            assert!(
                matches!(err, HostFailure::Engine(Error::Invalid(_))),
                "malformed CaptureCostResponse must fail validate_shape before meter call, got {err:?}"
            );
            assert!(stderr.is_empty());
        }

        // 6) Malformed RecordCostResponse (4 measurement_source_ids instead of 5) fails validate_shape.
        {
            let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = tcp.local_addr().unwrap();
            let meter_srv = tokio::spawn(async move {
                let (mut s, _) = tcp.accept().await.unwrap();
                let mut buf = vec![0u8; 32 * 1024];
                let _ = s.read(&mut buf).await;
                let body = r#"{"id":"m-badrec"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
            let sock = cwd.join("mc6.sock");
            let _ = std::fs::remove_file(&sock);
            let listener = tokio::net::UnixListener::bind(&sock).unwrap();
            let cap_v = make_capture_value("ticket-cost-badrec", METER_KEY, &meter_principal);
            let auth = tokio::spawn(async move {
                let (mut s1, _) = listener.accept().await.unwrap();
                let _ = read_one_framed_json(&mut s1, MAX_DEFAULT_REQUEST_FRAME_BYTES).await;
                write_one_framed_json(&mut s1, &json!({"status": "complete", "value": cap_v}))
                    .await;
                let (mut s2, _) = listener.accept().await.unwrap();
                let _ = read_one_framed_json(
                    &mut s2,
                    evo_engine::formal_authority::MAX_RECORD_COST_REQUEST_FRAME_BYTES,
                )
                .await;
                write_one_framed_json(
                    &mut s2,
                    &json!({
                        "status": "complete",
                        "value": {
                            "episode_cost_id": "formal-cost-badrec",
                            "measurement_source_ids": ["s1", "s2", "s3", "s4"]
                        }
                    }),
                )
                .await;
            });
            let url = format!("http://{addr}/v1/measure");
            let mut stderr = Vec::new();
            let err = capture_and_record_cost_inner(
                make_input(&sock, "ticket-cost-badrec"),
                Duration::ZERO,
                Some((&url, Duration::from_secs(5))),
                &mut stderr,
            )
            .await
            .unwrap_err();
            auth.await.unwrap();
            meter_srv.await.unwrap();
            assert!(
                matches!(err, HostFailure::Engine(Error::Invalid(_))),
                "malformed RecordCostResponse must fail validate_shape, got {err:?}"
            );
            assert!(stderr.is_empty());
        }

        println!("{DONE}");
    }

    #[tokio::test]
    async fn finalize_status_legacy_direct_db_refusal_and_authority_lock_conflict_e2e() {
        const CHILD: &str = "RSIA_LOCAL_HOST_FINALIZE_CLIENT_CHILD";
        const GRADER_KEY: &str = "RSIA_TEST_FIN_GRADER_KEY";
        const GRADER_SECRET: &str = "grader-finalize-socket-secret-32b!!";
        const HOST_KEY: &str = "RSIA_TEST_FIN_HOST_KEY";
        const HOST_SECRET: &str = "host-status-socket-secret-32-bytes!";
        const SERVING_KEY: &str = "RSIA_TEST_FIN_SERVING_KEY";
        const SERVING_SECRET: &str = "serving-engine-socket-secret-32b!!!";
        const DONE: &str = "LOCAL-HOST-FINALIZE-PURE-CLIENT-OK";

        if std::env::var(CHILD).as_deref() != Ok("1") {
            use std::os::unix::fs::PermissionsExt;
            let directory = tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "local_host_execution_client_tests::finalize_status_legacy_direct_db_refusal_and_authority_lock_conflict_e2e",
                    "--nocapture",
                ])
                .current_dir(directory.path())
                .env(CHILD, "1")
                .env(GRADER_KEY, GRADER_SECRET)
                .env(HOST_KEY, HOST_SECRET)
                .env(SERVING_KEY, SERVING_SECRET)
                .output()
                .unwrap();
            assert!(
                output.status.success() && String::from_utf8_lossy(&output.stdout).contains(DONE),
                "{} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let uid = current_euid();
        let cwd = std::fs::canonicalize(std::env::current_dir().unwrap()).unwrap();

        // 1) All five removed direct-DB commands MUST fail deserialization (plan2:AM-43, plan2:LC-05).
        let legacy_direct_db_payloads = [
            (
                "execute",
                json!({
                    "operation": "execute",
                    "database": "/tmp/never.sqlite3",
                    "namespace": "ns",
                    "actor": "host",
                    "provider_registration_id": "prov-1",
                    "task": {
                        "task_id": "t1",
                        "target_id": "target-1",
                        "side": "candidate",
                        "input_digest": evo_core::hash(b"in"),
                        "projection": {"instructions": [], "digest": evo_core::hash(b"p")}
                    },
                    "mandatory_context": "ctx",
                    "task_input_utf8": "input",
                    "billing_scope": "scope",
                    "currency": "USD",
                    "pricing_version": "p1",
                    "max_cost_micros": 100,
                    "lease_seconds": 60
                }),
            ),
            (
                "grade",
                json!({
                    "operation": "grade",
                    "database": "/tmp/never.sqlite3",
                    "namespace": "ns",
                    "actor": "grader",
                    "receipt_id": "r1",
                    "ticket_id": "t1",
                    "target_id": "target-1",
                    "candidate_execution_receipt_id": "c1",
                    "baseline_execution_receipt_id": "b1",
                    "issued_at_unix_seconds": 1
                }),
            ),
            (
                "cost",
                json!({
                    "operation": "cost",
                    "database": "/tmp/never.sqlite3",
                    "namespace": "ns",
                    "actor": "host",
                    "ticket_id": "t1",
                    "profile_registration_id": "prof-1",
                    "measurements": {
                        "cpu_cost_micros": 1,
                        "storage_cost_micros": 1,
                        "history_cost_micros": 1,
                        "human_review_cost_micros": 1,
                        "gray_release_cost_micros": 1
                    },
                    "sources": []
                }),
            ),
            (
                "capture_cost",
                json!({
                    "operation": "capture_cost",
                    "database": "/tmp/never.sqlite3",
                    "namespace": "ns",
                    "actor": "host",
                    "ticket_id": "t1",
                    "profile_registration_id": "prof-1"
                }),
            ),
            (
                "finalize",
                json!({
                    "operation": "finalize",
                    "database": "/tmp/never.sqlite3",
                    "namespace": "ns",
                    "actor": "grader",
                    "ticket_id": "t1"
                }),
            ),
        ];
        for (label, payload) in legacy_direct_db_payloads {
            let bytes = serde_json::to_vec(&payload).unwrap();
            assert!(
                serde_json::from_slice::<Command>(&bytes).is_err(),
                "legacy direct-DB operation `{label}` must be removed from Command"
            );
        }

        // 2) Pure-socket Finalize via Command::Operator (happy path, expected_command_sha256,
        //    coded refusals seal_missing / cost_missing / invalid, and AuthorityUnavailable).
        {
            let sock = cwd.join("fin1.sock");
            let _ = std::fs::remove_file(&sock);
            let listener = tokio::net::UnixListener::bind(&sock).unwrap();
            let fin_cmd = FormalOperatorCommand::Finalize {
                ticket_id: "ticket-fin-1".into(),
            };
            let fin_sha = evo_core::canonical_fingerprint(&fin_cmd).unwrap();
            let report_digest = evo_core::hash(b"verified-formal-report");
            let report_digest_c = report_digest.clone();
            let server = tokio::spawn(async move {
                let (mut s1, _) = listener.accept().await.unwrap();
                let req1 = read_one_framed_json(&mut s1, MAX_DEFAULT_REQUEST_FRAME_BYTES).await;
                assert_eq!(req1["credential"], GRADER_SECRET);
                assert_eq!(req1["command"]["operation"], "finalize");
                assert_eq!(req1["command"]["ticket_id"], "ticket-fin-1");
                write_one_framed_json(
                    &mut s1,
                    &json!({
                        "status": "complete",
                        "value": {
                            "report_id": "formal-report-ticket-fin-1",
                            "report_digest": report_digest_c,
                            "environment_signature_id": "envsig-1541fa69cc5c9de3e578161080e10aa3"
                        }
                    }),
                )
                .await;
                for state in ["seal_missing", "cost_missing", "invalid"] {
                    let (mut s, _) = listener.accept().await.unwrap();
                    let _ = read_one_framed_json(&mut s, MAX_DEFAULT_REQUEST_FRAME_BYTES).await;
                    write_one_framed_json(
                        &mut s,
                        &json!({
                            "status": "refused",
                            "error": {
                                "schema_version": "rsia.formal_operator_refusal.v1",
                                "code": "formal_state_conflict",
                                "details": {"state": state}
                            }
                        }),
                    )
                    .await;
                }
            });

            let ok = operator(
                sock.to_string_lossy().into_owned(),
                uid,
                Some(GRADER_KEY.into()),
                None,
                Some(fin_sha),
                fin_cmd.clone(),
            )
            .await
            .unwrap();
            assert_eq!(ok["value"]["report_id"], "formal-report-ticket-fin-1");
            assert_eq!(ok["value"]["report_digest"], report_digest);
            assert_eq!(
                ok["value"]["environment_signature_id"],
                "envsig-1541fa69cc5c9de3e578161080e10aa3"
            );

            for state in ["seal_missing", "cost_missing", "invalid"] {
                let err = operator(
                    sock.to_string_lossy().into_owned(),
                    uid,
                    Some(GRADER_KEY.into()),
                    None,
                    None,
                    fin_cmd.clone(),
                )
                .await
                .unwrap_err();
                match err {
                    HostFailure::CodedOperatorRefusal(refusal) => {
                        assert_eq!(
                            refusal.to_client_refusal(),
                            json!({
                                "status": "refused",
                                "reason": "conflict",
                                "details": {"error_code": "formal_state_conflict", "state": state}
                            })
                        );
                    }
                    other => panic!("expected coded refusal {state}, got {other:?}"),
                }
            }
            server.await.unwrap();

            let unavail = operator(
                cwd.join("fin-missing.sock").to_string_lossy().into_owned(),
                uid,
                Some(GRADER_KEY.into()),
                None,
                None,
                fin_cmd,
            )
            .await
            .unwrap_err();
            assert!(matches!(unavail, HostFailure::AuthorityUnavailable));
        }

        // 3) Pure-socket Status via Command::Operator (happy path read-only response).
        {
            let sock = cwd.join("st1.sock");
            let _ = std::fs::remove_file(&sock);
            let listener = tokio::net::UnixListener::bind(&sock).unwrap();
            let status_cmd = FormalOperatorCommand::Status {
                ticket_id: Some("ticket-fin-1".into()),
                pointer_profile_id: Some("profile-1".into()),
            };
            let server = tokio::spawn(async move {
                let (mut s1, _) = listener.accept().await.unwrap();
                let req = read_one_framed_json(&mut s1, MAX_DEFAULT_REQUEST_FRAME_BYTES).await;
                assert_eq!(req["credential"], HOST_SECRET);
                assert_eq!(req["command"]["operation"], "status");
                write_one_framed_json(
                    &mut s1,
                    &json!({
                        "status": "complete",
                        "value": {
                            "serving_principal_uid": uid,
                            "uid_bindings": {
                                "engine": uid,
                                "host": uid + 1,
                                "grader": uid + 2,
                                "administrator": uid + 3
                            },
                            "ticket": {
                                "ticket_id": "ticket-fin-1",
                                "lifecycle": "complete_batch",
                                "root_sealed": true,
                                "cost_recorded": true,
                                "report_id": "formal-report-ticket-fin-1"
                            },
                            "pointer": {
                                "profile_id": "profile-1",
                                "pointer_epoch": 2,
                                "active_release_id": "rel-2"
                            }
                        }
                    }),
                )
                .await;
            });
            let out = operator(
                sock.to_string_lossy().into_owned(),
                uid,
                Some(HOST_KEY.into()),
                None,
                None,
                status_cmd,
            )
            .await
            .unwrap();
            server.await.unwrap();
            assert_eq!(out["value"]["serving_principal_uid"], uid);
            assert_eq!(out["value"]["ticket"]["lifecycle"], "complete_batch");
            assert_eq!(out["value"]["pointer"]["pointer_epoch"], 2);
        }

        // 4) Real Authority (serve_owned) lock conflict zero-mutation + real Unix socket
        //    SO_PEERCRED formal_peer_role_mismatch & clean lock release (plan2:LC-05).
        {
            use evo_core::contract::{
                HostCapabilities, SYSTEM_SNAPSHOT_SCHEMA_V3, SystemSnapshotV3, TOOL_SOURCE_SCHEMA,
                ToolSourceV1,
            };
            use evo_engine::data_directory_lock::DataDirectoryLock;
            use evo_engine::formal_authority::{
                HOST_SCHEMA_V3, LoadedRegisteredFormalHost, PRINCIPALS_SCHEMA,
                RegisteredFormalHostV3, RegisteredPrincipal, RegisteredPrincipalSet,
                ServingPrincipal,
            };
            let self_obs = observe_current_formal_client_self().unwrap();
            let mut other_uids = (20_001_u32..).filter(|u| *u != uid);
            let (host_uid, grader_uid, admin_uid) = (
                other_uids.next().unwrap(),
                other_uids.next().unwrap(),
                other_uids.next().unwrap(),
            );
            let host_sock_secret = "v3-host-socket-secret-32-bytes-0001";
            let grader_sock_secret = "v3-grader-socket-secret-32-bytes-01";
            let admin_sock_secret = "v3-admin-socket-secret-32-bytes-001";
            let worker_sock_secret = "v3-worker-socket-secret-32-bytes-01";
            let host_provider_principal = evo_core::hash(b"v3-provider-api-secret-distinct");
            let mut principals = RegisteredPrincipalSet {
                id: String::new(),
                schema_version: PRINCIPALS_SCHEMA.into(),
                namespace: "ns-pure".into(),
                host_registration_id: String::new(),
                version: 1,
                host: RegisteredPrincipal {
                    uid: host_uid,
                    actor: "formal-host".into(),
                    principal: host_provider_principal.clone(),
                    credential_digest: evo_core::hash(host_sock_secret.as_bytes()),
                },
                grader: RegisteredPrincipal {
                    uid: grader_uid,
                    actor: "formal-grader".into(),
                    principal: evo_core::hash(b"grader-principal-id"),
                    credential_digest: evo_core::hash(grader_sock_secret.as_bytes()),
                },
                administrator: RegisteredPrincipal {
                    uid: admin_uid,
                    actor: "formal-admin".into(),
                    principal: evo_core::hash(b"admin-principal-id"),
                    credential_digest: evo_core::hash(admin_sock_secret.as_bytes()),
                },
                worker: RegisteredPrincipal {
                    uid,
                    actor: "formal-worker".into(),
                    principal: evo_core::hash(b"worker-principal-id"),
                    credential_digest: evo_core::hash(worker_sock_secret.as_bytes()),
                },
            };
            let cred_binding = principals.credential_binding_digest_v2().unwrap();
            let mut v3_host = RegisteredFormalHostV3 {
                id: String::new(),
                schema_version: HOST_SCHEMA_V3.into(),
                namespace: "ns-pure".into(),
                host_id: "formal-local-host".into(),
                host_version: "3.0.0".into(),
                code_digest: evo_core::hash(b"host-bin"),
                grader_code_digest: evo_core::hash(b"grader-bin"),
                host_uid,
                grader_uid,
                administrator_uid: admin_uid,
                host_workspace: "/tmp/distinct-host-ws".into(),
                grader_workspace: "/tmp/distinct-grader-ws".into(),
                grader_credential_environment_key: "RSIA_UNUSED_GRADER_KEY".into(),
                host_principal: principals.host.principal.clone(),
                grader_principal: principals.grader.principal.clone(),
                administrator_principal: principals.administrator.principal.clone(),
                worker_principal: principals.worker.principal.clone(),
                credential_binding_digest: cred_binding,
                isolated_workspace_digest: evo_core::hash(b"host-ws-digest"),
                grader_workspace_digest: evo_core::hash(b"grader-ws-digest"),
                snapshot: SystemSnapshotV3 {
                    schema_version: SYSTEM_SNAPSHOT_SCHEMA_V3.into(),
                    profile_id: "profile-pure".into(),
                    host_id: "formal-local-host".into(),
                    host_version: "3.0.0".into(),
                    model_id: "model-pure".into(),
                    tools: vec![],
                    mandatory_context_digest: evo_core::hash(b"mandatory-context"),
                    tool_source: ToolSourceV1 {
                        schema_version: TOOL_SOURCE_SCHEMA.into(),
                        domain: "registered_chat_wire_v1_adapter".into(),
                        producer_id: "evo-engine.RegisteredExternalTransport".into(),
                        producer_version: "rsia.chat_wire_v1.native_tool_contract.v1".into(),
                        definitions: vec![],
                    },
                },
                capabilities: HostCapabilities {
                    available: Default::default(),
                    granted: Default::default(),
                },
                host_surface_digest: evo_core::hash(b"surface"),
                adapter_digest: evo_core::hash(b"adapter"),
                authorized_by: "formal-admin".into(),
                serving_principal: ServingPrincipal {
                    uid,
                    actor: "formal-serving".into(),
                    code_digest: self_obs.code_digest,
                    workspace: self_obs.workspace,
                    principal: evo_core::hash(SERVING_SECRET.as_bytes()),
                    credential_environment_key: SERVING_KEY.into(),
                },
            };
            v3_host.id = v3_host.recompute_id().unwrap();
            principals.host_registration_id = v3_host.id.clone();
            principals.id = format!("formal-principals-{}", v3_host.id);
            principals.validate_serving_host(&v3_host).unwrap();
            let loaded_host = LoadedRegisteredFormalHost::from(v3_host);

            let data_dir = cwd.join("auth-data");
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&data_dir)
                .unwrap();
            let sock_dir = cwd.join("auth-sock");
            std::fs::DirBuilder::new()
                .mode(0o750)
                .create(&sock_dir)
                .unwrap();
            std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o750)).unwrap();
            let db = data_dir.join("formal.sqlite3");
            let sock = sock_dir.join("a.sock");
            let sentinel = data_dir.join("sentinel");
            std::fs::write(&sentinel, b"live-writer-sentinel").unwrap();

            // 4a) Active lock conflict: authority refuses with Conflict and zero mutation.
            let held_lock = DataDirectoryLock::acquire(&db).unwrap();
            let conflict_err = authority(
                db.to_string_lossy().into_owned(),
                loaded_host.clone(),
                principals.clone(),
                sock.to_string_lossy().into_owned(),
                1,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(conflict_err, Error::Conflict(_)),
                "locked data directory must refuse Authority with Conflict, got {conflict_err:?}"
            );
            assert!(!db.exists());
            assert!(!sock.exists());
            assert_eq!(std::fs::read(&sentinel).unwrap(), b"live-writer-sentinel");
            drop(held_lock);

            // 4b) Lock released -> Authority serves 1 real Unix connection; same-UID client
            //     (UID_ENGINE == worker.uid) sending Status receives formal_peer_role_mismatch
            //     over real SO_PEERCRED, and Authority drains, removes socket, closes Store,
            //     and releases .rsia.lock cleanly.
            let db_s = db.to_string_lossy().into_owned();
            let sock_s = sock.to_string_lossy().into_owned();
            let auth_task =
                tokio::spawn(
                    async move { authority(db_s, loaded_host, principals, sock_s, 1).await },
                );
            let deadline = Instant::now() + Duration::from_secs(5);
            while !sock.exists() {
                assert!(
                    Instant::now() < deadline,
                    "Authority did not bind Unix socket in time"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let peer_err = operator(
                sock.to_string_lossy().into_owned(),
                uid,
                Some(HOST_KEY.into()),
                None,
                None,
                FormalOperatorCommand::Status {
                    ticket_id: None,
                    pointer_profile_id: None,
                },
            )
            .await
            .unwrap_err();
            match peer_err {
                HostFailure::CodedOperatorRefusal(refusal) => {
                    assert_eq!(
                        refusal.to_client_refusal(),
                        json!({
                            "status": "refused",
                            "reason": "conflict",
                            "details": {"error_code": "formal_peer_role_mismatch"}
                        })
                    );
                }
                other => panic!(
                    "expected formal_peer_role_mismatch over real SO_PEERCRED, got {other:?}"
                ),
            }
            let summary = auth_task.await.unwrap().unwrap();
            assert_eq!(summary["completed"], 0);
            assert_eq!(summary["refused"], 1);
            assert!(!sock.exists(), "Authority must unlink socket on drain");
            let reacquired = DataDirectoryLock::acquire(&db).unwrap();
            drop(reacquired);
        }

        println!("{DONE}");
    }

    /// `plan2:H2-12` (9): loopback mock model server refuses at least 2 TCP
    /// connections before accepting 1 request (succeeds with exactly 1 request
    /// received by the server), and server disconnects immediately after
    /// reading the request (client submits `failed` with 0 retries).
    #[tokio::test]
    async fn h2_12_part9_provider_refuses_twice_then_accepts_once_and_post_write_disconnect() {
        const CHILD: &str = "RSIA_H212_P9_CLIENT_CHILD";
        const SOCKET_KEY: &str = "RSIA_H212_P9_SOCK_KEY";
        const SOCKET_SECRET: &str = "h212-p9-socket-secret-32-bytes-01!";
        const PROV_KEY: &str = "RSIA_H212_P9_PROV_KEY";
        const PROV_SECRET: &str = "h212-p9-provider-secret-32-bytes!!";
        const DONE: &str = "H212_P9_CLIENT_OK";

        if std::env::var(CHILD).as_deref() != Ok("1") {
            use std::os::unix::fs::PermissionsExt;
            let directory = tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "local_host_execution_client_tests::h2_12_part9_provider_refuses_twice_then_accepts_once_and_post_write_disconnect",
                    "--nocapture",
                ])
                .current_dir(directory.path())
                .env(CHILD, "1")
                .env(SOCKET_KEY, SOCKET_SECRET)
                .env(PROV_KEY, PROV_SECRET)
                .output()
                .unwrap();
            assert!(
                output.status.success() && String::from_utf8_lossy(&output.stdout).contains(DONE),
                "{} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let uid = current_euid();
        let cwd = std::env::current_dir().unwrap();
        let prov = sample_provider_v3(PROV_KEY, PROV_SECRET);
        let projection = RunProjection {
            bundle_digest: evo_core::hash(b"bundle-p9"),
            instructions: vec!["solve task".into()],
            tools: vec![],
        };
        let projected = project_formal_chat_v1("ctx-p9", &projection, "task-p9", &prov).unwrap();

        // 1) Refuses >= 2 TCP connect attempts, then accepts 1 request -> succeeds & server sees 1 hit.
        {
            let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = probe.local_addr().unwrap();
            drop(probe);
            let hits = Arc::new(AtomicUsize::new(0));
            let hits_c = hits.clone();
            let server = tokio::spawn(async move {
                // With 120ms backoff: attempt 0 at t~0ms (refused), attempt 1 at t~120ms (refused),
                // bind at t=190ms so attempt 2 at t~240ms succeeds (>= 2 refused connects)!
                tokio::time::sleep(Duration::from_millis(190)).await;
                let tcp = tokio::net::TcpListener::bind(addr).await.unwrap();
                let (mut s, _) = tokio::time::timeout(Duration::from_secs(3), tcp.accept())
                    .await
                    .expect("expected pre-write retry to connect")
                    .unwrap();
                hits_c.fetch_add(1, Ordering::SeqCst);
                let mut buf = vec![0u8; 64 * 1024];
                let _ = s.read(&mut buf).await.unwrap();
                let body = json!({
                    "id": "chatcmpl-p9-retry-twice",
                    "model": "model-client-v1",
                    "choices": [{"message": {"role": "assistant", "content": "{\"answer\":\"ok\"}"}}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 5}
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                s.write_all(resp.as_bytes()).await.unwrap();
            });
            let url = format!("http://{addr}/v1/chat/completions");
            let (outcome, attempts) = send_provider_request_with_pre_write_retries(
                &prov,
                PROV_SECRET,
                &projected,
                Duration::from_millis(120),
                Some(&url),
            )
            .await;
            server.await.unwrap();
            assert!(
                matches!(outcome, ProviderCallOutcome::Body(_)),
                "expected Body after >=2 refused connects, got {outcome:?}"
            );
            assert!(
                (3..=6).contains(&attempts),
                "expected >=2 refused attempts + 1 success (3..=6), got {attempts}"
            );
            assert_eq!(hits.load(Ordering::SeqCst), 1);
        }

        // 2) Server accepts connection, reads request bytes, and drops TCP immediately ->
        //    client submits CommitExecution(Failed) with ZERO retries (exact 1 server hit).
        {
            let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = tcp.local_addr().unwrap();
            let hits = Arc::new(AtomicUsize::new(0));
            let hits_c = hits.clone();
            let server = tokio::spawn(async move {
                let (mut s, _) = tcp.accept().await.unwrap();
                hits_c.fetch_add(1, Ordering::SeqCst);
                let mut buf = vec![0u8; 64 * 1024];
                let _ = s.read(&mut buf).await;
                drop(s);
                if let Ok(Ok((_s2, _))) =
                    tokio::time::timeout(Duration::from_millis(150), tcp.accept()).await
                {
                    hits_c.fetch_add(1, Ordering::SeqCst);
                }
            });
            let sock = cwd.join("p9-disconnect.sock");
            let prep_val = json!({
                "call_id": "formal-call-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "dispatch_id": "disp-p9-disconnect",
                "new_dispatch": true,
                "projection": projection,
                "model_digest": prov.model_digest,
                "provider_registration": prov,
            });
            let failed_commit = json!({
                "status": "complete",
                "value": {
                    "receipt_id": null,
                    "capture_id": null,
                    "call_state": "uncertain",
                    "response_usable": null,
                    "block_reason": null
                }
            });
            let _ = std::fs::remove_file(&sock);
            let listener = tokio::net::UnixListener::bind(&sock).unwrap();
            let auth = tokio::spawn(async move {
                let (mut s1, _) = listener.accept().await.unwrap();
                let req1 = read_one_framed_json(&mut s1, MAX_DEFAULT_REQUEST_FRAME_BYTES).await;
                write_one_framed_json(&mut s1, &json!({"status": "complete", "value": prep_val}))
                    .await;
                let (mut s2, _) = listener.accept().await.unwrap();
                let req2 =
                    read_one_framed_json(&mut s2, MAX_COMMIT_EXECUTION_REQUEST_FRAME_BYTES).await;
                write_one_framed_json(&mut s2, &failed_commit).await;
                (req1, req2)
            });
            let url = format!("http://{addr}/v1/chat/completions");
            let mut stderr = Vec::new();
            let out = execute_task_inner(
                ExecuteTaskInput {
                    socket: sock.to_string_lossy().into_owned(),
                    expected_authority_uid: uid,
                    credential_environment_key: SOCKET_KEY.into(),
                    forbidden_secret_environment_keys: vec![],
                    ticket_id: "ticket-p9-disc".into(),
                    target_id: "target-p9-disc".into(),
                    side: evo_engine::streaming_evaluator::ExecutionSide::Candidate,
                    mandatory_context: "ctx-p9".into(),
                    task_input_utf8: "task-p9".into(),
                    max_cost_micros: 50,
                    lease_seconds: 3_600,
                },
                Duration::ZERO,
                Duration::ZERO,
                Some(&url),
                &mut stderr,
            )
            .await
            .unwrap();
            let (_req1, req2) = auth.await.unwrap();
            server.await.unwrap();
            assert_eq!(out["value"]["call_state"], "uncertain");
            assert_eq!(req2["command"]["outcome"]["kind"], "failed");
            assert_eq!(hits.load(Ordering::SeqCst), 1);
        }

        println!("{DONE}");
    }

    #[tokio::test]
    async fn lc_05_client_authority_uid_zero_leak_ancestor_and_lock_release_status() {
        const CHILD: &str = "RSIA_FLH_LC05_CHILD";
        const WORKER_CLIENT_SOCK: &str = "RSIA_FLH_LC05_CLIENT_SOCK";
        const SOCKET_KEY: &str = "RSIA_FLH_LC05_SOCKET_KEY";
        const SERVING_KEY: &str = "RSIA_FLH_LC05_SERVING_KEY";
        const WORKER_KEY: &str = "RSIA_FLH_LC05_WORKER_KEY";
        const METER_KEY: &str = "RSIA_FLH_LC05_METER_KEY";
        const SOCKET_SECRET: &str = "flh-lc05-socket-secret-32-bytes-00001";
        const SERVING_SECRET: &str = "flh-lc05-serving-secret-32-bytes-0001";
        const WORKER_SECRET: &str = "flh-lc05-worker-secret-32-bytes-00001";
        const METER_SECRET: &str = "flh-lc05-meter-secret-32-bytes-000001";
        const DONE: &str = "FLH-LC05-OK";

        // Distinct-PID child mode used to issue real Unix-socket exchanges against live serve_owned:
        // 1) Status as UID_ENGINE (worker UID, not Host/Evaluator/Admin) -> formal_peer_role_mismatch.
        // 2) StageByReference as UID_ENGINE (Role::Worker) -> passes SO_PEERCRED & reaches registration_not_latest.
        if let Ok(sock_path) = std::env::var(WORKER_CLIENT_SOCK) {
            let uid = current_euid();
            for _ in 0..100 {
                if std::path::Path::new(&sock_path).exists() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let status_err = operator(
                sock_path.clone(),
                uid,
                Some(WORKER_KEY.into()),
                None,
                None,
                FormalOperatorCommand::Status {
                    ticket_id: None,
                    pointer_profile_id: None,
                },
            )
            .await
            .unwrap_err();
            let status_json = match status_err {
                HostFailure::CodedOperatorRefusal(refusal) => refusal.to_client_refusal(),
                other => {
                    panic!("expected CodedOperatorRefusal formal_peer_role_mismatch, got {other:?}")
                }
            };
            let stage_err = operator(
                sock_path,
                uid,
                Some(WORKER_KEY.into()),
                None,
                None,
                FormalOperatorCommand::StageByReference {
                    request: evo_engine::formal_authority::StageByReferenceRequest {
                        schema_version: evo_engine::formal_authority::STAGE_BY_REFERENCE_SCHEMA
                            .into(),
                        candidate_id: "missing-cand-flh".into(),
                        bundle_digest: evo_core::hash(b"missing-bundle-flh"),
                    },
                },
            )
            .await
            .unwrap_err();
            let stage_json = match stage_err {
                HostFailure::CodedOperatorRefusal(refusal) => refusal.to_client_refusal(),
                other => {
                    panic!("expected CodedOperatorRefusal registration_not_latest, got {other:?}")
                }
            };
            println!(
                "CHILD_EXCHANGES={}",
                serde_json::json!({"status": status_json, "stage": stage_json})
            );
            return;
        }

        if std::env::var(CHILD).as_deref() != Ok("1") {
            use std::os::unix::fs::PermissionsExt;
            let directory = tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "local_host_execution_client_tests::lc_05_client_authority_uid_zero_leak_ancestor_and_lock_release_status",
                    "--nocapture",
                ])
                .current_dir(directory.path())
                .env(CHILD, "1")
                .env(SOCKET_KEY, SOCKET_SECRET)
                .env(SERVING_KEY, SERVING_SECRET)
                .env(WORKER_KEY, WORKER_SECRET)
                .env(METER_KEY, METER_SECRET)
                .output()
                .unwrap();
            assert!(
                output.status.success() && String::from_utf8_lossy(&output.stdout).contains(DONE),
                "{} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        use tokio::io::AsyncReadExt;
        let uid = current_euid();
        let wrong_authority_uid = uid.wrapping_add(1);
        let cwd = std::env::current_dir().unwrap();

        // 1) Client-side authority UID verification sends ZERO bytes (zero credential leakage)
        //    across all four client modes when peer_cred().uid() != expected_authority_uid.
        let rogue_sock = cwd.join("rogue-auth.sock");
        let listener = tokio::net::UnixListener::bind(&rogue_sock).unwrap();
        let rogue_server = tokio::spawn(async move {
            let mut received_per_conn = Vec::new();
            for _ in 0..4 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap();
                buf.truncate(n);
                received_per_conn.push(buf);
                drop(stream);
            }
            received_per_conn
        });

        let op_err = operator(
            rogue_sock.to_string_lossy().into_owned(),
            wrong_authority_uid,
            Some(SOCKET_KEY.into()),
            None,
            None,
            FormalOperatorCommand::Status {
                ticket_id: None,
                pointer_profile_id: None,
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(op_err, HostFailure::Engine(Error::Forbidden)),
            "operator wrong authority UID must fail Forbidden, got {op_err:?}"
        );

        let mut stderr = Vec::new();
        let exec_err = execute_task_inner(
            ExecuteTaskInput {
                socket: rogue_sock.to_string_lossy().into_owned(),
                expected_authority_uid: wrong_authority_uid,
                credential_environment_key: SOCKET_KEY.into(),
                forbidden_secret_environment_keys: vec![],
                ticket_id: "ticket-rogue".into(),
                target_id: "target-rogue".into(),
                side: evo_engine::streaming_evaluator::ExecutionSide::Candidate,
                mandatory_context: "ctx".into(),
                task_input_utf8: "input".into(),
                max_cost_micros: 10,
                lease_seconds: 3_600,
            },
            Duration::ZERO,
            Duration::ZERO,
            None,
            &mut stderr,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(exec_err, HostFailure::Engine(Error::Forbidden)),
            "execute_task wrong authority UID must fail Forbidden, got {exec_err:?}"
        );

        let grade_err = grade_target_inner(
            GradeTargetInput {
                socket: rogue_sock.to_string_lossy().into_owned(),
                expected_authority_uid: wrong_authority_uid,
                credential_environment_key: SOCKET_KEY.into(),
                ticket_id: "ticket-rogue".into(),
                target_id: "target-rogue".into(),
            },
            Duration::ZERO,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(grade_err, HostFailure::Engine(Error::Forbidden)),
            "grade_target wrong authority UID must fail Forbidden, got {grade_err:?}"
        );

        let mut cost_stderr = Vec::new();
        let cost_err = capture_and_record_cost_inner(
            CaptureAndRecordCostInput {
                socket: rogue_sock.to_string_lossy().into_owned(),
                expected_authority_uid: wrong_authority_uid,
                credential_environment_key: SOCKET_KEY.into(),
                forbidden_secret_environment_keys: vec![],
                ticket_id: "ticket-rogue".into(),
                profile_registration_id: "prof-rogue".into(),
            },
            Duration::ZERO,
            None,
            &mut cost_stderr,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(cost_err, HostFailure::Engine(Error::Forbidden)),
            "capture_and_record_cost wrong authority UID must fail Forbidden, got {cost_err:?}"
        );

        let received_per_conn = rogue_server.await.unwrap();
        assert_eq!(received_per_conn.len(), 4);
        for (idx, bytes) in received_per_conn.iter().enumerate() {
            assert!(
                bytes.is_empty(),
                "client mode #{idx} must transmit 0 bytes on authority UID mismatch, got {} bytes",
                bytes.len()
            );
        }
        let _ = std::fs::remove_file(&rogue_sock);

        // 2) Authority (serve_owned) rejects insecure grandparent ancestor before opening DB,
        //    rejects .rsia.lock conflict with zero DB files created, and after lock release
        //    serves a real distinct-PID worker Status over the live Unix socket (plan2:LC-05(3)).
        use evo_core::contract::{
            HostCapabilities, SYSTEM_SNAPSHOT_SCHEMA_V3, SystemSnapshotV3, TOOL_SOURCE_SCHEMA,
            ToolSourceV1,
        };
        use evo_engine::data_directory_lock::DataDirectoryLock;
        use evo_engine::formal_authority::{
            HOST_SCHEMA_V3, LoadedRegisteredFormalHost, PRINCIPALS_SCHEMA, RegisteredFormalHostV3,
            RegisteredPrincipal, RegisteredPrincipalSet, ServingPrincipal,
        };
        let self_obs = observe_current_formal_client_self().unwrap();
        let mut other_uids = (30_001_u32..).filter(|u| *u != uid);
        let (host_uid, grader_uid, admin_uid) = (
            other_uids.next().unwrap(),
            other_uids.next().unwrap(),
            other_uids.next().unwrap(),
        );
        let mut principals = RegisteredPrincipalSet {
            id: String::new(),
            schema_version: PRINCIPALS_SCHEMA.into(),
            namespace: "ns-lc05".into(),
            host_registration_id: String::new(),
            version: 1,
            host: RegisteredPrincipal {
                uid: host_uid,
                actor: "formal-host".into(),
                principal: evo_core::hash(b"lc05-provider-principal"),
                credential_digest: evo_core::hash(SOCKET_SECRET.as_bytes()),
            },
            grader: RegisteredPrincipal {
                uid: grader_uid,
                actor: "formal-grader".into(),
                principal: evo_core::hash(b"lc05-grader-principal"),
                credential_digest: evo_core::hash(b"lc05-grader-secret-32-bytes-00001"),
            },
            administrator: RegisteredPrincipal {
                uid: admin_uid,
                actor: "formal-admin".into(),
                principal: evo_core::hash(b"lc05-admin-principal"),
                credential_digest: evo_core::hash(b"lc05-admin-secret-32-bytes-000001"),
            },
            worker: RegisteredPrincipal {
                uid,
                actor: "formal-worker".into(),
                principal: evo_core::hash(b"lc05-worker-principal"),
                credential_digest: evo_core::hash(WORKER_SECRET.as_bytes()),
            },
        };
        let cred_binding = principals.credential_binding_digest_v2().unwrap();
        let mut v3_host = RegisteredFormalHostV3 {
            id: String::new(),
            schema_version: HOST_SCHEMA_V3.into(),
            namespace: "ns-lc05".into(),
            host_id: "formal-local-host".into(),
            host_version: "3.0.0".into(),
            code_digest: evo_core::hash(b"lc05-host-bin"),
            grader_code_digest: evo_core::hash(b"lc05-grader-bin"),
            host_uid,
            grader_uid,
            administrator_uid: admin_uid,
            host_workspace: "/tmp/lc05-host-ws".into(),
            grader_workspace: "/tmp/lc05-grader-ws".into(),
            grader_credential_environment_key: "RSIA_UNUSED_GRADER_KEY".into(),
            host_principal: principals.host.principal.clone(),
            grader_principal: principals.grader.principal.clone(),
            administrator_principal: principals.administrator.principal.clone(),
            worker_principal: principals.worker.principal.clone(),
            credential_binding_digest: cred_binding,
            isolated_workspace_digest: evo_core::hash(b"lc05-host-ws-digest"),
            grader_workspace_digest: evo_core::hash(b"lc05-grader-ws-digest"),
            snapshot: SystemSnapshotV3 {
                schema_version: SYSTEM_SNAPSHOT_SCHEMA_V3.into(),
                profile_id: "profile-lc05".into(),
                host_id: "formal-local-host".into(),
                host_version: "3.0.0".into(),
                model_id: "model-lc05".into(),
                tools: vec![],
                mandatory_context_digest: evo_core::hash(b"lc05-mandatory"),
                tool_source: ToolSourceV1 {
                    schema_version: TOOL_SOURCE_SCHEMA.into(),
                    domain: "registered_chat_wire_v1_adapter".into(),
                    producer_id: "evo-engine.RegisteredExternalTransport".into(),
                    producer_version: "rsia.chat_wire_v1.native_tool_contract.v1".into(),
                    definitions: vec![],
                },
            },
            capabilities: HostCapabilities {
                available: Default::default(),
                granted: Default::default(),
            },
            host_surface_digest: evo_core::hash(b"lc05-surface"),
            adapter_digest: evo_core::hash(b"lc05-adapter"),
            authorized_by: "formal-admin".into(),
            serving_principal: ServingPrincipal {
                uid,
                actor: "formal-serving".into(),
                code_digest: self_obs.code_digest,
                workspace: self_obs.workspace,
                principal: evo_core::hash(SERVING_SECRET.as_bytes()),
                credential_environment_key: SERVING_KEY.into(),
            },
        };
        v3_host.id = v3_host.recompute_id().unwrap();
        principals.host_registration_id = v3_host.id.clone();
        principals.id = format!("formal-principals-{}", v3_host.id);
        principals.validate_serving_host(&v3_host).unwrap();
        let loaded_host = LoadedRegisteredFormalHost::from(v3_host);

        let data_dir = cwd.join("lc05-data");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&data_dir)
            .unwrap();
        let db_path = data_dir.join("formal.sqlite3");

        // Insecure grandparent refused before DB or lock creation.
        let bad_gp = cwd.join("lc05-bad-gp");
        std::fs::create_dir(&bad_gp).unwrap();
        let bad_sock_dir = bad_gp.join("sock-0750");
        std::fs::create_dir(&bad_sock_dir).unwrap();
        std::fs::set_permissions(&bad_sock_dir, std::fs::Permissions::from_mode(0o750)).unwrap();
        std::fs::set_permissions(&bad_gp, std::fs::Permissions::from_mode(0o752)).unwrap();
        let bad_anc_err = tokio::time::timeout(
            Duration::from_secs(5),
            authority(
                db_path.to_string_lossy().into_owned(),
                loaded_host.clone(),
                principals.clone(),
                bad_sock_dir
                    .join("formal.sock")
                    .to_string_lossy()
                    .into_owned(),
                1,
            ),
        )
        .await
        .expect("bad ancestor must fail immediately without binding socket")
        .unwrap_err();
        assert!(matches!(bad_anc_err, Error::Forbidden));
        assert!(!db_path.exists());
        assert!(!data_dir.join(".rsia.lock").exists());
        std::fs::set_permissions(&bad_gp, std::fs::Permissions::from_mode(0o700)).unwrap();

        // Clean socket dir + lock conflict -> zero DB creation -> release -> distinct-PID Status ok.
        let sock_dir = cwd.join("lc05-clean-sock");
        std::fs::DirBuilder::new()
            .mode(0o750)
            .create(&sock_dir)
            .unwrap();
        std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o750)).unwrap();
        let live_sock = sock_dir.join("formal.sock");

        let hold = DataDirectoryLock::acquire(&db_path).unwrap();
        let lock_err = authority(
            db_path.to_string_lossy().into_owned(),
            loaded_host.clone(),
            principals.clone(),
            live_sock.to_string_lossy().into_owned(),
            1,
        )
        .await
        .unwrap_err();
        assert!(!matches!(lock_err, Error::Internal));
        assert!(!db_path.exists());
        assert!(!live_sock.exists());
        drop(hold);

        let exe = std::env::current_exe().unwrap();
        let sock_arg = live_sock.to_string_lossy().into_owned();
        let child_task = tokio::task::spawn_blocking(move || {
            std::process::Command::new(exe)
                .args([
                    "--exact",
                    "local_host_execution_client_tests::lc_05_client_authority_uid_zero_leak_ancestor_and_lock_release_status",
                    "--nocapture",
                ])
                .env(WORKER_CLIENT_SOCK, &sock_arg)
                .env(WORKER_KEY, WORKER_SECRET)
                .output()
                .unwrap()
        });
        let run = authority(
            db_path.to_string_lossy().into_owned(),
            loaded_host,
            principals,
            live_sock.to_string_lossy().into_owned(),
            2,
        )
        .await
        .unwrap();
        let child_out = child_task.await.unwrap();
        assert!(
            child_out.status.success(),
            "distinct-PID client exchange failed: {} {}",
            String::from_utf8_lossy(&child_out.stdout),
            String::from_utf8_lossy(&child_out.stderr)
        );
        let stdout = String::from_utf8_lossy(&child_out.stdout);
        let line = stdout
            .lines()
            .find_map(|l| l.strip_prefix("CHILD_EXCHANGES="))
            .expect("missing CHILD_EXCHANGES line");
        let parsed: Value = serde_json::from_str(line).unwrap();
        assert_eq!(
            parsed["status"]["details"]["error_code"],
            "formal_peer_role_mismatch"
        );
        assert_eq!(
            parsed["stage"]["details"]["error_code"],
            "formal_state_conflict"
        );
        assert_eq!(
            parsed["stage"]["details"]["state"],
            "registration_not_latest"
        );
        assert_eq!(run["refused"], json!(2));
        assert!(!live_sock.exists());
        let relock = DataDirectoryLock::acquire(&db_path).unwrap();
        drop(relock);

        println!("{DONE}");
    }
}
