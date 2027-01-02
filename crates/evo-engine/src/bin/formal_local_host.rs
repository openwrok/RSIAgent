//! Finite trusted host/grader entry point. A deterministic probe remains a
//! ProgramFixture. All formal-plane operations execute as pure Unix-socket
//! clients against `PrincipalAuthorityService::serve_owned` (plan2:AM-43,
//! plan2:LC-05); this binary never calls `mount_gate` or `Store::open` directly.
use evo_core::{Error, Result};
use evo_engine::formal_authority::{
    FormalCaptureAndRecordCostInput, FormalExecuteTaskInput, FormalGradeTargetInput,
    FormalHostClientFailure, FormalOperatorClientInput, FormalOperatorCommand,
    FormalOperatorRefusal, MAX_COMMIT_EXECUTION_REQUEST_FRAME_BYTES,
    MAX_DEFAULT_REQUEST_FRAME_BYTES, run_formal_local_host_capture_and_record_cost,
    run_formal_local_host_execute_task, run_formal_local_host_grade_target,
    run_formal_local_host_operator,
};
use evo_engine::streaming_evaluator::ExecutionSide;
use serde::Deserialize;
use std::io::Read;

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
    /// zero post-write retries, secret leak guard) -> CommitExecution with
    /// lease-bounded cross-window retry.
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
    /// unconditional provider/meter/socket secret leak guard) -> RecordCost
    /// with bounded cross-window retry and single-line sanitized stderr on failure.
    CaptureAndRecordCost {
        socket: String,
        expected_authority_uid: u32,
        credential_environment_key: String,
        provider_credential_environment_key: String,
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

#[tokio::main]
async fn async_main() -> std::process::ExitCode {
    match run().await {
        Ok(value) => {
            println!("{value}");
            std::process::ExitCode::SUCCESS
        }
        Err(FormalHostClientFailure::MeterDiagnostic(line)) => {
            eprintln!("{line}");
            std::process::ExitCode::from(2)
        }
        Err(FormalHostClientFailure::CodedOperatorRefusal(refusal)) => {
            eprintln!("{}", refusal.to_client_refusal());
            std::process::ExitCode::from(2)
        }
        Err(FormalHostClientFailure::AuthorityUnavailable) => {
            eprintln!(
                "{}",
                FormalOperatorRefusal::authority_unavailable_client_refusal()
            );
            std::process::ExitCode::from(2)
        }
        Err(FormalHostClientFailure::TransportTimeout) => {
            eprintln!("{{\"status\":\"refused\",\"reason\":\"cancelled\"}}");
            std::process::ExitCode::from(2)
        }
        Err(FormalHostClientFailure::TransportIo) => {
            eprintln!("{{\"status\":\"refused\",\"reason\":\"internal\"}}");
            std::process::ExitCode::from(2)
        }
        Err(
            FormalHostClientFailure::BareOperatorRefusal
            | FormalHostClientFailure::MalformedOperatorResponse,
        ) => {
            eprintln!("{{\"status\":\"refused\",\"reason\":\"forbidden\"}}");
            std::process::ExitCode::from(2)
        }
        Err(FormalHostClientFailure::Engine(error)) => {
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

async fn run() -> std::result::Result<serde_json::Value, FormalHostClientFailure> {
    if std::env::args_os().nth(1).is_some() {
        return Err(FormalHostClientFailure::Engine(Error::Invalid(
            "unexpected command-line arguments".into(),
        )));
    }
    let mut bytes = Vec::new();
    std::io::stdin()
        .take((MAX_COMMIT_EXECUTION_REQUEST_FRAME_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Internal)?;
    if bytes.len() > MAX_COMMIT_EXECUTION_REQUEST_FRAME_BYTES {
        return Err(FormalHostClientFailure::Engine(Error::Invalid(
            "host command exceeds bound".into(),
        )));
    }
    let command: Command = serde_json::from_slice(&bytes)
        .map_err(|_| Error::Invalid("invalid host command".into()))?;
    if bytes.len() > max_stdin_bytes_for_command(&command) {
        return Err(FormalHostClientFailure::Engine(Error::Invalid(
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
            .map_err(FormalHostClientFailure::from),
        Command::Operator {
            socket,
            expected_authority_uid,
            credential_environment_key,
            credential_keychain_entry,
            expected_command_sha256,
            command,
        } => {
            run_formal_local_host_operator(FormalOperatorClientInput {
                socket,
                expected_authority_uid,
                credential_environment_key,
                credential_keychain_entry,
                expected_command_sha256,
                command,
            })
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
            run_formal_local_host_execute_task(FormalExecuteTaskInput {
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
            run_formal_local_host_grade_target(FormalGradeTargetInput {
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
            provider_credential_environment_key,
            forbidden_secret_environment_keys,
            ticket_id,
            profile_registration_id,
        } => {
            run_formal_local_host_capture_and_record_cost(FormalCaptureAndRecordCostInput {
                socket,
                expected_authority_uid,
                credential_environment_key,
                provider_credential_environment_key,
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

#[cfg(test)]
mod local_host_execution_client_tests {
    use super::*;
    use evo_engine::formal_authority::{
        CommitExecutionOutcome, MAX_RECORD_COST_REQUEST_FRAME_BYTES,
        connect_authority_socket_with_backoff, observe_current_formal_client_self,
    };
    use serde_json::{Value, json};
    use std::time::{Duration, Instant};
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

        // 1) Missing socket retries twice and yields AuthorityUnavailable.
        let err = connect_authority_socket_with_backoff(
            missing_sock.to_str().unwrap(),
            uid,
            Duration::from_millis(1),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, FormalHostClientFailure::AuthorityUnavailable),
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

        // 2) Live Unix socket with wrong expected_authority_uid -> Forbidden.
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
        assert!(matches!(
            wrong_uid_err,
            FormalHostClientFailure::Engine(Error::Forbidden)
        ));
        wrong_uid_server.await.unwrap();
        let _ = std::fs::remove_file(&sock_path);

        // 3) expected_command_sha256 mismatch refuses Forbidden before credential check;
        //    credential_environment_key and credential_keychain_entry are mutually exclusive.
        let status_cmd = FormalOperatorCommand::Status {
            ticket_id: None,
            pointer_profile_id: None,
        };
        let wrong_sha_err = run_formal_local_host_operator(FormalOperatorClientInput {
            socket: missing_sock.to_str().unwrap().into(),
            expected_authority_uid: uid,
            credential_environment_key: None,
            credential_keychain_entry: None,
            expected_command_sha256: Some(evo_core::hash(b"wrong-command-digest")),
            command: status_cmd.clone(),
        })
        .await
        .unwrap_err();
        assert!(matches!(
            wrong_sha_err,
            FormalHostClientFailure::Engine(Error::Forbidden)
        ));

        for (env_key, kc_entry) in [
            (
                Some("KEY_A".to_string()),
                Some("rsia-formal:ns".to_string()),
            ),
            (None, None),
        ] {
            let err = run_formal_local_host_operator(FormalOperatorClientInput {
                socket: missing_sock.to_str().unwrap().into(),
                expected_authority_uid: uid,
                credential_environment_key: env_key,
                credential_keychain_entry: kc_entry,
                expected_command_sha256: None,
                command: status_cmd.clone(),
            })
            .await
            .unwrap_err();
            assert!(matches!(
                err,
                FormalHostClientFailure::Engine(Error::Invalid(_))
            ));
        }

        // 4) Per-command stdin bounds and required CaptureAndRecordCost provider credential field.
        let digest_a = evo_core::hash(b"code-a");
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
        let ok_record_cost_1_1m = FormalOperatorCommand::RecordCost {
            ticket_id: "t1".into(),
            profile_registration_id: "p1".into(),
            meter_response_utf8: "z".repeat(MAX_DEFAULT_REQUEST_FRAME_BYTES + 4096),
            client_code_digest: digest_a,
            client_workspace: "/w".into(),
        };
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
        assert_eq!(
            max_stdin_bytes_for_command(&Command::Operator {
                socket: "s".into(),
                expected_authority_uid: uid,
                credential_environment_key: Some("K".into()),
                credential_keychain_entry: None,
                expected_command_sha256: None,
                command: ok_record_cost_1_1m,
            }),
            MAX_RECORD_COST_REQUEST_FRAME_BYTES
        );
        assert!(
            serde_json::from_value::<Command>(json!({
                "operation": "capture_and_record_cost",
                "socket": "/tmp/a.sock",
                "expected_authority_uid": uid,
                "credential_environment_key": "SOCK_KEY",
                "ticket_id": "t1",
                "profile_registration_id": "p1"
            }))
            .is_err(),
            "CaptureAndRecordCost without mandatory provider_credential_environment_key must fail deserialization"
        );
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
                json!({"operation": "execute", "database": "/tmp/never.sqlite3"}),
            ),
            (
                "grade",
                json!({"operation": "grade", "database": "/tmp/never.sqlite3"}),
            ),
            (
                "cost",
                json!({"operation": "cost", "database": "/tmp/never.sqlite3"}),
            ),
            (
                "capture_cost",
                json!({"operation": "capture_cost", "database": "/tmp/never.sqlite3"}),
            ),
            (
                "finalize",
                json!({"operation": "finalize", "database": "/tmp/never.sqlite3"}),
            ),
        ];
        for (label, payload) in legacy_direct_db_payloads {
            let bytes = serde_json::to_vec(&payload).unwrap();
            assert!(
                serde_json::from_slice::<Command>(&bytes).is_err(),
                "legacy direct-DB operation `{label}` must be removed from Command"
            );
        }

        // 2) Pure-socket Finalize via Operator (happy path, expected_command_sha256, coded refusals, AuthorityUnavailable).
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

            let ok = run_formal_local_host_operator(FormalOperatorClientInput {
                socket: sock.to_string_lossy().into_owned(),
                expected_authority_uid: uid,
                credential_environment_key: Some(GRADER_KEY.into()),
                credential_keychain_entry: None,
                expected_command_sha256: Some(fin_sha),
                command: fin_cmd.clone(),
            })
            .await
            .unwrap();
            assert_eq!(ok["value"]["report_id"], "formal-report-ticket-fin-1");
            assert_eq!(ok["value"]["report_digest"], report_digest);

            for state in ["seal_missing", "cost_missing", "invalid"] {
                let err = run_formal_local_host_operator(FormalOperatorClientInput {
                    socket: sock.to_string_lossy().into_owned(),
                    expected_authority_uid: uid,
                    credential_environment_key: Some(GRADER_KEY.into()),
                    credential_keychain_entry: None,
                    expected_command_sha256: None,
                    command: fin_cmd.clone(),
                })
                .await
                .unwrap_err();
                match err {
                    FormalHostClientFailure::CodedOperatorRefusal(refusal) => {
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

            let unavail = run_formal_local_host_operator(FormalOperatorClientInput {
                socket: cwd.join("fin-missing.sock").to_string_lossy().into_owned(),
                expected_authority_uid: uid,
                credential_environment_key: Some(GRADER_KEY.into()),
                credential_keychain_entry: None,
                expected_command_sha256: None,
                command: fin_cmd,
            })
            .await
            .unwrap_err();
            assert!(matches!(
                unavail,
                FormalHostClientFailure::AuthorityUnavailable
            ));
        }

        // 3) Pure-socket Status via Operator.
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
            let out = run_formal_local_host_operator(FormalOperatorClientInput {
                socket: sock.to_string_lossy().into_owned(),
                expected_authority_uid: uid,
                credential_environment_key: Some(HOST_KEY.into()),
                credential_keychain_entry: None,
                expected_command_sha256: None,
                command: status_cmd,
            })
            .await
            .unwrap();
            server.await.unwrap();
            assert_eq!(out["value"]["serving_principal_uid"], uid);
            assert_eq!(out["value"]["ticket"]["lifecycle"], "complete_batch");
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
            assert!(matches!(conflict_err, Error::Conflict(_)));
            assert!(!db.exists());
            assert!(!sock.exists());
            assert_eq!(std::fs::read(&sentinel).unwrap(), b"live-writer-sentinel");
            drop(held_lock);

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
            let peer_err = run_formal_local_host_operator(FormalOperatorClientInput {
                socket: sock.to_string_lossy().into_owned(),
                expected_authority_uid: uid,
                credential_environment_key: Some(HOST_KEY.into()),
                credential_keychain_entry: None,
                expected_command_sha256: None,
                command: FormalOperatorCommand::Status {
                    ticket_id: None,
                    pointer_profile_id: None,
                },
            })
            .await
            .unwrap_err();
            match peer_err {
                FormalHostClientFailure::CodedOperatorRefusal(refusal) => {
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
}
