//! Real subprocess integration tests for the pure-socket `formal_local_host`
//! binary (`plan2:AM-43`, `plan2:D-113`, `plan2:D-121`, `plan2:LC-05`).
#![cfg(unix)]

use evo_engine::formal_authority::{
    ApproveLineageParent, ApproveResponse, ExternalServiceCategory,
    MAX_COMMIT_EXECUTION_REQUEST_FRAME_BYTES, MAX_DEFAULT_REQUEST_FRAME_BYTES,
    MAX_RECORD_COST_REQUEST_FRAME_BYTES, PROVIDER_CURRENT_SCHEMA, RegisteredExternalProviderV2,
    RegisteredExternalProviderV3, approve_supersedes_non_parent_notice,
};
use evo_engine::release_store::PersistentReleaseState;
use serde_json::{Value, json};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Output, Stdio};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn current_euid() -> u32 {
    let out = Command::new("/usr/bin/id")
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

fn run_formal_local_host(
    cwd: &std::path::Path,
    envs: &[(&str, &str)],
    stdin_bytes: &[u8],
) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_formal_local_host"));
    cmd.current_dir(cwd)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap();
    child.stdin.take().unwrap().write_all(stdin_bytes).unwrap();
    child.wait_with_output().unwrap()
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
async fn subprocess_coded_refusals_authority_unavailable_and_transport_disconnect_exit_2() {
    const SOCK_KEY: &str = "RSIA_PROC_TEST_SOCK_KEY";
    const SOCK_SECRET: &str = "process-test-socket-secret-32-bytes!!";
    let uid = current_euid();
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();

    // 1) Missing socket -> AuthorityUnavailable renders exact formal_authority_unavailable JSON, exit 2.
    {
        let missing = dir.path().join("missing.sock");
        let payload = serde_json::to_vec(&json!({
            "operation": "operator",
            "socket": missing.to_str().unwrap(),
            "expected_authority_uid": uid,
            "credential_environment_key": SOCK_KEY,
            "command": {"operation": "status", "ticket_id": null, "pointer_profile_id": null}
        }))
        .unwrap();
        let out = run_formal_local_host(dir.path(), &[(SOCK_KEY, SOCK_SECRET)], &payload);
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

    // 2) CodedOperatorRefusal (formal_state_conflict and formal_peer_role_mismatch) -> exact JSON, exit 2.
    for (tag, wire_err, expected_stderr) in [
        (
            "root_call_open",
            json!({
                "status": "refused",
                "error": {
                    "schema_version": "rsia.formal_operator_refusal.v1",
                    "code": "formal_state_conflict",
                    "details": {"state": "root_call_open"}
                }
            }),
            json!({
                "status": "refused",
                "reason": "conflict",
                "details": {
                    "error_code": "formal_state_conflict",
                    "state": "root_call_open"
                }
            }),
        ),
        (
            "peer_role_mismatch",
            json!({
                "status": "refused",
                "error": {
                    "schema_version": "rsia.formal_operator_refusal.v1",
                    "code": "formal_peer_role_mismatch"
                }
            }),
            json!({
                "status": "refused",
                "reason": "conflict",
                "details": {
                    "error_code": "formal_peer_role_mismatch"
                }
            }),
        ),
    ] {
        let sock = dir.path().join(format!("coded-{tag}.sock"));
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_one_framed_json(&mut s, MAX_DEFAULT_REQUEST_FRAME_BYTES).await;
            write_one_framed_json(&mut s, &wire_err).await;
        });
        let payload = serde_json::to_vec(&json!({
            "operation": "operator",
            "socket": sock.to_str().unwrap(),
            "expected_authority_uid": uid,
            "credential_environment_key": SOCK_KEY,
            "command": {"operation": "status", "ticket_id": null, "pointer_profile_id": null}
        }))
        .unwrap();
        let dir_path = dir.path().to_path_buf();
        let out = tokio::task::spawn_blocking(move || {
            run_formal_local_host(&dir_path, &[(SOCK_KEY, SOCK_SECRET)], &payload)
        })
        .await
        .unwrap();
        srv.await.unwrap();
        assert_eq!(out.status.code(), Some(2), "{tag}");
        assert!(out.stdout.is_empty(), "{tag}");
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stderr).unwrap(),
            expected_stderr,
            "{tag}"
        );
    }

    // 3) TransportIo disconnect mid-exchange -> refused(internal), exit 2.
    {
        let sock = dir.path().join("drop.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_one_framed_json(&mut s, MAX_DEFAULT_REQUEST_FRAME_BYTES).await;
            drop(s);
        });
        let payload = serde_json::to_vec(&json!({
            "operation": "operator",
            "socket": sock.to_str().unwrap(),
            "expected_authority_uid": uid,
            "credential_environment_key": SOCK_KEY,
            "command": {"operation": "status", "ticket_id": null, "pointer_profile_id": null}
        }))
        .unwrap();
        let dir_path = dir.path().to_path_buf();
        let out = tokio::task::spawn_blocking(move || {
            run_formal_local_host(&dir_path, &[(SOCK_KEY, SOCK_SECRET)], &payload)
        })
        .await
        .unwrap();
        srv.await.unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stderr).unwrap(),
            json!({"status": "refused", "reason": "internal"})
        );
    }
}

#[test]
fn subprocess_per_command_stdin_bounds_enforce_1m_2m_5m_gates() {
    const SOCK_KEY: &str = "RSIA_PROC_BOUND_SOCK_KEY";
    const SOCK_SECRET: &str = "process-bound-socket-secret-32-bytes!";
    let uid = current_euid();
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let missing = dir.path().join("missing.sock");
    let digest = evo_core::hash(b"code-digest-bound");

    // 1) > 1 MiB Fixture refused as invalid (exit 2).
    {
        let payload = serde_json::to_vec(&json!({
            "operation": "fixture",
            "input": "a".repeat(MAX_DEFAULT_REQUEST_FRAME_BYTES + 128)
        }))
        .unwrap();
        assert!(payload.len() > MAX_DEFAULT_REQUEST_FRAME_BYTES);
        let out = run_formal_local_host(dir.path(), &[], &payload);
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stderr).unwrap(),
            json!({"status": "refused", "reason": "invalid"})
        );
    }

    // 2) > 1 MiB Operator(Status) refused at per-command stdin bound as invalid (NOT AuthorityUnavailable!).
    {
        let mut raw = serde_json::to_vec(&json!({
            "operation": "operator",
            "socket": missing.to_str().unwrap(),
            "expected_authority_uid": uid,
            "credential_environment_key": SOCK_KEY,
            "command": {"operation": "status", "ticket_id": null, "pointer_profile_id": null}
        }))
        .unwrap();
        raw.extend(std::iter::repeat_n(
            b' ',
            MAX_DEFAULT_REQUEST_FRAME_BYTES + 128,
        ));
        let out = run_formal_local_host(dir.path(), &[(SOCK_KEY, SOCK_SECRET)], &raw);
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stderr).unwrap(),
            json!({"status": "refused", "reason": "invalid"})
        );
    }

    // 3) 1.5 MiB Operator(CommitExecution) passes the 5 MiB stdin gate and reaches socket connect -> formal_authority_unavailable.
    {
        let payload = serde_json::to_vec(&json!({
            "operation": "operator",
            "socket": missing.to_str().unwrap(),
            "expected_authority_uid": uid,
            "credential_environment_key": SOCK_KEY,
            "command": {
                "operation": "commit_execution",
                "ticket_id": "t1",
                "target_id": "g1",
                "side": "candidate",
                "dispatch_id": "d1",
                "latency_micros": 1,
                "client_code_digest": digest,
                "client_workspace": "/w",
                "outcome": {
                    "kind": "response",
                    "response_utf8": "r".repeat(1_500_000)
                }
            }
        }))
        .unwrap();
        assert!(payload.len() > MAX_DEFAULT_REQUEST_FRAME_BYTES);
        assert!(payload.len() < MAX_COMMIT_EXECUTION_REQUEST_FRAME_BYTES);
        let out = run_formal_local_host(dir.path(), &[(SOCK_KEY, SOCK_SECRET)], &payload);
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

    // 4) 1.2 MiB Operator(RecordCost) passes the 2 MiB stdin gate and reaches socket connect -> formal_authority_unavailable;
    //    > 2 MiB Operator(RecordCost) is refused at per-command stdin bound -> invalid.
    {
        let ok_rc = serde_json::to_vec(&json!({
            "operation": "operator",
            "socket": missing.to_str().unwrap(),
            "expected_authority_uid": uid,
            "credential_environment_key": SOCK_KEY,
            "command": {
                "operation": "record_cost",
                "ticket_id": "t1",
                "profile_registration_id": "p1",
                "meter_response_utf8": "m".repeat(1_200_000),
                "client_code_digest": digest,
                "client_workspace": "/w"
            }
        }))
        .unwrap();
        assert!(ok_rc.len() > MAX_DEFAULT_REQUEST_FRAME_BYTES);
        assert!(ok_rc.len() < MAX_RECORD_COST_REQUEST_FRAME_BYTES);
        let out = run_formal_local_host(dir.path(), &[(SOCK_KEY, SOCK_SECRET)], &ok_rc);
        assert_eq!(out.status.code(), Some(2));
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stderr).unwrap(),
            json!({
                "status": "refused",
                "reason": "conflict",
                "details": {"error_code": "formal_authority_unavailable"}
            })
        );

        let over_rc = serde_json::to_vec(&json!({
            "operation": "operator",
            "socket": missing.to_str().unwrap(),
            "expected_authority_uid": uid,
            "credential_environment_key": SOCK_KEY,
            "command": {
                "operation": "record_cost",
                "ticket_id": "t1",
                "profile_registration_id": "p1",
                "meter_response_utf8": "m".repeat(MAX_RECORD_COST_REQUEST_FRAME_BYTES + 128),
                "client_code_digest": digest,
                "client_workspace": "/w"
            }
        }))
        .unwrap();
        let out_over = run_formal_local_host(dir.path(), &[(SOCK_KEY, SOCK_SECRET)], &over_rc);
        assert_eq!(out_over.status.code(), Some(2));
        assert_eq!(
            serde_json::from_slice::<Value>(&out_over.stderr).unwrap(),
            json!({"status": "refused", "reason": "invalid"})
        );
    }

    // 5) > 5 MiB CommitExecution refused before deserialization -> invalid, exit 2.
    {
        let over_5m = vec![b' '; MAX_COMMIT_EXECUTION_REQUEST_FRAME_BYTES + 64];
        let out = run_formal_local_host(dir.path(), &[(SOCK_KEY, SOCK_SECRET)], &over_5m);
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stderr).unwrap(),
            json!({"status": "refused", "reason": "invalid"})
        );
    }
}

#[tokio::test]
async fn subprocess_approve_supersedes_non_parent_prints_notice_and_exits_0() {
    const ADMIN_KEY: &str = "RSIA_PROC_APPROVE_ADMIN_KEY";
    const ADMIN_SECRET: &str = "process-approve-admin-secret-32-byte!";
    let uid = current_euid();
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let sock = dir.path().join("approve.sock");
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();

    let h = |s: &[u8]| evo_core::hash(s);
    let approve_resp = ApproveResponse {
        id: "rel-new-1".into(),
        schema_version: "rsia.release.v1".into(),
        candidate_id: "cand-1".into(),
        bundle_digest: h(b"bundle-1"),
        environment_digest: h(b"env-1"),
        profile_id: "profile-1".into(),
        parent_digest: h(b"parent-1"),
        baseline_bundle_digest: h(b"base-1"),
        report_id: "rep-1".into(),
        report_digest: h(b"rep-digest-1"),
        proposer_actor: "worker-a".into(),
        evaluator_actor: "grader-a".into(),
        approved_by: "admin-a".into(),
        expected_parent_release_id: Some("rel-active-other".into()),
        expected_pointer_epoch: 3,
        state: PersistentReleaseState::Approved,
        approval_presence: None,
        canary_presence: None,
        activate_presence: None,
        delivery_environment_digest: None,
        lineage_parent: ApproveLineageParent::EmptyRoot {
            id: "empty-root-1".into(),
        },
    };
    let resp_val = serde_json::to_value(&approve_resp).unwrap();
    let expected_notice = approve_supersedes_non_parent_notice(&resp_val)
        .expect("mismatch between EmptyRoot and expected_parent_release_id must produce notice");
    let resp_val_c = resp_val.clone();
    let srv = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let req = read_one_framed_json(&mut s, MAX_DEFAULT_REQUEST_FRAME_BYTES).await;
        assert_eq!(req["command"]["operation"], "approve");
        write_one_framed_json(&mut s, &json!({"status": "complete", "value": resp_val_c})).await;
    });

    let payload = serde_json::to_vec(&json!({
        "operation": "operator",
        "socket": sock.to_str().unwrap(),
        "expected_authority_uid": uid,
        "credential_environment_key": ADMIN_KEY,
        "command": {
            "operation": "approve",
            "candidate_id": "cand-1",
            "report_id": "rep-1",
            "expected_bundle_digest": h(b"bundle-1"),
            "expected_edit_manifest_digest": h(b"edit-1"),
            "expected_report_digest": h(b"rep-digest-1"),
            "expected_active_release_id": "rel-active-other",
            "expected_pointer_epoch": 3
        }
    }))
    .unwrap();
    let dir_path = dir.path().to_path_buf();
    let out = tokio::task::spawn_blocking(move || {
        run_formal_local_host(&dir_path, &[(ADMIN_KEY, ADMIN_SECRET)], &payload)
    })
    .await
    .unwrap();
    srv.await.unwrap();

    assert_eq!(out.status.code(), Some(0));
    let stdout_val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(stdout_val["status"], "complete");
    assert_eq!(stdout_val["value"]["id"], "rel-new-1");
    let stderr_str = String::from_utf8_lossy(&out.stderr);
    let stderr_lines: Vec<&str> = stderr_str.lines().collect();
    assert_eq!(stderr_lines, vec![expected_notice.as_str()]);
}

#[tokio::test]
async fn subprocess_capture_and_record_cost_emits_exact_one_stderr_line_and_enforces_required_creds()
 {
    const SOCK_KEY: &str = "RSIA_PROC_COST_SOCK_KEY";
    const SOCK_SECRET: &str = "process-cost-socket-secret-32-bytes!!";
    const PROV_KEY: &str = "RSIA_PROC_COST_PROV_KEY";
    const PROV_SECRET: &str = "process-cost-provider-secret-32-byte!";
    const METER_KEY: &str = "RSIA_PROC_COST_METER_KEY";
    const METER_SECRET: &str = "process-cost-meter-secret-32-bytes!!!";

    let uid = current_euid();
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();

    let make_capture = |ticket_id: &str, endpoint: &str, meter_env_key: &str| {
        let req_obj = json!({
            "schema_version": "rsia.episode_resource_measurement_request.v1",
            "namespace": "ns-proc-cost",
            "ticket_id": ticket_id,
            "episode_id": "ep-1",
            "billing_scope": "bill-1",
            "root_budget_id": "root-1",
            "root_snapshot_digest": evo_core::hash(b"root-snap"),
            "host_registration_id": "formal-host-v3-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "call_count": 1,
            "dispatch_group_count": 1,
            "stage_totals": []
        });
        let req_digest = evo_core::canonical_fingerprint(&req_obj).unwrap();
        json!({
            "request": req_obj,
            "request_digest": req_digest,
            "meter": {
                "id": "meter-1",
                "endpoint": endpoint,
                "credential_environment_key": meter_env_key,
                "credential_principal": evo_core::hash(METER_SECRET.as_bytes()),
                "instrumentation_code_digest": evo_core::hash(b"meter-code")
            }
        })
    };

    // 1) Missing meter env var -> EXACTLY 1 stderr line (formal_meter_failure ...), empty stdout, exit 2, ZERO trailing refusal JSON!
    // 2) Unreachable https://127.0.0.1:<closed_port>/v1/measure -> EXACTLY 1 stderr line (failure_kind=connect_failed), empty stdout, exit 2!
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_port = probe.local_addr().unwrap().port();
    drop(probe);

    for (tag, endpoint, meter_env_key, expected_kind) in [
        (
            "missing-meter-cred",
            "https://meter.fixture.invalid/v1/measure".to_string(),
            "RSIA_PROC_COST_MISSING_METER_KEY",
            "meter_credential_missing_or_digest_mismatch",
        ),
        (
            "unreachable-https-meter",
            format!("https://127.0.0.1:{closed_port}/v1/measure"),
            METER_KEY,
            "connect_failed",
        ),
    ] {
        let sock = dir.path().join(format!("cost-{tag}.sock"));
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let tid = format!("ticket-proc-{tag}");
        let cap_val = make_capture(&tid, &endpoint, meter_env_key);
        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let req = read_one_framed_json(&mut s, MAX_DEFAULT_REQUEST_FRAME_BYTES).await;
            assert_eq!(req["command"]["operation"], "capture_cost");
            write_one_framed_json(&mut s, &json!({"status": "complete", "value": cap_val})).await;
        });
        let payload = serde_json::to_vec(&json!({
            "operation": "capture_and_record_cost",
            "socket": sock.to_str().unwrap(),
            "expected_authority_uid": uid,
            "credential_environment_key": SOCK_KEY,
            "provider_credential_environment_key": PROV_KEY,
            "ticket_id": tid,
            "profile_registration_id": "prof-1"
        }))
        .unwrap();
        let dir_path = dir.path().to_path_buf();
        let out = tokio::task::spawn_blocking(move || {
            run_formal_local_host(
                &dir_path,
                &[
                    (SOCK_KEY, SOCK_SECRET),
                    (PROV_KEY, PROV_SECRET),
                    (METER_KEY, METER_SECRET),
                ],
                &payload,
            )
        })
        .await
        .unwrap();
        srv.await.unwrap();
        assert_eq!(out.status.code(), Some(2), "{tag}");
        assert!(out.stdout.is_empty(), "{tag}");
        let stderr_str = String::from_utf8_lossy(&out.stderr);
        let lines: Vec<&str> = stderr_str.lines().collect();
        assert_eq!(
            lines.len(),
            1,
            "{tag}: expected EXACTLY 1 stderr line with no trailing refusal JSON, got {lines:?}"
        );
        assert!(
            lines[0].starts_with("formal_meter_failure ")
                && lines[0].contains(&format!("failure_kind={expected_kind}")),
            "{tag}: unexpected stderr line: {}",
            lines[0]
        );
        assert!(!stderr_str.contains("\"status\":\"refused\""));
        assert!(!stderr_str.contains(PROV_SECRET));
        assert!(!stderr_str.contains(METER_SECRET));
        assert!(!stderr_str.contains(SOCK_SECRET));
    }

    // 3) Missing mandatory provider_credential_environment_key field, unset provider env var,
    //    or unset forbidden_secret_environment_keys env var -> exit 2, empty stdout.
    let missing_field = serde_json::to_vec(&json!({
        "operation": "capture_and_record_cost",
        "socket": dir.path().join("unused.sock").to_str().unwrap(),
        "expected_authority_uid": uid,
        "credential_environment_key": SOCK_KEY,
        "ticket_id": "t1",
        "profile_registration_id": "prof-1"
    }))
    .unwrap();
    let out_missing_field =
        run_formal_local_host(dir.path(), &[(SOCK_KEY, SOCK_SECRET)], &missing_field);
    assert_eq!(out_missing_field.status.code(), Some(2));
    assert!(out_missing_field.stdout.is_empty());

    let unset_prov = serde_json::to_vec(&json!({
        "operation": "capture_and_record_cost",
        "socket": dir.path().join("unused.sock").to_str().unwrap(),
        "expected_authority_uid": uid,
        "credential_environment_key": SOCK_KEY,
        "provider_credential_environment_key": "RSIA_PROC_UNSET_PROV",
        "ticket_id": "t1",
        "profile_registration_id": "prof-1"
    }))
    .unwrap();
    let out_unset_prov = run_formal_local_host(dir.path(), &[(SOCK_KEY, SOCK_SECRET)], &unset_prov);
    assert_eq!(out_unset_prov.status.code(), Some(2));
    assert_eq!(
        serde_json::from_slice::<Value>(&out_unset_prov.stderr).unwrap(),
        json!({"status": "refused", "reason": "forbidden"})
    );

    let unset_forb = serde_json::to_vec(&json!({
        "operation": "capture_and_record_cost",
        "socket": dir.path().join("unused.sock").to_str().unwrap(),
        "expected_authority_uid": uid,
        "credential_environment_key": SOCK_KEY,
        "provider_credential_environment_key": PROV_KEY,
        "forbidden_secret_environment_keys": ["RSIA_PROC_UNSET_EXTRA"],
        "ticket_id": "t1",
        "profile_registration_id": "prof-1"
    }))
    .unwrap();
    let out_unset_forb = run_formal_local_host(
        dir.path(),
        &[(SOCK_KEY, SOCK_SECRET), (PROV_KEY, PROV_SECRET)],
        &unset_forb,
    );
    assert_eq!(out_unset_forb.status.code(), Some(2));
    assert_eq!(
        serde_json::from_slice::<Value>(&out_unset_forb.stderr).unwrap(),
        json!({"status": "refused", "reason": "forbidden"})
    );
}

#[test]
fn subprocess_removed_direct_db_modes_refuse_exit_2_with_zero_files_created() {
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let db = dir.path().join("should-never-exist.sqlite3");

    for op in ["execute", "grade", "cost", "capture_cost", "finalize"] {
        let payload = serde_json::to_vec(&json!({
            "operation": op,
            "database": db.to_str().unwrap(),
            "namespace": "ns",
            "actor": "host",
            "ticket_id": "t1"
        }))
        .unwrap();
        let out = run_formal_local_host(dir.path(), &[], &payload);
        assert_eq!(out.status.code(), Some(2), "{op}");
        assert!(out.stdout.is_empty(), "{op}");
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stderr).unwrap(),
            json!({"status": "refused", "reason": "invalid"}),
            "{op}"
        );
    }
    assert_eq!(
        std::fs::read_dir(dir.path()).unwrap().count(),
        0,
        "removed direct-DB operations must create zero files or lock artifacts"
    );
}

#[tokio::test]
async fn subprocess_execute_task_live_stderr_diagnostics_and_cli_arg_refusal() {
    const SOCK_KEY: &str = "RSIA_PROC_EXEC_R2_SOCK_KEY";
    const SOCK_SECRET: &str = "process-exec-r2-socket-secret-32-byte!";
    const PROV_KEY: &str = "RSIA_PROC_EXEC_R2_PROV_KEY";
    const PROV_SECRET: &str = "process-exec-r2-provider-secret-32-by!";

    let uid = current_euid();
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();

    // 1) Any command-line argument is immediately rejected with exit 2 and invalid refusal JSON,
    //    even when stdin contains a valid `fixture` command that would otherwise exit 0.
    let valid_fixture_stdin = br#"{"operation":"fixture","input":"must-not-run"}"#;
    for arg in ["--help", "--unexpected", "extra-positional", ""] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_formal_local_host"))
            .arg(arg)
            .current_dir(dir.path())
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(valid_fixture_stdin)
            .unwrap();
        drop(child.stdin.take());
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(2), "arg={arg}");
        assert!(out.stdout.is_empty(), "arg={arg}");
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stderr).unwrap(),
            json!({"status": "refused", "reason": "invalid"}),
            "arg={arg}"
        );
    }

    // 2) Real `formal_local_host` execute_task subprocess MUST emit live stderr JSON
    //    (kills mutating `ClientRetryConfig::default().emit_live_stderr` to `false`!).
    //    Test both pre-write TLS-drop failure (`provider_connect_failed`, `possibly_billed=false`,
    //    `received_bytes=0`, no digest) and credential-alias refusal
    //    (`formal_host_credential_alias_refused`).
    let make_prep = |endpoint: &str, cred_key: &str, cred_secret: &str| {
        let protocol = evo_core::model_protocol::ModelProtocolId::ChatCompletionsNonstreamV1;
        let sampling = evo_core::model_protocol::SamplingProfileId::TemperatureZeroV1;
        let provider =
            RegisteredExternalProviderV3::from_configuration(RegisteredExternalProviderV2 {
                id: "prov-proc-r2".into(),
                schema_version: PROVIDER_CURRENT_SCHEMA.into(),
                namespace: "ns-proc-r2".into(),
                host_registration_id: "formal-host-v3-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                endpoint: endpoint.into(),
                provider_model: "model-proc-r2".into(),
                model_digest: evo_core::hash(b"model-proc-r2"),
                transport_code_digest: evo_core::hash(b"transport-code"),
                credential_environment_key: cred_key.into(),
                credential_principal: evo_core::hash(cred_secret.as_bytes()),
                currency: "USD".into(),
                pricing_version: "pricing-v1".into(),
                input_micros_per_million_tokens: 1_000_000,
                output_micros_per_million_tokens: 2_000_000,
                max_output_tokens: 128,
                authorized_by: "admin-a".into(),
                service_category: ExternalServiceCategory::Model,
                protocol_id: protocol,
                sampling_profile: sampling,
                sampling_digest: evo_core::model_protocol::sampling_digest_v1(protocol, sampling)
                    .unwrap(),
                request_timeout_seconds: 5,
            })
            .unwrap();
        json!({
            "call_id": "formal-call-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "dispatch_id": "disp-proc-r2",
            "new_dispatch": true,
            "projection": {
                "bundle_digest": evo_core::hash(b"bundle"),
                "instructions": ["solve task"],
                "tools": []
            },
            "model_digest": provider.model_digest,
            "provider_registration": provider
        })
    };

    let ok_commit = json!({
        "status": "complete",
        "value": {
            "receipt_id": null,
            "capture_id": null,
            "call_state": "finalized",
            "response_usable": false,
            "block_reason": "reconciled_without_response"
        }
    });

    // 2a) Local TLS accept-and-drop -> provider_connect_failed with possibly_billed=false, received_bytes=0, no response_sha256!
    {
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let drop_srv = tokio::spawn(async move {
            let (s, _) = tcp.accept().await.unwrap();
            drop(s);
        });
        let sock = dir.path().join("exec-r2-drop.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let prep_val = make_prep(
            &format!("https://127.0.0.1:{}/v1/chat/completions", addr.port()),
            PROV_KEY,
            PROV_SECRET,
        );
        let ok_c = ok_commit.clone();
        let auth = tokio::spawn(async move {
            let (mut s1, _) = listener.accept().await.unwrap();
            let r1 = read_one_framed_json(&mut s1, MAX_DEFAULT_REQUEST_FRAME_BYTES).await;
            assert_eq!(r1["command"]["operation"], "prepare_execution");
            write_one_framed_json(&mut s1, &json!({"status": "complete", "value": prep_val})).await;
            let (mut s2, _) = listener.accept().await.unwrap();
            let r2 = read_one_framed_json(&mut s2, MAX_COMMIT_EXECUTION_REQUEST_FRAME_BYTES).await;
            assert_eq!(r2["command"]["operation"], "commit_execution");
            assert_eq!(r2["command"]["outcome"]["kind"], "failed");
            write_one_framed_json(&mut s2, &ok_c).await;
        });
        let payload = serde_json::to_vec(&json!({
            "operation": "execute_task",
            "socket": sock.to_str().unwrap(),
            "expected_authority_uid": uid,
            "credential_environment_key": SOCK_KEY,
            "ticket_id": "ticket-proc-r2-drop",
            "target_id": "t1",
            "side": "candidate",
            "mandatory_context": "ctx",
            "task_input_utf8": "input",
            "max_cost_micros": 1000,
            "lease_seconds": 60
        }))
        .unwrap();
        let dir_path = dir.path().to_path_buf();
        let out = tokio::task::spawn_blocking(move || {
            run_formal_local_host(
                &dir_path,
                &[(SOCK_KEY, SOCK_SECRET), (PROV_KEY, PROV_SECRET)],
                &payload,
            )
        })
        .await
        .unwrap();
        auth.await.unwrap();
        drop_srv.await.unwrap();
        assert_eq!(out.status.code(), Some(0));
        let stderr_str = String::from_utf8_lossy(&out.stderr);
        let lines: Vec<&str> = stderr_str.lines().collect();
        assert_eq!(
            lines.len(),
            1,
            "real binary execute_task must emit 1 live stderr diagnostic line, got {lines:?}"
        );
        let diag: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(diag["event"], "formal_host_provider_call_failed");
        assert_eq!(diag["ticket_id"], "ticket-proc-r2-drop");
        assert_eq!(diag["dispatch_id"], "disp-proc-r2");
        assert_eq!(
            diag["call_id"],
            "formal-call-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        assert_eq!(diag["failure_kind"], "provider_connect_failed");
        assert_eq!(diag["possibly_billed"], false);
        assert_eq!(diag["received_bytes"], 0);
        assert!(diag.get("response_sha256").is_none());
        assert!(!stderr_str.contains(PROV_SECRET));
        assert!(!stderr_str.contains(SOCK_SECRET));
    }

    // 2b) Aliased provider secret == socket secret -> formal_host_credential_alias_refused on stderr!
    {
        let sock = dir.path().join("exec-r2-alias.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let prep_val = make_prep(
            "https://provider.fixture.invalid/v1/chat/completions",
            PROV_KEY,
            SOCK_SECRET,
        );
        let ok_c = ok_commit.clone();
        let auth = tokio::spawn(async move {
            let (mut s1, _) = listener.accept().await.unwrap();
            let _ = read_one_framed_json(&mut s1, MAX_DEFAULT_REQUEST_FRAME_BYTES).await;
            write_one_framed_json(&mut s1, &json!({"status": "complete", "value": prep_val})).await;
            let (mut s2, _) = listener.accept().await.unwrap();
            let _ = read_one_framed_json(&mut s2, MAX_COMMIT_EXECUTION_REQUEST_FRAME_BYTES).await;
            write_one_framed_json(&mut s2, &ok_c).await;
        });
        let payload = serde_json::to_vec(&json!({
            "operation": "execute_task",
            "socket": sock.to_str().unwrap(),
            "expected_authority_uid": uid,
            "credential_environment_key": SOCK_KEY,
            "ticket_id": "ticket-proc-r2-alias",
            "target_id": "t1",
            "side": "candidate",
            "mandatory_context": "ctx",
            "task_input_utf8": "input",
            "max_cost_micros": 1000,
            "lease_seconds": 60
        }))
        .unwrap();
        let dir_path = dir.path().to_path_buf();
        let out = tokio::task::spawn_blocking(move || {
            run_formal_local_host(
                &dir_path,
                &[(SOCK_KEY, SOCK_SECRET), (PROV_KEY, SOCK_SECRET)],
                &payload,
            )
        })
        .await
        .unwrap();
        auth.await.unwrap();
        assert_eq!(out.status.code(), Some(0));
        let stderr_str = String::from_utf8_lossy(&out.stderr);
        let lines: Vec<&str> = stderr_str.lines().collect();
        assert_eq!(lines.len(), 1, "expected 1 live stderr line, got {lines:?}");
        let diag: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(diag["event"], "formal_host_credential_alias_refused");
        assert!(!stderr_str.contains(SOCK_SECRET));
    }
}
