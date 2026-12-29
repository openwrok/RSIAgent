//! Contract tests keeping the in-process mock server aligned with the checked-in
//! HTTP route schemas, error-code registry, and the real `rsia serve` binary
//! (plan2:D-64, plan2:D-78, plan2:D-107, plan2:AM-34, plan2:AM-57, plan2:MT-04, plan2:MT-19).

mod support;

use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, Method};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs::File;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use support::mock_serve::{
    MockConfig, MockIdentity, RunningMock, check_binary_freshness, format_explicit_rsia_bin_notice,
    resolve_rsia_binary, resolve_rsia_binary_from,
};
use support::schema_check::{
    ErrorCodeRegistry, KNOWN_UNENFORCED_X_KEYWORDS, SchemaStore, jcs_canonical,
    load_capture_cli_routes, load_routes_manifest, repo_root, sha256_hex,
};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::time::timeout;

const NAMESPACE: &str = "contract-ns";
const AGENT_ACTOR: &str = "http-agent";
const AGENT_B_ACTOR: &str = "http-agent-b";
const EVALUATOR_ACTOR: &str = "evaluator";
const AGENT_TOKEN: &str = "contract-agent-token-0123456789";
const AGENT_B_TOKEN: &str = "contract-agent-b-token-01234567";
const HOST_TOKEN: &str = "contract-host-token-01234567890";
const ADMIN_TOKEN: &str = "contract-admin-token-0123456789";
const EVALUATOR_TOKEN: &str = "contract-eval-token-01234567890";
const WRONG_TOKEN: &str = "contract-wrong-token-0123456789";
const MAX_HTTP_BODY_BYTES: usize = 64 * 1024;

/// Routes verified by running the identical HTTP case table against both the
/// mock server and the real `rsia serve` binary.
const DUAL_RUN_ROUTES: &[(&str, &str)] = &[
    ("GET", "/healthz"),
    ("GET", "/v1/health"),
    ("GET", "/v2/health"),
    ("POST", "/v1/tools/prepare"),
    ("POST", "/v1/tools/feedback"),
    ("POST", "/v1/tools/propose"),
    ("POST", "/v1/tools/inspect"),
    ("POST", "/v1/host/trace"),
];

/// Routes present in the normative HTTP route table whose server-side handlers
/// are not yet wired in the real binary. Each is mounted and schema-verified in
/// the mock server and probed against real `rsia serve` to assert unmounted 404
/// so this list fails loudly the moment a route lands on the real server.
const MOCK_ONLY_ROUTES: &[(&str, &str)] = &[
    ("POST", "/v1/host/memory/ingest_trace"),
    ("POST", "/v1/host/memory/snapshot"),
    ("POST", "/v1/host/memory/snapshot/renew"),
    ("POST", "/v1/host/memory/promote_scope"),
    ("GET", "/v1/host/memory/promotion"),
];

/// Baseline routes already wired on the real server outside the bridge/recall
/// client surface. Tracked here so the manifest partition covers every entry in
/// `routes.json` with zero silent gaps.
const EXISTING_NON_BRIDGE_ROUTES: &[(&str, &str)] = &[
    ("POST", "/v1/host/snapshot"),
    ("POST", "/v1/host/application"),
    ("POST", "/v1/manage/control.review"),
    ("POST", "/v1/manage/{operation}"),
    ("GET", "/v1/manage/jobs/{job_id}"),
    ("POST", "/v1/manage/jobs/{job_id}/cancel"),
];

#[derive(Debug, Clone, Copy)]
enum DynamicFormat {
    GitSha,
    Identifier,
    UnixTimestamp,
    Sha256Hex,
}

#[derive(Debug, Clone, Copy)]
struct DynamicFieldRule {
    case_prefix: &'static str,
    json_path: &'static str,
    format: DynamicFormat,
    reason: &'static str,
}

/// Explicit, bounded allowlist of fields whose exact value legitimately differs
/// between independent runs of `mock_serve` and `rsia serve`. Every field not
/// matched here is compared strictly value-for-value (including JSON type,
/// array length, and element order). Even listed fields are still checked for
/// exact JSON type and wire format on both servers.
const DYNAMIC_FIELDS: &[DynamicFieldRule] = &[
    DynamicFieldRule {
        case_prefix: "v1_health_allow_",
        json_path: "$.git_sha",
        format: DynamicFormat::GitSha,
        reason: "real binary embeds build-time HEAD commit SHA while mock uses deterministic zero SHA",
    },
    DynamicFieldRule {
        case_prefix: "v2_health_allow_",
        json_path: "$.git_sha",
        format: DynamicFormat::GitSha,
        reason: "real binary embeds build-time HEAD commit SHA while mock uses deterministic zero SHA",
    },
    DynamicFieldRule {
        case_prefix: "prepare_allow_",
        json_path: "$.run.id",
        format: DynamicFormat::Identifier,
        reason: "server-generated run identifier differs between mock sequence ID and real hash ID",
    },
    DynamicFieldRule {
        case_prefix: "prepare_allow_",
        json_path: "$.run.snapshot_id",
        format: DynamicFormat::Identifier,
        reason: "server-generated run snapshot identifier derives from server run identifier",
    },
    DynamicFieldRule {
        case_prefix: "prepare_allow_",
        json_path: "$.run.created_at",
        format: DynamicFormat::UnixTimestamp,
        reason: "wall-clock run creation timestamp differs between independent server runs",
    },
    DynamicFieldRule {
        case_prefix: "feedback_allow",
        json_path: "$.id",
        format: DynamicFormat::Identifier,
        reason: "server-generated feedback record identifier differs between mock and real storage",
    },
    DynamicFieldRule {
        case_prefix: "feedback_allow",
        json_path: "$.request.run_id",
        format: DynamicFormat::Identifier,
        reason: "echoes the per-server generated run identifier returned by prepare",
    },
    DynamicFieldRule {
        case_prefix: "propose_allow",
        json_path: "$.id",
        format: DynamicFormat::Identifier,
        reason: "server-generated candidate identifier differs between mock and real storage",
    },
    DynamicFieldRule {
        case_prefix: "propose_allow",
        json_path: "$.proposal.run_id",
        format: DynamicFormat::Identifier,
        reason: "echoes the per-server generated run identifier returned by prepare",
    },
    DynamicFieldRule {
        case_prefix: "propose_allow",
        json_path: "$.proposal.parent_snapshot",
        format: DynamicFormat::Identifier,
        reason: "echoes the per-server generated snapshot identifier returned by prepare",
    },
    DynamicFieldRule {
        case_prefix: "propose_allow",
        json_path: "$.digest",
        format: DynamicFormat::Sha256Hex,
        reason: "candidate digest hashes proposal including per-server run_id and parent_snapshot",
    },
    DynamicFieldRule {
        case_prefix: "propose_allow",
        json_path: "$.created_at",
        format: DynamicFormat::UnixTimestamp,
        reason: "wall-clock candidate creation timestamp differs between independent server runs",
    },
    DynamicFieldRule {
        case_prefix: "inspect_allow_run_",
        json_path: "$.id",
        format: DynamicFormat::Identifier,
        reason: "server-generated run identifier differs between mock and real storage",
    },
    DynamicFieldRule {
        case_prefix: "inspect_allow_run_",
        json_path: "$.snapshot_id",
        format: DynamicFormat::Identifier,
        reason: "server-generated run snapshot identifier derives from server run identifier",
    },
    DynamicFieldRule {
        case_prefix: "inspect_allow_run_",
        json_path: "$.created_at",
        format: DynamicFormat::UnixTimestamp,
        reason: "wall-clock run creation timestamp differs between independent server runs",
    },
    DynamicFieldRule {
        case_prefix: "inspect_allow_feedback_",
        json_path: "$.id",
        format: DynamicFormat::Identifier,
        reason: "server-generated feedback record identifier differs between mock and real storage",
    },
    DynamicFieldRule {
        case_prefix: "inspect_allow_feedback_",
        json_path: "$.request.run_id",
        format: DynamicFormat::Identifier,
        reason: "echoes the per-server generated run identifier returned by prepare",
    },
    DynamicFieldRule {
        case_prefix: "inspect_allow_candidate_",
        json_path: "$.id",
        format: DynamicFormat::Identifier,
        reason: "server-generated candidate identifier differs between mock and real storage",
    },
    DynamicFieldRule {
        case_prefix: "inspect_allow_candidate_",
        json_path: "$.proposal.run_id",
        format: DynamicFormat::Identifier,
        reason: "echoes the per-server generated run identifier returned by prepare",
    },
    DynamicFieldRule {
        case_prefix: "inspect_allow_candidate_",
        json_path: "$.proposal.parent_snapshot",
        format: DynamicFormat::Identifier,
        reason: "echoes the per-server generated snapshot identifier returned by prepare",
    },
    DynamicFieldRule {
        case_prefix: "inspect_allow_candidate_",
        json_path: "$.digest",
        format: DynamicFormat::Sha256Hex,
        reason: "candidate digest hashes proposal including per-server run_id and parent_snapshot",
    },
    DynamicFieldRule {
        case_prefix: "inspect_allow_candidate_",
        json_path: "$.created_at",
        format: DynamicFormat::UnixTimestamp,
        reason: "wall-clock candidate creation timestamp differs between independent server runs",
    },
];

fn lookup_dynamic_rule(case_name: &str, json_path: &str) -> Option<&'static DynamicFieldRule> {
    DYNAMIC_FIELDS
        .iter()
        .find(|rule| case_name.starts_with(rule.case_prefix) && rule.json_path == json_path)
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn validate_dynamic_value(
    side: &str,
    path: &str,
    value: &Value,
    rule: &DynamicFieldRule,
) -> Result<(), String> {
    match rule.format {
        DynamicFormat::GitSha => {
            let Some(s) = value.as_str() else {
                return Err(format!(
                    "{side} {path}: expected git_sha string (reason: {}), got {value}",
                    rule.reason
                ));
            };
            if s != "unknown" && !is_lower_hex(s, 40) {
                return Err(format!("{side} {path}: invalid git_sha {s:?}"));
            }
        }
        DynamicFormat::Identifier => {
            let Some(s) = value.as_str() else {
                return Err(format!(
                    "{side} {path}: expected identifier string (reason: {}), got {value}",
                    rule.reason
                ));
            };
            if evo_core::identifier(s).is_err() {
                return Err(format!("{side} {path}: invalid identifier {s:?}"));
            }
        }
        DynamicFormat::UnixTimestamp => {
            let Some(ts) = value.as_i64() else {
                return Err(format!(
                    "{side} {path}: expected integer timestamp (reason: {}), got {value}",
                    rule.reason
                ));
            };
            if ts <= 0 {
                return Err(format!("{side} {path}: timestamp must be > 0, got {ts}"));
            }
        }
        DynamicFormat::Sha256Hex => {
            let Some(s) = value.as_str() else {
                return Err(format!(
                    "{side} {path}: expected sha256 string (reason: {}), got {value}",
                    rule.reason
                ));
            };
            if !is_lower_hex(s, 64) {
                return Err(format!("{side} {path}: invalid lowercase sha256 {s:?}"));
            }
        }
    }
    Ok(())
}

fn compare_values_recursive(
    case_name: &str,
    path: &str,
    mock: &Value,
    real: &Value,
) -> Result<(), String> {
    if let Some(rule) = lookup_dynamic_rule(case_name, path) {
        validate_dynamic_value("mock", path, mock, rule)?;
        validate_dynamic_value("real", path, real, rule)?;
        return Ok(());
    }
    match (mock, real) {
        (Value::Null, Value::Null) => Ok(()),
        (Value::Bool(a), Value::Bool(b)) if a == b => Ok(()),
        (Value::String(a), Value::String(b)) if a == b => Ok(()),
        (Value::Number(a), Value::Number(b)) => {
            let eq = if let (Some(ia), Some(ib)) = (a.as_i64(), b.as_i64()) {
                ia == ib
            } else if let (Some(ua), Some(ub)) = (a.as_u64(), b.as_u64()) {
                ua == ub
            } else {
                a == b && a.is_f64() == b.is_f64()
            };
            if eq {
                Ok(())
            } else {
                Err(format!("{path}: number mismatch mock={a} real={b}"))
            }
        }
        (Value::Array(a), Value::Array(b)) => {
            if a.len() != b.len() {
                return Err(format!(
                    "{path}: array length mismatch mock={} ({a:?}) real={} ({b:?})",
                    a.len(),
                    b.len()
                ));
            }
            for (idx, (ma, rb)) in a.iter().zip(b.iter()).enumerate() {
                compare_values_recursive(case_name, &format!("{path}[{idx}]"), ma, rb)?;
            }
            Ok(())
        }
        (Value::Object(a), Value::Object(b)) => {
            let a_keys: BTreeSet<&String> = a.keys().collect();
            let b_keys: BTreeSet<&String> = b.keys().collect();
            if a_keys != b_keys {
                return Err(format!(
                    "{path}: object keys mismatch mock={a_keys:?} real={b_keys:?}"
                ));
            }
            for (k, mv) in a {
                let rv = &b[k];
                compare_values_recursive(case_name, &format!("{path}.{k}"), mv, rv)?;
            }
            Ok(())
        }
        _ => Err(format!(
            "{path}: value or type mismatch mock={mock} real={real}"
        )),
    }
}

fn assert_values_match(case_name: &str, mock: &Value, real: &Value) {
    compare_values_recursive(case_name, "$", mock, real).unwrap_or_else(|e| {
        panic!("[{case_name}] mock vs real value mismatch: {e}\nmock={mock}\nreal={real}")
    });
}

struct RealServe {
    base_url: String,
    _child: tokio::process::Child,
    _dir: tempfile::TempDir,
}

impl RealServe {
    async fn spawn(with_tokens: bool) -> Self {
        let bin = resolve_rsia_binary();
        let dir = {
            let mut builder = tempfile::Builder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                builder.permissions(std::fs::Permissions::from_mode(0o700));
            }
            builder.tempdir().expect("create private temp dir")
        };
        let db = dir.path().join("rsia.sqlite3");

        let mut cmd = Command::new(&bin);
        cmd.current_dir(dir.path())
            .env_clear()
            .args([
                "serve",
                "--namespace",
                NAMESPACE,
                "--actor",
                AGENT_ACTOR,
                "--evaluator-actor",
                EVALUATOR_ACTOR,
                "--bind",
                "127.0.0.1:0",
                "--data",
            ])
            .arg(&db)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        if with_tokens {
            cmd.env("RSIA_HTTP_TOKEN", AGENT_TOKEN)
                .env("RSIA_HOST_TOKEN", HOST_TOKEN)
                .env("RSIA_ADMIN_TOKEN", ADMIN_TOKEN)
                .env("RSIA_EVALUATOR_TOKEN", EVALUATOR_TOKEN);
        }

        let mut child = cmd
            .spawn()
            .unwrap_or_else(|e| panic!("failed to spawn {}: {e}", bin.display()));
        let stderr = child.stderr.take().expect("stderr piped");
        let mut lines = BufReader::new(stderr).lines();
        let addr = timeout(Duration::from_secs(30), async {
            let mut seen = Vec::new();
            while let Some(line) = lines.next_line().await.expect("read serve stderr") {
                if let Some(rest) = line.strip_prefix("rsia http listening on ") {
                    return rest.trim().to_string();
                }
                seen.push(line);
            }
            panic!(
                "real rsia serve exited before listening; stderr:\n{}",
                seen.join("\n")
            );
        })
        .await
        .expect("timed out waiting for real rsia serve to listen");

        // Drain stderr in the background so the child never blocks on pipe writes.
        tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });

        Self {
            base_url: format!("http://{addr}"),
            _child: child,
            _dir: dir,
        }
    }
}

#[derive(Debug)]
struct Observed {
    status: u16,
    body: Value,
    error_code: Option<String>,
}

#[derive(Debug)]
struct RawObserved {
    status: u16,
    bytes: Vec<u8>,
}

#[derive(Clone)]
struct CaseSpec {
    name: &'static str,
    method: Method,
    path: &'static str,
    token: Option<&'static str>,
    extra_headers: &'static [(&'static str, &'static str)],
    raw_body: Option<String>,
    expected_status: u16,
    expected_error_code: Option<&'static str>,
    response_schema: Option<&'static str>,
}

impl CaseSpec {
    fn with_body(&self, body: String) -> Self {
        let mut cloned = self.clone();
        cloned.raw_body = Some(body);
        cloned
    }
}

async fn send_raw(
    client: &Client,
    base_url: &str,
    method: Method,
    path: &str,
    token: Option<&str>,
    extra_headers: &[(&str, &str)],
    raw_body: Option<&str>,
) -> RawObserved {
    let mut headers = HeaderMap::new();
    if let Some(tok) = token {
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {tok}")).unwrap(),
        );
    }
    for (k, v) in extra_headers {
        headers.insert(
            HeaderName::from_bytes(k.as_bytes()).unwrap(),
            HeaderValue::from_str(v).unwrap(),
        );
    }
    let mut req = client
        .request(method, format!("{base_url}{path}"))
        .headers(headers);
    if let Some(body) = raw_body {
        req = req
            .header(CONTENT_TYPE, "application/json")
            .body(body.to_string());
    }
    let resp = req
        .send()
        .await
        .unwrap_or_else(|e| panic!("request to {base_url}{path} failed: {e}"));
    let status = resp.status().as_u16();
    let bytes = resp.bytes().await.unwrap().to_vec();
    RawObserved { status, bytes }
}

async fn send_case(client: &Client, base_url: &str, spec: &CaseSpec) -> Observed {
    let raw = send_raw(
        client,
        base_url,
        spec.method.clone(),
        spec.path,
        spec.token,
        spec.extra_headers,
        spec.raw_body.as_deref(),
    )
    .await;
    let body: Value = serde_json::from_slice(&raw.bytes).unwrap_or_else(|e| {
        panic!(
            "case {} returned non-JSON (status {}): {e}; raw={}",
            spec.name,
            raw.status,
            String::from_utf8_lossy(&raw.bytes)
        )
    });
    let error_code = body
        .get("error")
        .and_then(|e| e.get("code"))
        .and_then(Value::as_str)
        .map(String::from);
    Observed {
        status: raw.status,
        body,
        error_code,
    }
}

fn assert_case_matches(
    spec: &CaseSpec,
    mock: &Observed,
    real: &Observed,
    schemas: &SchemaStore,
    errors: &ErrorCodeRegistry,
) {
    assert_eq!(
        mock.status, spec.expected_status,
        "[{}] mock status mismatch: body={}",
        spec.name, mock.body
    );
    assert_eq!(
        real.status, spec.expected_status,
        "[{}] real status mismatch: body={}",
        spec.name, real.body
    );
    assert_eq!(
        mock.status, real.status,
        "[{}] mock vs real status mismatch",
        spec.name
    );
    assert_eq!(
        mock.error_code.as_deref(),
        spec.expected_error_code,
        "[{}] mock error code mismatch: body={}",
        spec.name,
        mock.body
    );
    assert_eq!(
        real.error_code.as_deref(),
        spec.expected_error_code,
        "[{}] real error code mismatch: body={}",
        spec.name,
        real.body
    );
    assert_eq!(
        mock.error_code, real.error_code,
        "[{}] mock vs real error code mismatch",
        spec.name
    );
    assert_values_match(spec.name, &mock.body, &real.body);

    let route = format!("{} {}", spec.method.as_str(), spec.path);
    if spec.expected_status >= 400 {
        errors
            .validate_error(&route, mock.status, &mock.body, schemas)
            .unwrap_or_else(|e| panic!("[{}] mock error contract violation: {e}", spec.name));
        errors
            .validate_error(&route, real.status, &real.body, schemas)
            .unwrap_or_else(|e| panic!("[{}] real error contract violation: {e}", spec.name));
    } else if let Some(schema) = spec.response_schema {
        schemas
            .validate(schema, &mock.body)
            .unwrap_or_else(|e| panic!("[{}] mock schema {schema} violation: {e}", spec.name));
        schemas
            .validate(schema, &real.body)
            .unwrap_or_else(|e| panic!("[{}] real schema {schema} violation: {e}", spec.name));
    }
}

/// Constructs a valid `StoredTraceAuthority` JSON payload matching real `rsia serve`.
fn make_trace_authority_json(
    run_id: &str,
    parent_family: &str,
    body_bytes: &[u8],
    excerpt_override: Option<&str>,
    diagnosis: Value,
    seed: u64,
) -> Value {
    let digest = sha256_hex(body_bytes);
    let excerpt = excerpt_override
        .map(String::from)
        .unwrap_or_else(|| String::from_utf8(body_bytes.to_vec()).expect("utf-8 trace body"));
    json!({
        "schema_version": "rsia.optimization.source.v1",
        "record": {
            "id": run_id,
            "body": body_bytes,
            "parent_family": parent_family,
            "task_origin": "trusted_run",
            "execution_attestation": "trusted_host",
            "purpose": "development"
        },
        "trace": {
            "run_id": run_id,
            "parent_family": parent_family,
            "source_digest": digest,
            "purpose": "development",
            "outcome": "task_failure",
            "diagnosis": diagnosis,
            "excerpt": excerpt,
            "seed": seed
        },
        "excerpt_start": 0,
        "excerpt_end": body_bytes.len()
    })
}

fn padded_prepare_json(request_key: &str, total_bytes: usize) -> String {
    let base = json!({
        "request_key": request_key,
        "goal": "exact boundary check",
        "capabilities": []
    })
    .to_string();
    assert!(
        total_bytes >= base.len(),
        "total_bytes {total_bytes} smaller than base payload {}",
        base.len()
    );
    let mut out = String::with_capacity(total_bytes);
    out.push_str(&base);
    out.extend(std::iter::repeat_n(' ', total_bytes - base.len()));
    assert_eq!(out.len(), total_bytes);
    out
}

#[test]
fn missing_rsia_binary_fails_instead_of_skipping() {
    let missing = PathBuf::from("/nonexistent/rsia-binary-for-contract-test");
    let err = resolve_rsia_binary_from(Some(missing)).expect_err("missing binary must fail");
    assert!(
        err.contains("rsia"),
        "error message should mention rsia binary: {err}"
    );
}

#[test]
fn stale_rsia_binary_fails_with_rebuild_hint() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bin = dir.path().join("rsia");
    let src_dir = dir.path().join("src");
    std::fs::create_dir(&src_dir).expect("mkdir src");
    let src_file = src_dir.join("lib.rs");

    std::fs::write(&bin, b"fake-rsia-binary").expect("write fake bin");
    std::fs::write(&src_file, b"// updated source").expect("write fake src");

    let older = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let newer = UNIX_EPOCH + Duration::from_secs(1_700_000_120);
    File::options()
        .write(true)
        .open(&bin)
        .unwrap()
        .set_modified(older)
        .unwrap();
    File::options()
        .write(true)
        .open(&src_file)
        .unwrap()
        .set_modified(newer)
        .unwrap();

    let err = check_binary_freshness(&bin, std::slice::from_ref(&src_dir))
        .expect_err("stale binary must fail");
    assert!(
        err.contains("cargo build -p rsia"),
        "stale error must instruct rebuilding rsia: {err}"
    );
    assert!(
        err.contains("lib.rs"),
        "stale error should identify newer source file: {err}"
    );

    // Updating the binary mtime past the newest source makes freshness pass.
    let freshest = SystemTime::now() + Duration::from_secs(60);
    File::options()
        .write(true)
        .open(&bin)
        .unwrap()
        .set_modified(freshest)
        .unwrap();
    check_binary_freshness(&bin, &[src_dir]).expect("fresh binary must pass");
}

#[test]
fn explicit_rsia_bin_skips_mtime_check_and_reports_path_and_sha256() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bin = dir.path().join("rsia-override");
    let content = b"explicit-rsia-override-bytes";
    std::fs::write(&bin, content).expect("write override bin");
    // Deliberately stamp an ancient mtime to prove explicit RSIA_BIN skips staleness checks.
    File::options()
        .write(true)
        .open(&bin)
        .unwrap()
        .set_modified(UNIX_EPOCH + Duration::from_secs(10))
        .unwrap();

    let resolved = resolve_rsia_binary_from(Some(bin.clone()))
        .expect("explicit RSIA_BIN should skip staleness check");
    assert_eq!(resolved, bin);

    let expected_sha = sha256_hex(content);
    let notice = format_explicit_rsia_bin_notice(&bin).expect("format notice");
    assert!(
        notice.contains(&bin.display().to_string()),
        "notice must include binary path: {notice}"
    );
    assert!(
        notice.contains(&expected_sha),
        "notice must include sha256 {expected_sha}: {notice}"
    );
}

#[test]
fn value_level_comparator_catches_type_scalar_and_array_drift() {
    // Exact match passes.
    compare_values_recursive(
        "healthz_allow",
        "$",
        &json!({"status": "ok"}),
        &json!({"status": "ok"}),
    )
    .expect("identical values pass");

    // Scalar value drift fails.
    assert!(
        compare_values_recursive(
            "healthz_allow",
            "$",
            &json!({"status": "degraded"}),
            &json!({"status": "ok"}),
        )
        .is_err()
    );

    // Null vs string fails (old key_tree collapsed both to Scalar).
    assert!(
        compare_values_recursive(
            "v2_health_allow_agent",
            "$",
            &json!({"caller": {"host_class": "claude-code"}}),
            &json!({"caller": {"host_class": null}}),
        )
        .is_err()
    );

    // Boolean flip fails.
    assert!(
        compare_values_recursive(
            "v2_health_allow_agent",
            "$",
            &json!({"self_approval_prevented": true}),
            &json!({"self_approval_prevented": false}),
        )
        .is_err()
    );

    // Array length or order drift fails.
    assert!(
        compare_values_recursive(
            "prepare_allow_v1",
            "$",
            &json!({"limitations": ["a"]}),
            &json!({"limitations": ["a", "b"]}),
        )
        .is_err()
    );
    assert!(
        compare_values_recursive(
            "prepare_allow_v1",
            "$",
            &json!({"limitations": ["b", "a"]}),
            &json!({"limitations": ["a", "b"]}),
        )
        .is_err()
    );

    // Dynamic field still rejects wrong type or malformed format.
    assert!(
        compare_values_recursive(
            "v1_health_allow_agent",
            "$",
            &json!({"git_sha": "not-a-40-hex-sha"}),
            &json!({"git_sha": "unknown"}),
        )
        .is_err()
    );
    assert!(
        compare_values_recursive(
            "prepare_allow_v1",
            "$",
            &json!({"run": {"created_at": "1760000001"}}),
            &json!({"run": {"created_at": 1_760_000_001}}),
        )
        .is_err()
    );
}

#[tokio::test]
async fn route_manifest_matches_n4_routes_json() {
    let manifest_routes = load_routes_manifest();
    assert_eq!(
        manifest_routes.len(),
        19,
        "normative routes.json should define 19 routes"
    );

    let mut seen = BTreeSet::new();
    for group in [
        DUAL_RUN_ROUTES,
        MOCK_ONLY_ROUTES,
        EXISTING_NON_BRIDGE_ROUTES,
    ] {
        for (method, path) in group {
            let key = ((*method).to_string(), (*path).to_string());
            assert!(
                seen.insert(key.clone()),
                "duplicate route in partition: {key:?}"
            );
        }
    }
    assert_eq!(
        seen, manifest_routes,
        "partition of dual-run + mock-only + non-bridge routes must equal normative routes.json"
    );

    let mock = RunningMock::spawn(MockConfig::multi_identity_bridge(
        NAMESPACE,
        AGENT_TOKEN,
        HOST_TOKEN,
        ADMIN_TOKEN,
    ))
    .await;
    let mounted: BTreeSet<(String, String)> = mock.mounted_routes().into_iter().collect();
    for (method, path) in DUAL_RUN_ROUTES.iter().chain(MOCK_ONLY_ROUTES.iter()) {
        assert!(
            mounted.contains(&((*method).to_string(), (*path).to_string())),
            "mock_serve must mount {method} {path}"
        );
    }
    for route in load_capture_cli_routes() {
        assert!(
            mounted.contains(&route),
            "mock_serve must mount capture CLI route {route:?}"
        );
    }
}

/// Probes every route in `MOCK_ONLY_ROUTES` against the real `rsia serve`
/// binary and asserts it is currently unmounted (HTTP 404 with empty body).
/// The moment any of these routes is wired on the real server, this test turns
/// red so the route is promoted into `DUAL_RUN_ROUTES`.
#[tokio::test]
async fn mock_only_routes_are_unmounted_on_real_serve() {
    let real = RealServe::spawn(true).await;
    let client = Client::builder().no_proxy().build().unwrap();

    for &(method_str, path) in MOCK_ONLY_ROUTES {
        let method = Method::from_bytes(method_str.as_bytes()).unwrap();
        let body = if method == Method::POST {
            Some("{}")
        } else {
            None
        };
        let raw = send_raw(
            &client,
            &real.base_url,
            method,
            path,
            Some(HOST_TOKEN),
            &[],
            body,
        )
        .await;
        assert!(
            raw.status == 404 && raw.bytes.is_empty(),
            "MOCK_ONLY_ROUTES entry `{method_str} {path}` is no longer an unmounted 404 on real rsia serve (got status={}, body={:?}); promote it to DUAL_RUN_ROUTES",
            raw.status,
            String::from_utf8_lossy(&raw.bytes)
        );
    }
}

#[tokio::test]
async fn dual_run_contract_table_matches_mock_and_real_serve() {
    let schemas = SchemaStore::load_default();
    let errors = ErrorCodeRegistry::load_default();
    let real = RealServe::spawn(true).await;
    let mock = RunningMock::spawn(MockConfig::single_identity_parity(
        NAMESPACE,
        AGENT_ACTOR,
        AGENT_TOKEN,
        HOST_TOKEN,
        ADMIN_TOKEN,
        EVALUATOR_ACTOR,
        EVALUATOR_TOKEN,
    ))
    .await;
    let client = Client::builder().no_proxy().build().unwrap();

    // Phase 1: Stateless health and error-path parity table across both servers.
    let phase1: Vec<CaseSpec> = vec![
        CaseSpec {
            name: "healthz_allow",
            method: Method::GET,
            path: "/healthz",
            token: None,
            extra_headers: &[],
            raw_body: None,
            expected_status: 200,
            expected_error_code: None,
            response_schema: None,
        },
        CaseSpec {
            name: "healthz_reject_identity_header",
            method: Method::GET,
            path: "/healthz",
            token: None,
            extra_headers: &[("x-actor", "spoofed")],
            raw_body: None,
            expected_status: 403,
            expected_error_code: Some("identity_headers_forbidden"),
            response_schema: None,
        },
        CaseSpec {
            name: "healthz_reject_nonempty_body",
            method: Method::GET,
            path: "/healthz",
            token: None,
            extra_headers: &[],
            raw_body: Some("{}".into()),
            expected_status: 413,
            expected_error_code: Some("payload_too_large"),
            response_schema: None,
        },
        CaseSpec {
            name: "v1_health_allow_agent",
            method: Method::GET,
            path: "/v1/health",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: None,
            expected_status: 200,
            expected_error_code: None,
            response_schema: Some("v1-health.response.schema.json"),
        },
        CaseSpec {
            name: "v1_health_allow_host",
            method: Method::GET,
            path: "/v1/health",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: None,
            expected_status: 200,
            expected_error_code: None,
            response_schema: Some("v1-health.response.schema.json"),
        },
        CaseSpec {
            name: "v1_health_allow_admin",
            method: Method::GET,
            path: "/v1/health",
            token: Some(ADMIN_TOKEN),
            extra_headers: &[],
            raw_body: None,
            expected_status: 200,
            expected_error_code: None,
            response_schema: Some("v1-health.response.schema.json"),
        },
        CaseSpec {
            name: "v1_health_allow_evaluator",
            method: Method::GET,
            path: "/v1/health",
            token: Some(EVALUATOR_TOKEN),
            extra_headers: &[],
            raw_body: None,
            expected_status: 200,
            expected_error_code: None,
            response_schema: Some("v1-health.response.schema.json"),
        },
        CaseSpec {
            name: "v1_health_reject_missing_token",
            method: Method::GET,
            path: "/v1/health",
            token: None,
            extra_headers: &[],
            raw_body: None,
            expected_status: 401,
            expected_error_code: Some("bearer_token_required"),
            response_schema: None,
        },
        CaseSpec {
            name: "v1_health_reject_invalid_token",
            method: Method::GET,
            path: "/v1/health",
            token: Some(WRONG_TOKEN),
            extra_headers: &[],
            raw_body: None,
            expected_status: 401,
            expected_error_code: Some("invalid_bearer_token"),
            response_schema: None,
        },
        CaseSpec {
            name: "v1_health_reject_identity_header",
            method: Method::GET,
            path: "/v1/health",
            token: Some(AGENT_TOKEN),
            extra_headers: &[("x-role", "admin")],
            raw_body: None,
            expected_status: 403,
            expected_error_code: Some("identity_headers_forbidden"),
            response_schema: None,
        },
        CaseSpec {
            name: "v1_health_reject_nonempty_body",
            method: Method::GET,
            path: "/v1/health",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some("{}".into()),
            expected_status: 413,
            expected_error_code: Some("payload_too_large"),
            response_schema: None,
        },
        CaseSpec {
            name: "v2_health_allow_agent",
            method: Method::GET,
            path: "/v2/health",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: None,
            expected_status: 200,
            expected_error_code: None,
            response_schema: Some("v2-health.response.schema.json"),
        },
        CaseSpec {
            name: "v2_health_allow_host",
            method: Method::GET,
            path: "/v2/health",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: None,
            expected_status: 200,
            expected_error_code: None,
            response_schema: Some("v2-health.response.schema.json"),
        },
        CaseSpec {
            name: "v2_health_allow_admin",
            method: Method::GET,
            path: "/v2/health",
            token: Some(ADMIN_TOKEN),
            extra_headers: &[],
            raw_body: None,
            expected_status: 200,
            expected_error_code: None,
            response_schema: Some("v2-health.response.schema.json"),
        },
        CaseSpec {
            name: "v2_health_reject_missing_token",
            method: Method::GET,
            path: "/v2/health",
            token: None,
            extra_headers: &[],
            raw_body: None,
            expected_status: 401,
            expected_error_code: Some("bearer_token_required"),
            response_schema: None,
        },
        CaseSpec {
            name: "v2_health_reject_identity_header",
            method: Method::GET,
            path: "/v2/health",
            token: Some(AGENT_TOKEN),
            extra_headers: &[("x-namespace", "other")],
            raw_body: None,
            expected_status: 403,
            expected_error_code: Some("identity_headers_forbidden"),
            response_schema: None,
        },
        CaseSpec {
            name: "v2_health_reject_nonempty_body",
            method: Method::GET,
            path: "/v2/health",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some("{}".into()),
            expected_status: 413,
            expected_error_code: Some("payload_too_large"),
            response_schema: None,
        },
        CaseSpec {
            name: "prepare_reject_missing_token",
            method: Method::POST,
            path: "/v1/tools/prepare",
            token: None,
            extra_headers: &[],
            raw_body: Some(json!({"request_key":"rk-no-auth","goal":"check auth"}).to_string()),
            expected_status: 401,
            expected_error_code: Some("bearer_token_required"),
            response_schema: None,
        },
        CaseSpec {
            name: "prepare_reject_invalid_token",
            method: Method::POST,
            path: "/v1/tools/prepare",
            token: Some(WRONG_TOKEN),
            extra_headers: &[],
            raw_body: Some(json!({"request_key":"rk-bad-auth","goal":"check auth"}).to_string()),
            expected_status: 401,
            expected_error_code: Some("invalid_bearer_token"),
            response_schema: None,
        },
        CaseSpec {
            name: "prepare_reject_identity_header",
            method: Method::POST,
            path: "/v1/tools/prepare",
            token: Some(AGENT_TOKEN),
            extra_headers: &[("x-actor", "other")],
            raw_body: Some(json!({"request_key":"rk-hdr","goal":"check header"}).to_string()),
            expected_status: 403,
            expected_error_code: Some("identity_headers_forbidden"),
            response_schema: None,
        },
        CaseSpec {
            name: "prepare_reject_body_identity_actor",
            method: Method::POST,
            path: "/v1/tools/prepare",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                json!({"request_key":"rk-body-id","goal":"check body","actor":"spoof"}).to_string(),
            ),
            expected_status: 403,
            expected_error_code: Some("body_identity_forbidden"),
            response_schema: None,
        },
        CaseSpec {
            name: "prepare_reject_body_identity_role",
            method: Method::POST,
            path: "/v1/tools/prepare",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                json!({"request_key":"rk-body-role","goal":"check body","role":"admin"})
                    .to_string(),
            ),
            expected_status: 403,
            expected_error_code: Some("body_identity_forbidden"),
            response_schema: None,
        },
        CaseSpec {
            name: "prepare_reject_body_identity_namespace",
            method: Method::POST,
            path: "/v1/tools/prepare",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                json!({"request_key":"rk-body-ns","goal":"check body","namespace":"other"})
                    .to_string(),
            ),
            expected_status: 403,
            expected_error_code: Some("body_identity_forbidden"),
            response_schema: None,
        },
        CaseSpec {
            name: "prepare_reject_unknown_field",
            method: Method::POST,
            path: "/v1/tools/prepare",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                json!({"request_key":"rk-unk","goal":"check unk","extra_key":1}).to_string(),
            ),
            expected_status: 400,
            expected_error_code: Some("invalid_prepare_payload"),
            response_schema: None,
        },
        CaseSpec {
            name: "prepare_reject_duplicate_json_key",
            method: Method::POST,
            path: "/v1/tools/prepare",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(r#"{"request_key":"rk-dup","goal":"a","goal":"b"}"#.into()),
            expected_status: 400,
            expected_error_code: Some("invalid_prepare_payload"),
            response_schema: None,
        },
        CaseSpec {
            name: "prepare_reject_wrong_role_host",
            method: Method::POST,
            path: "/v1/tools/prepare",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(json!({"request_key":"rk-host","goal":"check role"}).to_string()),
            expected_status: 403,
            expected_error_code: Some("forbidden"),
            response_schema: None,
        },
        CaseSpec {
            name: "prepare_reject_blank_goal",
            method: Method::POST,
            path: "/v1/tools/prepare",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(json!({"request_key":"rk-blank","goal":"   "}).to_string()),
            expected_status: 400,
            expected_error_code: Some("invalid_input"),
            response_schema: None,
        },
        CaseSpec {
            name: "prepare_reject_invalid_request_key",
            method: Method::POST,
            path: "/v1/tools/prepare",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(json!({"request_key":"bad key!","goal":"check key"}).to_string()),
            expected_status: 400,
            expected_error_code: Some("invalid_input"),
            response_schema: None,
        },
    ];

    for spec in &phase1 {
        let mock_obs = send_case(&client, &mock.base_url, spec).await;
        let real_obs = send_case(&client, &real.base_url, spec).await;
        assert_case_matches(spec, &mock_obs, &real_obs, &schemas, &errors);
    }

    // Phase 2: Stateful v1 four-tool workflow run identically against mock and real serve.
    let prepare_allow = CaseSpec {
        name: "prepare_allow_v1",
        method: Method::POST,
        path: "/v1/tools/prepare",
        token: Some(AGENT_TOKEN),
        extra_headers: &[],
        raw_body: Some(
            json!({
                "request_key": "rk-dual-1",
                "goal": "diagnose flaky parser test",
                "capabilities": ["fs_read"]
            })
            .to_string(),
        ),
        expected_status: 200,
        expected_error_code: None,
        response_schema: None,
    };
    let mock_prep = send_case(&client, &mock.base_url, &prepare_allow).await;
    let real_prep = send_case(&client, &real.base_url, &prepare_allow).await;
    assert_case_matches(&prepare_allow, &mock_prep, &real_prep, &schemas, &errors);

    // Replay same key & payload returns identical run ID on each server.
    let mock_prep_replay = send_case(&client, &mock.base_url, &prepare_allow).await;
    let real_prep_replay = send_case(&client, &real.base_url, &prepare_allow).await;
    assert_case_matches(
        &prepare_allow,
        &mock_prep_replay,
        &real_prep_replay,
        &schemas,
        &errors,
    );
    assert_eq!(
        mock_prep_replay.body["run"]["id"],
        mock_prep.body["run"]["id"]
    );
    assert_eq!(
        real_prep_replay.body["run"]["id"],
        real_prep.body["run"]["id"]
    );

    // Same key with different payload -> 409 conflict on both servers.
    let prepare_conflict = CaseSpec {
        name: "prepare_reject_same_key_different_payload",
        method: Method::POST,
        path: "/v1/tools/prepare",
        token: Some(AGENT_TOKEN),
        extra_headers: &[],
        raw_body: Some(
            json!({
                "request_key": "rk-dual-1",
                "goal": "different goal text",
                "capabilities": ["fs_read"]
            })
            .to_string(),
        ),
        expected_status: 409,
        expected_error_code: Some("conflict"),
        response_schema: None,
    };
    let mock_conf = send_case(&client, &mock.base_url, &prepare_conflict).await;
    let real_conf = send_case(&client, &real.base_url, &prepare_conflict).await;
    assert_case_matches(&prepare_conflict, &mock_conf, &real_conf, &schemas, &errors);

    let mock_run_id = mock_prep.body["run"]["id"].as_str().unwrap().to_string();
    let real_run_id = real_prep.body["run"]["id"].as_str().unwrap().to_string();
    let mock_snap_id = mock_prep.body["run"]["snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();
    let real_snap_id = real_prep.body["run"]["snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Feedback allow + replay + conflict + reject cases.
    let mk_feedback = |run_id: &str| {
        json!({
            "request_key": "fb-dual-1",
            "run_id": run_id,
            "outcome": "success",
            "details": "all checks passed",
            "failure_class": "unknown"
        })
        .to_string()
    };
    let fb_mock_spec = CaseSpec {
        name: "feedback_allow",
        method: Method::POST,
        path: "/v1/tools/feedback",
        token: Some(AGENT_TOKEN),
        extra_headers: &[],
        raw_body: Some(mk_feedback(&mock_run_id)),
        expected_status: 200,
        expected_error_code: None,
        response_schema: None,
    };
    let fb_real_spec = fb_mock_spec.with_body(mk_feedback(&real_run_id));
    let mock_fb = send_case(&client, &mock.base_url, &fb_mock_spec).await;
    let real_fb = send_case(&client, &real.base_url, &fb_real_spec).await;
    assert_case_matches(&fb_mock_spec, &mock_fb, &real_fb, &schemas, &errors);
    let mock_fb_id = mock_fb.body["id"].as_str().unwrap().to_string();
    let real_fb_id = real_fb.body["id"].as_str().unwrap().to_string();

    // Feedback replay.
    let mock_fb_replay = send_case(&client, &mock.base_url, &fb_mock_spec).await;
    let real_fb_replay = send_case(&client, &real.base_url, &fb_real_spec).await;
    assert_case_matches(
        &fb_mock_spec,
        &mock_fb_replay,
        &real_fb_replay,
        &schemas,
        &errors,
    );
    assert_eq!(mock_fb_replay.body["id"], mock_fb.body["id"]);
    assert_eq!(real_fb_replay.body["id"], real_fb.body["id"]);

    // Feedback conflict & rejections.
    let fb_conflict_mock = CaseSpec {
        name: "feedback_reject_same_key_different_payload",
        method: Method::POST,
        path: "/v1/tools/feedback",
        token: Some(AGENT_TOKEN),
        extra_headers: &[],
        raw_body: Some(
            json!({
                "request_key": "fb-dual-1",
                "run_id": mock_run_id,
                "outcome": "failure",
                "details": "mutated details",
                "failure_class": "tool_use"
            })
            .to_string(),
        ),
        expected_status: 409,
        expected_error_code: Some("conflict"),
        response_schema: None,
    };
    let fb_conflict_real = fb_conflict_mock.with_body(
        json!({
            "request_key": "fb-dual-1",
            "run_id": real_run_id,
            "outcome": "failure",
            "details": "mutated details",
            "failure_class": "tool_use"
        })
        .to_string(),
    );
    let mock_fbc = send_case(&client, &mock.base_url, &fb_conflict_mock).await;
    let real_fbc = send_case(&client, &real.base_url, &fb_conflict_real).await;
    assert_case_matches(&fb_conflict_mock, &mock_fbc, &real_fbc, &schemas, &errors);

    let feedback_rejects = vec![
        CaseSpec {
            name: "feedback_reject_unknown_run",
            method: Method::POST,
            path: "/v1/tools/feedback",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                json!({
                    "request_key": "fb-missing-run",
                    "run_id": "run-does-not-exist",
                    "outcome": "success",
                    "details": "ok"
                })
                .to_string(),
            ),
            expected_status: 404,
            expected_error_code: Some("not_found"),
            response_schema: None,
        },
        CaseSpec {
            name: "feedback_reject_unknown_field",
            method: Method::POST,
            path: "/v1/tools/feedback",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                json!({
                    "request_key": "fb-unk",
                    "run_id": "run-x",
                    "outcome": "success",
                    "details": "ok",
                    "unexpected": true
                })
                .to_string(),
            ),
            expected_status: 400,
            expected_error_code: Some("invalid_feedback_payload"),
            response_schema: None,
        },
        CaseSpec {
            name: "feedback_reject_body_identity",
            method: Method::POST,
            path: "/v1/tools/feedback",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                json!({
                    "request_key": "fb-id",
                    "run_id": "run-x",
                    "outcome": "success",
                    "details": "ok",
                    "actor": "spoof"
                })
                .to_string(),
            ),
            expected_status: 403,
            expected_error_code: Some("body_identity_forbidden"),
            response_schema: None,
        },
        CaseSpec {
            name: "feedback_reject_wrong_role",
            method: Method::POST,
            path: "/v1/tools/feedback",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                json!({
                    "request_key": "fb-role",
                    "run_id": "run-x",
                    "outcome": "success",
                    "details": "ok"
                })
                .to_string(),
            ),
            expected_status: 403,
            expected_error_code: Some("forbidden"),
            response_schema: None,
        },
    ];
    for spec in &feedback_rejects {
        let m = send_case(&client, &mock.base_url, spec).await;
        let r = send_case(&client, &real.base_url, spec).await;
        assert_case_matches(spec, &m, &r, &schemas, &errors);
    }

    // Propose allow + replay + conflict + reject cases.
    let mk_propose = |run_id: &str, snap_id: &str| {
        json!({
            "request_key": "prop-dual-1",
            "run_id": run_id,
            "kind": "skill",
            "parent_snapshot": snap_id,
            "hypothesis": "Validate parser boundaries before indexing.",
            "applicability": "When handling untrusted structured inputs.",
            "counterexample": "Do not apply when raw bytes must be preserved verbatim.",
            "content": "Check bounds before slicing and return explicit errors."
        })
        .to_string()
    };
    let prop_mock_spec = CaseSpec {
        name: "propose_allow",
        method: Method::POST,
        path: "/v1/tools/propose",
        token: Some(AGENT_TOKEN),
        extra_headers: &[],
        raw_body: Some(mk_propose(&mock_run_id, &mock_snap_id)),
        expected_status: 200,
        expected_error_code: None,
        response_schema: None,
    };
    let prop_real_spec = prop_mock_spec.with_body(mk_propose(&real_run_id, &real_snap_id));
    let mock_prop = send_case(&client, &mock.base_url, &prop_mock_spec).await;
    let real_prop = send_case(&client, &real.base_url, &prop_real_spec).await;
    assert_case_matches(&prop_mock_spec, &mock_prop, &real_prop, &schemas, &errors);
    let mock_cand_id = mock_prop.body["id"].as_str().unwrap().to_string();
    let real_cand_id = real_prop.body["id"].as_str().unwrap().to_string();

    let propose_rejects = vec![
        CaseSpec {
            name: "propose_reject_unknown_field",
            method: Method::POST,
            path: "/v1/tools/propose",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                json!({
                    "request_key": "prop-unk",
                    "run_id": "run-x",
                    "kind": "skill",
                    "parent_snapshot": "snap-x",
                    "hypothesis": "h",
                    "applicability": "a",
                    "counterexample": "c",
                    "content": "body",
                    "extra": 1
                })
                .to_string(),
            ),
            expected_status: 400,
            expected_error_code: Some("invalid_proposal_payload"),
            response_schema: None,
        },
        CaseSpec {
            name: "propose_reject_unknown_run",
            method: Method::POST,
            path: "/v1/tools/propose",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                mk_propose("run-missing", "snap-missing").replace("prop-dual-1", "prop-miss"),
            ),
            expected_status: 404,
            expected_error_code: Some("not_found"),
            response_schema: None,
        },
        CaseSpec {
            name: "propose_reject_wrong_role",
            method: Method::POST,
            path: "/v1/tools/propose",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                mk_propose("run-missing", "snap-missing").replace("prop-dual-1", "prop-role"),
            ),
            expected_status: 403,
            expected_error_code: Some("forbidden"),
            response_schema: None,
        },
    ];
    for spec in &propose_rejects {
        let m = send_case(&client, &mock.base_url, spec).await;
        let r = send_case(&client, &real.base_url, spec).await;
        assert_case_matches(spec, &m, &r, &schemas, &errors);
    }

    // Inspect allow (run, feedback, candidate, admin read) + reject cases.
    for (name, kind, mock_id, real_id, token) in [
        (
            "inspect_allow_run_agent",
            "run",
            &mock_run_id,
            &real_run_id,
            AGENT_TOKEN,
        ),
        (
            "inspect_allow_feedback_agent",
            "feedback",
            &mock_fb_id,
            &real_fb_id,
            AGENT_TOKEN,
        ),
        (
            "inspect_allow_candidate_agent",
            "candidate",
            &mock_cand_id,
            &real_cand_id,
            AGENT_TOKEN,
        ),
        (
            "inspect_allow_run_admin",
            "run",
            &mock_run_id,
            &real_run_id,
            ADMIN_TOKEN,
        ),
    ] {
        let m_spec = CaseSpec {
            name,
            method: Method::POST,
            path: "/v1/tools/inspect",
            token: Some(token),
            extra_headers: &[],
            raw_body: Some(json!({"kind": kind, "id": mock_id}).to_string()),
            expected_status: 200,
            expected_error_code: None,
            response_schema: None,
        };
        let r_spec = m_spec.with_body(json!({"kind": kind, "id": real_id}).to_string());
        let m = send_case(&client, &mock.base_url, &m_spec).await;
        let r = send_case(&client, &real.base_url, &r_spec).await;
        assert_case_matches(&m_spec, &m, &r, &schemas, &errors);
    }

    let inspect_rejects = vec![
        CaseSpec {
            name: "inspect_reject_not_found",
            method: Method::POST,
            path: "/v1/tools/inspect",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(json!({"kind": "run", "id": "run-does-not-exist"}).to_string()),
            expected_status: 404,
            expected_error_code: Some("not_found"),
            response_schema: None,
        },
        CaseSpec {
            name: "inspect_reject_unknown_field",
            method: Method::POST,
            path: "/v1/tools/inspect",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(json!({"kind": "run", "id": "run-x", "extra": 1}).to_string()),
            expected_status: 400,
            expected_error_code: Some("invalid_inspect_payload"),
            response_schema: None,
        },
        CaseSpec {
            name: "inspect_reject_body_identity",
            method: Method::POST,
            path: "/v1/tools/inspect",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(json!({"kind": "run", "id": "run-x", "namespace": "other"}).to_string()),
            expected_status: 403,
            expected_error_code: Some("body_identity_forbidden"),
            response_schema: None,
        },
        CaseSpec {
            name: "inspect_reject_wrong_role_evaluator",
            method: Method::POST,
            path: "/v1/tools/inspect",
            token: Some(EVALUATOR_TOKEN),
            extra_headers: &[],
            raw_body: Some(json!({"kind": "run", "id": "run-x"}).to_string()),
            expected_status: 403,
            expected_error_code: Some("forbidden"),
            response_schema: None,
        },
    ];
    for spec in &inspect_rejects {
        let m = send_case(&client, &mock.base_url, spec).await;
        let r = send_case(&client, &real.base_url, spec).await;
        assert_case_matches(spec, &m, &r, &schemas, &errors);
    }

    // Phase 3: POST /v1/host/trace full dual-run parity (allow, replay, conflict,
    // malformed payloads, parse-before-role ordering, wrong role, authority errors).
    let valid_trace = make_trace_authority_json(
        "trace-dual-1",
        "fam-dual",
        b"trusted trace authority payload",
        None,
        Value::Null,
        1,
    );
    let conflict_trace = make_trace_authority_json(
        "trace-dual-1",
        "fam-dual",
        b"trusted trace authority payload",
        None,
        Value::Null,
        2,
    );
    let mut bad_schema_trace = make_trace_authority_json(
        "trace-dual-bad-schema",
        "fam-dual",
        b"body",
        None,
        Value::Null,
        1,
    );
    bad_schema_trace["schema_version"] = json!("rsia.optimization.source.v9");
    let mut bad_digest_trace = make_trace_authority_json(
        "trace-dual-bad-digest",
        "fam-dual",
        b"body",
        None,
        Value::Null,
        1,
    );
    bad_digest_trace["trace"]["source_digest"] = json!("0".repeat(64));
    let mut bad_slice_trace = make_trace_authority_json(
        "trace-dual-bad-slice",
        "fam-dual",
        b"body",
        None,
        Value::Null,
        1,
    );
    bad_slice_trace["excerpt_end"] = json!(2);
    let bad_id_trace =
        make_trace_authority_json("bad id!", "fam-dual", b"body", None, Value::Null, 1);

    let host_trace_cases = vec![
        CaseSpec {
            name: "host_trace_allow",
            method: Method::POST,
            path: "/v1/host/trace",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(valid_trace.to_string()),
            expected_status: 200,
            expected_error_code: None,
            response_schema: None,
        },
        CaseSpec {
            name: "host_trace_allow_replay",
            method: Method::POST,
            path: "/v1/host/trace",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(valid_trace.to_string()),
            expected_status: 200,
            expected_error_code: None,
            response_schema: None,
        },
        CaseSpec {
            name: "host_trace_reject_conflict",
            method: Method::POST,
            path: "/v1/host/trace",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(conflict_trace.to_string()),
            expected_status: 409,
            expected_error_code: Some("conflict"),
            response_schema: None,
        },
        CaseSpec {
            name: "host_trace_reject_loose_payload",
            method: Method::POST,
            path: "/v1/host/trace",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(json!({"record": {"id": "t1"}, "trace": {"excerpt": "x"}}).to_string()),
            expected_status: 400,
            expected_error_code: Some("invalid_trace_payload"),
            response_schema: None,
        },
        CaseSpec {
            name: "host_trace_reject_duplicate_json_key",
            method: Method::POST,
            path: "/v1/host/trace",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                r#"{"schema_version":"rsia.optimization.source.v1","record":{"id":"a","id":"b"}}"#
                    .into(),
            ),
            expected_status: 400,
            expected_error_code: Some("invalid_trace_payload"),
            response_schema: None,
        },
        CaseSpec {
            // Real server parses StoredTraceAuthority before checking caller role.
            name: "host_trace_reject_agent_empty_body_parses_before_role",
            method: Method::POST,
            path: "/v1/host/trace",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some("{}".into()),
            expected_status: 400,
            expected_error_code: Some("invalid_trace_payload"),
            response_schema: None,
        },
        CaseSpec {
            name: "host_trace_reject_wrong_role_with_valid_payload",
            method: Method::POST,
            path: "/v1/host/trace",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(valid_trace.to_string()),
            expected_status: 403,
            expected_error_code: Some("forbidden"),
            response_schema: None,
        },
        CaseSpec {
            name: "host_trace_reject_missing_token",
            method: Method::POST,
            path: "/v1/host/trace",
            token: None,
            extra_headers: &[],
            raw_body: Some(valid_trace.to_string()),
            expected_status: 401,
            expected_error_code: Some("bearer_token_required"),
            response_schema: None,
        },
        CaseSpec {
            name: "host_trace_reject_identity_header",
            method: Method::POST,
            path: "/v1/host/trace",
            token: Some(HOST_TOKEN),
            extra_headers: &[("x-actor", "spoof")],
            raw_body: Some(valid_trace.to_string()),
            expected_status: 403,
            expected_error_code: Some("identity_headers_forbidden"),
            response_schema: None,
        },
        CaseSpec {
            name: "host_trace_reject_body_identity",
            method: Method::POST,
            path: "/v1/host/trace",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(json!({"actor": "spoof"}).to_string()),
            expected_status: 403,
            expected_error_code: Some("body_identity_forbidden"),
            response_schema: None,
        },
        CaseSpec {
            name: "host_trace_reject_wrong_schema_version",
            method: Method::POST,
            path: "/v1/host/trace",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(bad_schema_trace.to_string()),
            expected_status: 403,
            expected_error_code: Some("forbidden"),
            response_schema: None,
        },
        CaseSpec {
            name: "host_trace_reject_digest_mismatch",
            method: Method::POST,
            path: "/v1/host/trace",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(bad_digest_trace.to_string()),
            expected_status: 403,
            expected_error_code: Some("forbidden"),
            response_schema: None,
        },
        CaseSpec {
            name: "host_trace_reject_excerpt_slice_mismatch",
            method: Method::POST,
            path: "/v1/host/trace",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(bad_slice_trace.to_string()),
            expected_status: 403,
            expected_error_code: Some("forbidden"),
            response_schema: None,
        },
        CaseSpec {
            name: "host_trace_reject_invalid_record_id",
            method: Method::POST,
            path: "/v1/host/trace",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(bad_id_trace.to_string()),
            expected_status: 400,
            expected_error_code: Some("invalid_input"),
            response_schema: None,
        },
    ];
    for spec in &host_trace_cases {
        let m = send_case(&client, &mock.base_url, spec).await;
        let r = send_case(&client, &real.base_url, spec).await;
        assert_case_matches(spec, &m, &r, &schemas, &errors);
    }
}

/// Pins every known gap where `mock_serve` already implements the normative
/// phase-2 contract while the current real `rsia serve` binary behaves
/// differently. Every assertion here is designed to fail loudly the moment the
/// real server lands the matching change, prompting promotion to exact parity.
#[tokio::test]
async fn known_divergences_pin_current_real_serve_gaps() {
    let schemas = SchemaStore::load_default();
    let errors = ErrorCodeRegistry::load_default();
    let real = RealServe::spawn(true).await;
    let mock = RunningMock::spawn(MockConfig::single_identity_parity(
        NAMESPACE,
        AGENT_ACTOR,
        AGENT_TOKEN,
        HOST_TOKEN,
        ADMIN_TOKEN,
        EVALUATOR_ACTOR,
        EVALUATOR_TOKEN,
    ))
    .await;
    let client = Client::builder().no_proxy().build().unwrap();

    // 1. Exact 65,536-byte body passes the 64 KiB body limit on BOTH servers.
    let exact_64k_spec = CaseSpec {
        name: "prepare_allow_exact_65536_bytes",
        method: Method::POST,
        path: "/v1/tools/prepare",
        token: Some(AGENT_TOKEN),
        extra_headers: &[],
        raw_body: Some(padded_prepare_json("rk-exact-64k", MAX_HTTP_BODY_BYTES)),
        expected_status: 200,
        expected_error_code: None,
        response_schema: None,
    };
    let m_exact = send_case(&client, &mock.base_url, &exact_64k_spec).await;
    let r_exact = send_case(&client, &real.base_url, &exact_64k_spec).await;
    assert_case_matches(&exact_64k_spec, &m_exact, &r_exact, &schemas, &errors);

    // 2. 65,537-byte body (1 byte over 64 KiB) on POST /v1/tools/prepare:
    //    mock returns normative JSON 413 payload_too_large;
    //    real currently returns non-JSON text/plain 413 "length limit exceeded".
    let over_64k = padded_prepare_json("rk-over-64k", MAX_HTTP_BODY_BYTES + 1);
    let m_over = send_case(
        &client,
        &mock.base_url,
        &CaseSpec {
            name: "prepare_65537_bytes_mock",
            method: Method::POST,
            path: "/v1/tools/prepare",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(over_64k.clone()),
            expected_status: 413,
            expected_error_code: Some("payload_too_large"),
            response_schema: None,
        },
    )
    .await;
    assert_eq!(m_over.status, 413);
    assert_eq!(m_over.error_code.as_deref(), Some("payload_too_large"));
    errors
        .validate_error(
            "POST /v1/tools/prepare",
            m_over.status,
            &m_over.body,
            &schemas,
        )
        .unwrap();

    let r_over = send_raw(
        &client,
        &real.base_url,
        Method::POST,
        "/v1/tools/prepare",
        Some(AGENT_TOKEN),
        &[],
        Some(&over_64k),
    )
    .await;
    assert_eq!(
        r_over.status, 413,
        "real server must reject 65,537 B with 413"
    );
    assert!(
        serde_json::from_slice::<Value>(&r_over.bytes).is_err(),
        "known divergence resolved: real server now returns JSON on 413 ({:?}); update contract test to exact parity",
        String::from_utf8_lossy(&r_over.bytes)
    );
    assert_eq!(
        String::from_utf8_lossy(&r_over.bytes),
        "length limit exceeded",
        "real server 413 body changed from expected plain text"
    );

    // 3. 65,537-byte body to a nonexistent route:
    //    mock returns 404 (route check runs first);
    //    real currently returns non-JSON 413 (RequestBodyLimitLayer wraps router).
    let m_unmounted_over = send_raw(
        &client,
        &mock.base_url,
        Method::POST,
        "/v1/does-not-exist",
        Some(AGENT_TOKEN),
        &[],
        Some(&over_64k),
    )
    .await;
    assert_eq!(
        m_unmounted_over.status, 404,
        "mock returns 404 for unmounted route"
    );
    let r_unmounted_over = send_raw(
        &client,
        &real.base_url,
        Method::POST,
        "/v1/does-not-exist",
        Some(AGENT_TOKEN),
        &[],
        Some(&over_64k),
    )
    .await;
    assert_eq!(
        r_unmounted_over.status, 413,
        "known divergence changed: real server no longer returns 413 before routing on /v1/does-not-exist"
    );
    assert!(
        serde_json::from_slice::<Value>(&r_unmounted_over.bytes).is_err(),
        "known divergence resolved: real server now returns JSON on unmounted 413"
    );
    assert_eq!(
        String::from_utf8_lossy(&r_unmounted_over.bytes),
        "length limit exceeded"
    );

    // 4. POST /v1/tools/prepare with protocol_version: 2:
    //    mock returns 200 (schema-valid prepare-v2 response);
    //    real currently returns 400 invalid_prepare_payload.
    let v2_body = json!({
        "protocol_version": 2,
        "request_key": "rk-v2-known-diff",
        "goal": "check v2 protocol divergence"
    })
    .to_string();
    let v2_spec = CaseSpec {
        name: "prepare_protocol_version_2_known_diff",
        method: Method::POST,
        path: "/v1/tools/prepare",
        token: Some(AGENT_TOKEN),
        extra_headers: &[],
        raw_body: Some(v2_body),
        expected_status: 200,
        expected_error_code: None,
        response_schema: Some("prepare-v2.response.schema.json"),
    };
    let m_v2 = send_case(&client, &mock.base_url, &v2_spec).await;
    let r_v2 = send_case(&client, &real.base_url, &v2_spec).await;
    assert_eq!(
        m_v2.status, 200,
        "mock v2 prepare must succeed: {}",
        m_v2.body
    );
    schemas
        .validate("prepare-v2.response.schema.json", &m_v2.body)
        .unwrap();
    assert_eq!(
        r_v2.status, 400,
        "known divergence resolved: real server no longer returns 400 for protocol_version: 2 ({})",
        r_v2.body
    );
    assert_eq!(
        r_v2.error_code.as_deref(),
        Some("invalid_prepare_payload"),
        "real server v2 error code changed: {}",
        r_v2.body
    );
    errors
        .validate_error("POST /v1/tools/prepare", r_v2.status, &r_v2.body, &schemas)
        .unwrap();

    // 5. POST /v1/tools/prepare with protocol_version: 3:
    //    mock returns 400 unsupported_protocol_version;
    //    real currently returns 400 invalid_prepare_payload.
    let v3_body = json!({
        "protocol_version": 3,
        "request_key": "rk-v3-known-diff",
        "goal": "check v3 protocol divergence"
    })
    .to_string();
    let v3_spec = CaseSpec {
        name: "prepare_protocol_version_3_known_diff",
        method: Method::POST,
        path: "/v1/tools/prepare",
        token: Some(AGENT_TOKEN),
        extra_headers: &[],
        raw_body: Some(v3_body),
        expected_status: 400,
        expected_error_code: Some("unsupported_protocol_version"),
        response_schema: None,
    };
    let m_v3 = send_case(&client, &mock.base_url, &v3_spec).await;
    let r_v3 = send_case(&client, &real.base_url, &v3_spec).await;
    assert_eq!(m_v3.status, 400);
    assert_eq!(
        m_v3.error_code.as_deref(),
        Some("unsupported_protocol_version")
    );
    errors
        .validate_error("POST /v1/tools/prepare", m_v3.status, &m_v3.body, &schemas)
        .unwrap();
    assert_eq!(r_v3.status, 400);
    assert_eq!(
        r_v3.error_code.as_deref(),
        Some("invalid_prepare_payload"),
        "known divergence resolved: real server v3 error code changed ({})",
        r_v3.body
    );
    errors
        .validate_error("POST /v1/tools/prepare", r_v3.status, &r_v3.body, &schemas)
        .unwrap();

    // 6. POST /v1/host/trace phase-2 request constraints (plan2:AM-57, H-2):
    //    mock enforces host-trace.request-constraints.schema.json (400 invalid_input);
    //    real server at baseline does not yet enforce diagnosis, blank/NUL/>16 KiB excerpt,
    //    or capture-family echo tags.
    let diag_obj = json!({
        "kind": "skill_defect",
        "skill_id": "skill-1",
        "bundle_digest": "a".repeat(64),
        "request_digest": "b".repeat(64),
        "rule_id": null,
        "support": [],
        "counterexamples": [],
        "reason": "host must never submit diagnosis"
    });
    let trace_with_diag = make_trace_authority_json(
        "trace-diff-diag",
        "fam-diff",
        b"valid body bytes",
        None,
        diag_obj,
        1,
    );
    let diag_spec = CaseSpec {
        name: "host_trace_diagnosis_known_diff",
        method: Method::POST,
        path: "/v1/host/trace",
        token: Some(HOST_TOKEN),
        extra_headers: &[],
        raw_body: Some(trace_with_diag.to_string()),
        expected_status: 400,
        expected_error_code: Some("invalid_input"),
        response_schema: None,
    };
    let m_diag = send_case(&client, &mock.base_url, &diag_spec).await;
    let r_diag = send_case(&client, &real.base_url, &diag_spec).await;
    assert_eq!(m_diag.status, 400, "mock must reject host diagnosis");
    assert_eq!(m_diag.error_code.as_deref(), Some("invalid_input"));
    errors
        .validate_error("POST /v1/host/trace", m_diag.status, &m_diag.body, &schemas)
        .unwrap();
    assert_eq!(
        r_diag.status, 200,
        "known divergence resolved: real server now rejects diagnosis on /v1/host/trace ({}); promote to exact parity",
        r_diag.body
    );

    // Blank excerpt matching record.body: mock 400 invalid_input, real currently 200.
    let trace_blank =
        make_trace_authority_json("trace-diff-blank", "fam-diff", b"   ", None, Value::Null, 1);
    let blank_spec = CaseSpec {
        name: "host_trace_blank_excerpt_known_diff",
        method: Method::POST,
        path: "/v1/host/trace",
        token: Some(HOST_TOKEN),
        extra_headers: &[],
        raw_body: Some(trace_blank.to_string()),
        expected_status: 400,
        expected_error_code: Some("invalid_input"),
        response_schema: None,
    };
    let m_blank = send_case(&client, &mock.base_url, &blank_spec).await;
    let r_blank = send_case(&client, &real.base_url, &blank_spec).await;
    assert_eq!(m_blank.status, 400);
    assert_eq!(m_blank.error_code.as_deref(), Some("invalid_input"));
    errors
        .validate_error(
            "POST /v1/host/trace",
            m_blank.status,
            &m_blank.body,
            &schemas,
        )
        .unwrap();
    assert_eq!(
        r_blank.status, 200,
        "known divergence resolved: real server now rejects blank excerpt ({})",
        r_blank.body
    );

    // Oversized excerpt (16,385 bytes, under 64 KiB total HTTP body):
    // mock checks request_constraints before existing_validate -> 400 invalid_input;
    // real skips request_constraints and hits existing_validate slice mismatch -> 403 forbidden.
    let huge_excerpt = "a".repeat(16 * 1024 + 1);
    let trace_oversized_excerpt = make_trace_authority_json(
        "trace-diff-oversized-excerpt",
        "fam-diff",
        b"x",
        Some(&huge_excerpt),
        Value::Null,
        1,
    );
    let oversized_excerpt_raw = trace_oversized_excerpt.to_string();
    assert!(
        oversized_excerpt_raw.len() < MAX_HTTP_BODY_BYTES,
        "payload must stay below 64 KiB so the 16 KiB excerpt limit is exercised"
    );
    let over_ex_spec = CaseSpec {
        name: "host_trace_oversized_excerpt_known_diff",
        method: Method::POST,
        path: "/v1/host/trace",
        token: Some(HOST_TOKEN),
        extra_headers: &[],
        raw_body: Some(oversized_excerpt_raw),
        expected_status: 400,
        expected_error_code: Some("invalid_input"),
        response_schema: None,
    };
    let m_over_ex = send_case(&client, &mock.base_url, &over_ex_spec).await;
    let r_over_ex = send_case(&client, &real.base_url, &over_ex_spec).await;
    assert_eq!(m_over_ex.status, 400);
    assert_eq!(m_over_ex.error_code.as_deref(), Some("invalid_input"));
    errors
        .validate_error(
            "POST /v1/host/trace",
            m_over_ex.status,
            &m_over_ex.body,
            &schemas,
        )
        .unwrap();
    assert_eq!(
        r_over_ex.status, 403,
        "known divergence resolved: real server now enforces 16 KiB excerpt limit before existing_validate ({})",
        r_over_ex.body
    );
    assert_eq!(r_over_ex.error_code.as_deref(), Some("forbidden"));

    // Capture-family echo tag in excerpt: mock 400 invalid_input, real currently 200.
    let trace_echo = make_trace_authority_json(
        "trace-diff-echo",
        "rsia-capture-sessions",
        b"contains <rsia_memory_context watermark=\"x\"> tag",
        None,
        Value::Null,
        1,
    );
    let echo_spec = CaseSpec {
        name: "host_trace_capture_echo_tag_known_diff",
        method: Method::POST,
        path: "/v1/host/trace",
        token: Some(HOST_TOKEN),
        extra_headers: &[],
        raw_body: Some(trace_echo.to_string()),
        expected_status: 400,
        expected_error_code: Some("invalid_input"),
        response_schema: None,
    };
    let m_echo = send_case(&client, &mock.base_url, &echo_spec).await;
    let r_echo = send_case(&client, &real.base_url, &echo_spec).await;
    assert_eq!(m_echo.status, 400);
    assert_eq!(m_echo.error_code.as_deref(), Some("invalid_input"));
    assert_eq!(
        r_echo.status, 200,
        "known divergence resolved: real server now rejects capture echo tags ({})",
        r_echo.body
    );

    // NUL byte in excerpt: mock 400 invalid_input (plan2:AM-57), real currently 200.
    let trace_nul = make_trace_authority_json(
        "trace-diff-nul",
        "fam-diff",
        b"before\0after",
        None,
        Value::Null,
        1,
    );
    let nul_spec = CaseSpec {
        name: "host_trace_nul_excerpt_known_diff",
        method: Method::POST,
        path: "/v1/host/trace",
        token: Some(HOST_TOKEN),
        extra_headers: &[],
        raw_body: Some(trace_nul.to_string()),
        expected_status: 400,
        expected_error_code: Some("invalid_input"),
        response_schema: None,
    };
    let m_nul = send_case(&client, &mock.base_url, &nul_spec).await;
    let r_nul = send_case(&client, &real.base_url, &nul_spec).await;
    assert_eq!(m_nul.status, 400);
    assert_eq!(m_nul.error_code.as_deref(), Some("invalid_input"));
    assert_eq!(
        r_nul.status, 200,
        "known divergence resolved: real server now rejects NUL excerpt ({})",
        r_nul.body
    );

    // >64 KiB body on POST /v1/host/trace: mock 413 JSON, real 413 plain text.
    let m_trace_over = send_case(
        &client,
        &mock.base_url,
        &CaseSpec {
            name: "host_trace_65537_bytes_mock",
            method: Method::POST,
            path: "/v1/host/trace",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(over_64k.clone()),
            expected_status: 413,
            expected_error_code: Some("payload_too_large"),
            response_schema: None,
        },
    )
    .await;
    assert_eq!(m_trace_over.status, 413);
    assert_eq!(
        m_trace_over.error_code.as_deref(),
        Some("payload_too_large")
    );
    let r_trace_over = send_raw(
        &client,
        &real.base_url,
        Method::POST,
        "/v1/host/trace",
        Some(HOST_TOKEN),
        &[],
        Some(&over_64k),
    )
    .await;
    assert_eq!(r_trace_over.status, 413);
    assert!(serde_json::from_slice::<Value>(&r_trace_over.bytes).is_err());
    assert_eq!(
        String::from_utf8_lossy(&r_trace_over.bytes),
        "length limit exceeded"
    );
}

#[tokio::test]
async fn agent_isolation_hides_other_agents_records() {
    let mut cfg = MockConfig::single_identity_parity(
        NAMESPACE,
        AGENT_ACTOR,
        AGENT_TOKEN,
        HOST_TOKEN,
        ADMIN_TOKEN,
        EVALUATOR_ACTOR,
        EVALUATOR_TOKEN,
    );
    cfg.identities.push(MockIdentity {
        token: AGENT_B_TOKEN.into(),
        namespace: NAMESPACE.into(),
        actor: AGENT_B_ACTOR.into(),
        role: "agent".into(),
        host_class: None,
        ingress: None,
    });
    let mock = RunningMock::spawn(cfg).await;
    let client = Client::builder().no_proxy().build().unwrap();

    // Agent A creates a run, feedback, and candidate.
    let prep = send_case(
        &client,
        &mock.base_url,
        &CaseSpec {
            name: "iso_prep_a",
            method: Method::POST,
            path: "/v1/tools/prepare",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(json!({"request_key": "iso-rk-1", "goal": "agent a run"}).to_string()),
            expected_status: 200,
            expected_error_code: None,
            response_schema: None,
        },
    )
    .await;
    assert_eq!(prep.status, 200);
    let run_id = prep.body["run"]["id"].as_str().unwrap().to_string();
    let snap_id = prep.body["run"]["snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();

    let fb = send_case(
        &client,
        &mock.base_url,
        &CaseSpec {
            name: "iso_fb_a",
            method: Method::POST,
            path: "/v1/tools/feedback",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                json!({
                    "request_key": "iso-fb-1",
                    "run_id": run_id,
                    "outcome": "success",
                    "details": "ok"
                })
                .to_string(),
            ),
            expected_status: 200,
            expected_error_code: None,
            response_schema: None,
        },
    )
    .await;
    assert_eq!(fb.status, 200);
    let fb_id = fb.body["id"].as_str().unwrap().to_string();

    let prop = send_case(
        &client,
        &mock.base_url,
        &CaseSpec {
            name: "iso_prop_a",
            method: Method::POST,
            path: "/v1/tools/propose",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                json!({
                    "request_key": "iso-prop-1",
                    "run_id": run_id,
                    "kind": "skill",
                    "parent_snapshot": snap_id,
                    "hypothesis": "h",
                    "applicability": "a",
                    "counterexample": "c",
                    "content": "body"
                })
                .to_string(),
            ),
            expected_status: 200,
            expected_error_code: None,
            response_schema: None,
        },
    )
    .await;
    assert_eq!(prop.status, 200);
    let cand_id = prop.body["id"].as_str().unwrap().to_string();

    // Agent B cannot inspect Agent A's run, feedback, or candidate (404 not_found).
    for (kind, id) in [
        ("run", run_id.as_str()),
        ("feedback", fb_id.as_str()),
        ("candidate", cand_id.as_str()),
    ] {
        let obs = send_case(
            &client,
            &mock.base_url,
            &CaseSpec {
                name: "iso_inspect_b_denied",
                method: Method::POST,
                path: "/v1/tools/inspect",
                token: Some(AGENT_B_TOKEN),
                extra_headers: &[],
                raw_body: Some(json!({"kind": kind, "id": id}).to_string()),
                expected_status: 404,
                expected_error_code: Some("not_found"),
                response_schema: None,
            },
        )
        .await;
        assert_eq!(obs.status, 404, "agent B must not see agent A {kind}");
        assert_eq!(obs.error_code.as_deref(), Some("not_found"));
    }

    // Agent B cannot submit feedback or propose against Agent A's run.
    let fb_b = send_case(
        &client,
        &mock.base_url,
        &CaseSpec {
            name: "iso_fb_b_denied",
            method: Method::POST,
            path: "/v1/tools/feedback",
            token: Some(AGENT_B_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                json!({
                    "request_key": "iso-fb-b",
                    "run_id": run_id,
                    "outcome": "success",
                    "details": "cross-agent"
                })
                .to_string(),
            ),
            expected_status: 404,
            expected_error_code: Some("not_found"),
            response_schema: None,
        },
    )
    .await;
    assert_eq!(fb_b.status, 404);
    assert_eq!(fb_b.error_code.as_deref(), Some("not_found"));

    let prop_b = send_case(
        &client,
        &mock.base_url,
        &CaseSpec {
            name: "iso_prop_b_denied",
            method: Method::POST,
            path: "/v1/tools/propose",
            token: Some(AGENT_B_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                json!({
                    "request_key": "iso-prop-b",
                    "run_id": run_id,
                    "kind": "skill",
                    "parent_snapshot": snap_id,
                    "hypothesis": "h",
                    "applicability": "a",
                    "counterexample": "c",
                    "content": "body"
                })
                .to_string(),
            ),
            expected_status: 404,
            expected_error_code: Some("not_found"),
            response_schema: None,
        },
    )
    .await;
    assert_eq!(prop_b.status, 404);
    assert_eq!(prop_b.error_code.as_deref(), Some("not_found"));

    // Admin can still inspect Agent A's run.
    let admin_ins = send_case(
        &client,
        &mock.base_url,
        &CaseSpec {
            name: "iso_inspect_admin_allowed",
            method: Method::POST,
            path: "/v1/tools/inspect",
            token: Some(ADMIN_TOKEN),
            extra_headers: &[],
            raw_body: Some(json!({"kind": "run", "id": run_id}).to_string()),
            expected_status: 200,
            expected_error_code: None,
            response_schema: None,
        },
    )
    .await;
    assert_eq!(admin_ins.status, 200);
    assert_eq!(admin_ins.body["owner"], AGENT_ACTOR);
}

#[tokio::test]
async fn unconfigured_auth_returns_503_on_both_mock_and_real_serve() {
    let schemas = SchemaStore::load_default();
    let errors = ErrorCodeRegistry::load_default();
    let real = RealServe::spawn(false).await;
    let mock = RunningMock::spawn(MockConfig::unconfigured()).await;
    let client = Client::builder().no_proxy().build().unwrap();

    for spec in [
        CaseSpec {
            name: "unconfigured_v1_health",
            method: Method::GET,
            path: "/v1/health",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: None,
            expected_status: 503,
            expected_error_code: Some("authentication_not_configured"),
            response_schema: None,
        },
        CaseSpec {
            name: "unconfigured_v2_health",
            method: Method::GET,
            path: "/v2/health",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: None,
            expected_status: 503,
            expected_error_code: Some("authentication_not_configured"),
            response_schema: None,
        },
        CaseSpec {
            name: "unconfigured_prepare",
            method: Method::POST,
            path: "/v1/tools/prepare",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(json!({"request_key":"rk-unconf","goal":"test"}).to_string()),
            expected_status: 503,
            expected_error_code: Some("authentication_not_configured"),
            response_schema: None,
        },
        CaseSpec {
            name: "unconfigured_host_trace",
            method: Method::POST,
            path: "/v1/host/trace",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some("{}".into()),
            expected_status: 503,
            expected_error_code: Some("authentication_not_configured"),
            response_schema: None,
        },
    ] {
        let m = send_case(&client, &mock.base_url, &spec).await;
        let r = send_case(&client, &real.base_url, &spec).await;
        assert_case_matches(&spec, &m, &r, &schemas, &errors);
    }
}

#[tokio::test]
async fn mock_only_routes_and_v2_capabilities_conform_to_n4_schemas() {
    let schemas = SchemaStore::load_default();
    let errors = ErrorCodeRegistry::load_default();
    let mock = RunningMock::spawn(MockConfig::multi_identity_bridge(
        NAMESPACE,
        AGENT_TOKEN,
        HOST_TOKEN,
        ADMIN_TOKEN,
    ))
    .await;
    let client = Client::builder().no_proxy().build().unwrap();

    // Multi-identity GET /v2/health returns caller ingress=mcp_bridge and memory_banks.
    let h2 = send_case(
        &client,
        &mock.base_url,
        &CaseSpec {
            name: "mock_v2_health_bridge_agent",
            method: Method::GET,
            path: "/v2/health",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: None,
            expected_status: 200,
            expected_error_code: None,
            response_schema: Some("v2-health.response.schema.json"),
        },
    )
    .await;
    assert_eq!(h2.status, 200);
    schemas
        .validate("v2-health.response.schema.json", &h2.body)
        .unwrap();
    assert_eq!(h2.body["caller"]["role"], "agent");
    assert_eq!(h2.body["caller"]["ingress"], "mcp_bridge");
    assert!(h2.body["memory_banks"].is_array());
    assert_eq!(h2.body["delivery_mismatch"], Value::Null);
    let bank_id = h2.body["memory_banks"][0]["bank_id"]
        .as_str()
        .unwrap()
        .to_string();
    let bank_epoch_id = h2.body["memory_banks"][0]["bank_epoch_id"]
        .as_str()
        .unwrap()
        .to_string();

    // v2 prepare allow + replay + normalized idempotency + mismatch + role + reject cases.
    let prep_v2_body = json!({
        "protocol_version": 2,
        "request_key": "rk-v2-1",
        "goal": "recall working facts",
        "capabilities": ["fs_read"],
        "session_id": "80e1389982d550e59904e270c13f226e",
        "memory": {
            "bank_id": bank_id,
            "bank_epoch_id": bank_epoch_id,
            "scope_chain": ["proj:3d6616fc5184f154f01ace6a707c2465"]
        }
    });
    // Wrong role (host) on v2 prepare -> 403 forbidden.
    let p2_wrong_role = send_case(
        &client,
        &mock.base_url,
        &CaseSpec {
            name: "mock_prepare_v2_reject_wrong_role",
            method: Method::POST,
            path: "/v1/tools/prepare",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(prep_v2_body.to_string()),
            expected_status: 403,
            expected_error_code: Some("forbidden"),
            response_schema: None,
        },
    )
    .await;
    assert_eq!(p2_wrong_role.status, 403);
    assert_eq!(p2_wrong_role.error_code.as_deref(), Some("forbidden"));
    errors
        .validate_error(
            "POST /v1/tools/prepare",
            p2_wrong_role.status,
            &p2_wrong_role.body,
            &schemas,
        )
        .unwrap();

    let p2 = send_case(
        &client,
        &mock.base_url,
        &CaseSpec {
            name: "mock_prepare_v2_allow",
            method: Method::POST,
            path: "/v1/tools/prepare",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(prep_v2_body.to_string()),
            expected_status: 200,
            expected_error_code: None,
            response_schema: Some("prepare-v2.response.schema.json"),
        },
    )
    .await;
    assert_eq!(p2.status, 200, "body={}", p2.body);
    schemas
        .validate("prepare-v2.response.schema.json", &p2.body)
        .unwrap();
    assert_eq!(p2.body["replayed"], false);
    let v2_run_id = p2.body["run"]["id"].as_str().unwrap().to_string();

    // Replay with explicit defaults yields replayed=true.
    let mut prep_v2_explicit = prep_v2_body.clone();
    prep_v2_explicit["host_model"] = Value::Null;
    prep_v2_explicit["memory"]["mode"] = json!("relevance");
    let p2_replay = send_case(
        &client,
        &mock.base_url,
        &CaseSpec {
            name: "mock_prepare_v2_replay",
            method: Method::POST,
            path: "/v1/tools/prepare",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(prep_v2_explicit.to_string()),
            expected_status: 200,
            expected_error_code: None,
            response_schema: Some("prepare-v2.response.schema.json"),
        },
    )
    .await;
    assert_eq!(p2_replay.status, 200);
    assert_eq!(p2_replay.body["replayed"], true);
    assert_eq!(p2_replay.body["run"]["id"], v2_run_id);

    // Same key different payload -> 409 idempotency_payload_mismatch.
    let mut prep_v2_mismatch = prep_v2_body.clone();
    prep_v2_mismatch["goal"] = json!("different goal");
    let p2_mm = send_case(
        &client,
        &mock.base_url,
        &CaseSpec {
            name: "mock_prepare_v2_mismatch",
            method: Method::POST,
            path: "/v1/tools/prepare",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(prep_v2_mismatch.to_string()),
            expected_status: 409,
            expected_error_code: Some("idempotency_payload_mismatch"),
            response_schema: None,
        },
    )
    .await;
    assert_eq!(p2_mm.status, 409);
    assert_eq!(
        p2_mm.error_code.as_deref(),
        Some("idempotency_payload_mismatch")
    );
    errors
        .validate_error(
            "POST /v1/tools/prepare",
            p2_mm.status,
            &p2_mm.body,
            &schemas,
        )
        .unwrap();

    // Reserved scope prefix, unsupported protocol version, float 2.0, unknown bank, epoch mismatch.
    for (name, body, status, code) in [
        (
            "prepare_v2_reject_reserved_scope_prefix",
            json!({
                "protocol_version": 2,
                "request_key": "rk-v2-sess",
                "goal": "reject sess",
                "memory": {
                    "bank_id": bank_id,
                    "bank_epoch_id": bank_epoch_id,
                    "scope_chain": ["sess:00000000000000000000000000000000"]
                }
            }),
            400u16,
            "reserved_scope_prefix",
        ),
        (
            "prepare_v2_reject_unsupported_protocol_version",
            json!({"protocol_version": 3, "request_key": "rk-v3", "goal": "bad ver"}),
            400,
            "unsupported_protocol_version",
        ),
        (
            "prepare_v2_reject_float_protocol_version",
            json!({"protocol_version": 2.0, "request_key": "rk-v2f", "goal": "bad ver"}),
            400,
            "unsupported_protocol_version",
        ),
        (
            "prepare_v2_reject_unknown_bank",
            json!({
                "protocol_version": 2,
                "request_key": "rk-v2-nobank",
                "goal": "missing bank",
                "memory": {
                    "bank_id": "bank_missing",
                    "bank_epoch_id": bank_epoch_id,
                    "scope_chain": ["proj:3d6616fc5184f154f01ace6a707c2465"]
                }
            }),
            404,
            "not_found",
        ),
        (
            "prepare_v2_reject_epoch_mismatch",
            json!({
                "protocol_version": 2,
                "request_key": "rk-v2-ep",
                "goal": "stale epoch",
                "memory": {
                    "bank_id": bank_id,
                    "bank_epoch_id": "bep_stale",
                    "scope_chain": ["proj:3d6616fc5184f154f01ace6a707c2465"]
                }
            }),
            409,
            "epoch_mismatch",
        ),
    ] {
        let obs = send_case(
            &client,
            &mock.base_url,
            &CaseSpec {
                name,
                method: Method::POST,
                path: "/v1/tools/prepare",
                token: Some(AGENT_TOKEN),
                extra_headers: &[],
                raw_body: Some(body.to_string()),
                expected_status: status,
                expected_error_code: Some(code),
                response_schema: None,
            },
        )
        .await;
        assert_eq!(obs.status, status, "[{name}] body={}", obs.body);
        assert_eq!(obs.error_code.as_deref(), Some(code), "[{name}]");
        errors
            .validate_error("POST /v1/tools/prepare", obs.status, &obs.body, &schemas)
            .unwrap();
    }

    // Duplicate JSON key on schema-validated v2 route -> 400 invalid_prepare_payload.
    let dup_v2 = send_case(
        &client,
        &mock.base_url,
        &CaseSpec {
            name: "prepare_v2_reject_duplicate_json_key",
            method: Method::POST,
            path: "/v1/tools/prepare",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                r#"{"protocol_version":2,"request_key":"rk-v2-dup","goal":"first","goal":"second"}"#
                    .into(),
            ),
            expected_status: 400,
            expected_error_code: Some("invalid_prepare_payload"),
            response_schema: None,
        },
    )
    .await;
    assert_eq!(dup_v2.status, 400, "body={}", dup_v2.body);
    assert_eq!(
        dup_v2.error_code.as_deref(),
        Some("invalid_prepare_payload")
    );
    errors
        .validate_error(
            "POST /v1/tools/prepare",
            dup_v2.status,
            &dup_v2.body,
            &schemas,
        )
        .unwrap();

    // POST /v1/host/memory/ingest_trace allow + replay + conflict + rejects.
    let ingest_body = json!({
        "schema_version": "rsia.memory_ingest.v1",
        "bank_id": bank_id,
        "bank_epoch_id": bank_epoch_id,
        "ingest_id": "ing-0001",
        "run_id": v2_run_id,
        "scope_id": "@session",
        "role_tag": "main",
        "trace_events": [
            {
                "event_index": 0,
                "kind": "tool_call",
                "role": "assistant",
                "tool_class": "exec",
                "call_id": "c1",
                "command": "cargo test",
                "path": null,
                "outcome": null,
                "exit_code": null,
                "content": null
            },
            {
                "event_index": 1,
                "kind": "tool_result",
                "role": null,
                "tool_class": "exec",
                "call_id": "c1",
                "command": null,
                "path": null,
                "outcome": "ok",
                "exit_code": 0,
                "content": "test result: ok."
            }
        ],
        "workspace_diff_attachment": null
    });
    let ing = send_case(
        &client,
        &mock.base_url,
        &CaseSpec {
            name: "mock_ingest_allow",
            method: Method::POST,
            path: "/v1/host/memory/ingest_trace",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(ingest_body.to_string()),
            expected_status: 200,
            expected_error_code: None,
            response_schema: Some("ingest-trace.response.schema.json"),
        },
    )
    .await;
    assert_eq!(ing.status, 200, "body={}", ing.body);
    schemas
        .validate("ingest-trace.response.schema.json", &ing.body)
        .unwrap();
    assert_eq!(ing.body["status"], "committed");
    assert_eq!(ing.body["replayed"], false);
    let rec_id = ing.body["records"][0]["record_id"]
        .as_str()
        .unwrap()
        .to_string();
    let rec_sha = ing.body["records"][0]["content_sha256"]
        .as_str()
        .unwrap()
        .to_string();

    // Ingest replay, mismatch, wrong role, unknown key, unknown run, unknown bank, epoch mismatch, reserved scope.
    let ing_replay = send_case(
        &client,
        &mock.base_url,
        &CaseSpec {
            name: "mock_ingest_replay",
            method: Method::POST,
            path: "/v1/host/memory/ingest_trace",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(ingest_body.to_string()),
            expected_status: 200,
            expected_error_code: None,
            response_schema: Some("ingest-trace.response.schema.json"),
        },
    )
    .await;
    assert_eq!(ing_replay.status, 200);
    assert_eq!(ing_replay.body["replayed"], true);

    let mut ing_mm = ingest_body.clone();
    ing_mm["role_tag"] = json!("worker");
    let mut ing_unk = ingest_body.clone();
    ing_unk["unknown_key"] = json!(1);
    let mut ing_sess = ingest_body.clone();
    ing_sess["scope_id"] = json!("sess:00000000000000000000000000000000");
    let mut ing_missing_run = ingest_body.clone();
    ing_missing_run["ingest_id"] = json!("ing-missing-run");
    ing_missing_run["run_id"] = json!("run-does-not-exist");
    let mut ing_missing_bank = ingest_body.clone();
    ing_missing_bank["bank_id"] = json!("bank_missing");
    let mut ing_bad_epoch = ingest_body.clone();
    ing_bad_epoch["bank_epoch_id"] = json!("bep_stale");

    for (name, token, body, status, code) in [
        (
            "mock_ingest_mismatch",
            HOST_TOKEN,
            ing_mm,
            409u16,
            "ingest_payload_mismatch",
        ),
        (
            "mock_ingest_wrong_role",
            AGENT_TOKEN,
            ingest_body.clone(),
            403,
            "forbidden",
        ),
        (
            "mock_ingest_unknown_key",
            HOST_TOKEN,
            ing_unk,
            400,
            "invalid_memory_ingest_trace_payload",
        ),
        (
            "mock_ingest_reject_reserved_scope",
            HOST_TOKEN,
            ing_sess,
            400,
            "reserved_scope_prefix",
        ),
        (
            "mock_ingest_reject_unknown_run",
            HOST_TOKEN,
            ing_missing_run,
            404,
            "not_found",
        ),
        (
            "mock_ingest_reject_unknown_bank",
            HOST_TOKEN,
            ing_missing_bank,
            404,
            "not_found",
        ),
        (
            "mock_ingest_reject_epoch_mismatch",
            HOST_TOKEN,
            ing_bad_epoch,
            409,
            "epoch_mismatch",
        ),
    ] {
        let obs = send_case(
            &client,
            &mock.base_url,
            &CaseSpec {
                name,
                method: Method::POST,
                path: "/v1/host/memory/ingest_trace",
                token: Some(token),
                extra_headers: &[],
                raw_body: Some(body.to_string()),
                expected_status: status,
                expected_error_code: Some(code),
                response_schema: None,
            },
        )
        .await;
        assert_eq!(obs.status, status, "[{name}] body={}", obs.body);
        assert_eq!(obs.error_code.as_deref(), Some(code), "[{name}]");
        errors
            .validate_error(
                "POST /v1/host/memory/ingest_trace",
                obs.status,
                &obs.body,
                &schemas,
            )
            .unwrap();
    }

    // POST /v1/host/memory/snapshot allow + replay + role & rejection checks.
    let snap_body = json!({
        "schema_version": "rsia.memory_snapshot_request.v1",
        "bank_id": bank_id,
        "bank_epoch_id": bank_epoch_id,
        "freeze_request_id": "freeze-1",
        "anchor_run_id": v2_run_id,
        "scope_chain": ["@session", "proj:3d6616fc5184f154f01ace6a707c2465"],
        "lease_secs": 600
    });
    let snap_wrong_role = send_case(
        &client,
        &mock.base_url,
        &CaseSpec {
            name: "mock_snapshot_reject_wrong_role",
            method: Method::POST,
            path: "/v1/host/memory/snapshot",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(snap_body.to_string()),
            expected_status: 403,
            expected_error_code: Some("forbidden"),
            response_schema: None,
        },
    )
    .await;
    assert_eq!(snap_wrong_role.status, 403);
    assert_eq!(snap_wrong_role.error_code.as_deref(), Some("forbidden"));

    let snap = send_case(
        &client,
        &mock.base_url,
        &CaseSpec {
            name: "mock_snapshot_allow",
            method: Method::POST,
            path: "/v1/host/memory/snapshot",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(snap_body.to_string()),
            expected_status: 200,
            expected_error_code: None,
            response_schema: Some("memory-snapshot.response.schema.json"),
        },
    )
    .await;
    assert_eq!(snap.status, 200, "body={}", snap.body);
    schemas
        .validate("memory-snapshot.response.schema.json", &snap.body)
        .unwrap();
    assert_eq!(snap.body["replayed"], false);
    let snap_id = snap.body["snapshot_id"].as_str().unwrap().to_string();
    let orig_expires_ms = snap.body["expires_at_ms"].as_u64().unwrap();

    let snap_replay = send_case(
        &client,
        &mock.base_url,
        &CaseSpec {
            name: "mock_snapshot_replay",
            method: Method::POST,
            path: "/v1/host/memory/snapshot",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(snap_body.to_string()),
            expected_status: 200,
            expected_error_code: None,
            response_schema: Some("memory-snapshot.response.schema.json"),
        },
    )
    .await;
    assert_eq!(snap_replay.status, 200);
    assert_eq!(snap_replay.body["replayed"], true);
    assert_eq!(snap_replay.body["snapshot_id"], snap_id);

    let mut snap_mm = snap_body.clone();
    snap_mm["lease_secs"] = json!(1200);
    let mut snap_sess = snap_body.clone();
    snap_sess["scope_chain"] = json!(["sess:00000000000000000000000000000000"]);
    let mut snap_bad_bank = snap_body.clone();
    snap_bad_bank["bank_id"] = json!("bank_missing");
    let mut snap_bad_epoch = snap_body.clone();
    snap_bad_epoch["bank_epoch_id"] = json!("bep_stale");
    for (name, body, status, code) in [
        (
            "mock_snapshot_reject_mismatch",
            snap_mm,
            409u16,
            "snapshot_request_mismatch",
        ),
        (
            "mock_snapshot_reject_reserved_scope",
            snap_sess,
            400,
            "reserved_scope_prefix",
        ),
        (
            "mock_snapshot_reject_unknown_bank",
            snap_bad_bank,
            404,
            "not_found",
        ),
        (
            "mock_snapshot_reject_epoch_mismatch",
            snap_bad_epoch,
            409,
            "epoch_mismatch",
        ),
    ] {
        let obs = send_case(
            &client,
            &mock.base_url,
            &CaseSpec {
                name,
                method: Method::POST,
                path: "/v1/host/memory/snapshot",
                token: Some(HOST_TOKEN),
                extra_headers: &[],
                raw_body: Some(body.to_string()),
                expected_status: status,
                expected_error_code: Some(code),
                response_schema: None,
            },
        )
        .await;
        assert_eq!(obs.status, status, "[{name}] body={}", obs.body);
        assert_eq!(obs.error_code.as_deref(), Some(code), "[{name}]");
    }

    // POST /v1/host/memory/snapshot/renew must actually advance expires_at_ms
    // and enforce role, payload, snapshot existence, and epoch checks.
    let renew_body = json!({
        "snapshot_id": snap_id,
        "bank_epoch_id": bank_epoch_id,
        "extend_secs": 300
    });
    let renew_ok = send_case(
        &client,
        &mock.base_url,
        &CaseSpec {
            name: "mock_snapshot_renew_allow",
            method: Method::POST,
            path: "/v1/host/memory/snapshot/renew",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(renew_body.to_string()),
            expected_status: 200,
            expected_error_code: None,
            response_schema: None,
        },
    )
    .await;
    assert_eq!(renew_ok.status, 200);
    assert_eq!(renew_ok.body["snapshot_id"], snap_id);
    assert_eq!(
        renew_ok.body["expires_at_ms"].as_u64(),
        Some(orig_expires_ms + 300 * 1000),
        "renew must extend expires_at_ms by extend_secs * 1000"
    );

    // Second renew accumulates cleanly.
    let renew_second = send_case(
        &client,
        &mock.base_url,
        &CaseSpec {
            name: "mock_snapshot_renew_second",
            method: Method::POST,
            path: "/v1/host/memory/snapshot/renew",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                json!({
                    "snapshot_id": snap_id,
                    "bank_epoch_id": bank_epoch_id,
                    "extend_secs": 60
                })
                .to_string(),
            ),
            expected_status: 200,
            expected_error_code: None,
            response_schema: None,
        },
    )
    .await;
    assert_eq!(renew_second.status, 200);
    assert_eq!(
        renew_second.body["expires_at_ms"].as_u64(),
        Some(orig_expires_ms + 360 * 1000)
    );

    for (name, token, body, status, code) in [
        (
            "mock_snapshot_renew_reject_wrong_role",
            AGENT_TOKEN,
            renew_body.clone(),
            403u16,
            "forbidden",
        ),
        (
            "mock_snapshot_renew_reject_unknown_snapshot",
            HOST_TOKEN,
            json!({
                "snapshot_id": "snap_00000000000000000000000000000000",
                "bank_epoch_id": bank_epoch_id,
                "extend_secs": 300
            }),
            404,
            "not_found",
        ),
        (
            "mock_snapshot_renew_reject_epoch_mismatch",
            HOST_TOKEN,
            json!({
                "snapshot_id": snap_id,
                "bank_epoch_id": "bep_stale",
                "extend_secs": 300
            }),
            409,
            "epoch_mismatch",
        ),
        (
            "mock_snapshot_renew_reject_bad_payload",
            HOST_TOKEN,
            json!({"snapshot_id": snap_id}),
            400,
            "invalid_memory_snapshot_renew_payload",
        ),
    ] {
        let obs = send_case(
            &client,
            &mock.base_url,
            &CaseSpec {
                name,
                method: Method::POST,
                path: "/v1/host/memory/snapshot/renew",
                token: Some(token),
                extra_headers: &[],
                raw_body: Some(body.to_string()),
                expected_status: status,
                expected_error_code: Some(code),
                response_schema: None,
            },
        )
        .await;
        assert_eq!(obs.status, status, "[{name}] body={}", obs.body);
        assert_eq!(obs.error_code.as_deref(), Some(code), "[{name}]");
        errors
            .validate_error(
                "POST /v1/host/memory/snapshot/renew",
                obs.status,
                &obs.body,
                &schemas,
            )
            .unwrap();
    }

    // POST /v1/host/memory/promote_scope + GET /v1/host/memory/promotion.
    let att_digest = sha256_hex(ingest_body.to_string().as_bytes());
    let payload_preimage = json!({
        "schema": "rsia.memory_promotion_payload.v1",
        "bank_id": bank_id,
        "source_run_id": v2_run_id,
        "source_scope": "@session",
        "target_scope": "proj:3d6616fc5184f154f01ace6a707c2465",
        "selected_records": [{"record_id": rec_id, "content_sha256": rec_sha}],
        "acceptance_attestation_digest": att_digest
    });
    let payload_sha = sha256_hex(jcs_canonical(&payload_preimage).as_bytes());
    let promote_body = json!({
        "schema_version": "rsia.memory_promote.v1",
        "bank_id": bank_id,
        "bank_epoch_id": bank_epoch_id,
        "intent_id": "prm-0001",
        "source_run_id": v2_run_id,
        "source_scope": "@session",
        "target_scope": "proj:3d6616fc5184f154f01ace6a707c2465",
        "selected_records": [{"record_id": rec_id, "content_sha256": rec_sha}],
        "payload_sha256": payload_sha,
        "acceptance_attestation_digest": att_digest
    });
    let prom = send_case(
        &client,
        &mock.base_url,
        &CaseSpec {
            name: "mock_promote_allow",
            method: Method::POST,
            path: "/v1/host/memory/promote_scope",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(promote_body.to_string()),
            expected_status: 200,
            expected_error_code: None,
            response_schema: Some("memory-promote-scope.response.schema.json"),
        },
    )
    .await;
    assert_eq!(prom.status, 200, "body={}", prom.body);
    schemas
        .validate("memory-promote-scope.response.schema.json", &prom.body)
        .unwrap();
    assert_eq!(prom.body["replayed"], false);

    // Promote replay -> replayed: true.
    let prom_replay = send_case(
        &client,
        &mock.base_url,
        &CaseSpec {
            name: "mock_promote_replay",
            method: Method::POST,
            path: "/v1/host/memory/promote_scope",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(promote_body.to_string()),
            expected_status: 200,
            expected_error_code: None,
            response_schema: Some("memory-promote-scope.response.schema.json"),
        },
    )
    .await;
    assert_eq!(prom_replay.status, 200);
    assert_eq!(prom_replay.body["replayed"], true);

    // Promote rejections: wrong role, bad payload_sha256, promotion_payload_mismatch, reserved scopes, unknown bank, epoch mismatch.
    let mut prom_bad_sha = promote_body.clone();
    prom_bad_sha["intent_id"] = json!("prm-bad-sha");
    prom_bad_sha["payload_sha256"] = json!("0".repeat(64));

    let alt_att_digest = sha256_hex(b"different-attestation");
    let alt_preimage = json!({
        "schema": "rsia.memory_promotion_payload.v1",
        "bank_id": bank_id,
        "source_run_id": v2_run_id,
        "source_scope": "@session",
        "target_scope": "proj:3d6616fc5184f154f01ace6a707c2465",
        "selected_records": [{"record_id": rec_id, "content_sha256": rec_sha}],
        "acceptance_attestation_digest": alt_att_digest
    });
    let mut prom_conflict = promote_body.clone();
    prom_conflict["acceptance_attestation_digest"] = json!(alt_att_digest);
    prom_conflict["payload_sha256"] = json!(sha256_hex(jcs_canonical(&alt_preimage).as_bytes()));

    let mut prom_reserved_target = promote_body.clone();
    prom_reserved_target["target_scope"] = json!("@session");
    let mut prom_reserved_source = promote_body.clone();
    prom_reserved_source["source_scope"] = json!("sess:00000000000000000000000000000000");
    let mut prom_bad_bank = promote_body.clone();
    prom_bad_bank["bank_id"] = json!("bank_missing");
    let mut prom_bad_epoch = promote_body.clone();
    prom_bad_epoch["bank_epoch_id"] = json!("bep_stale");
    let mut prom_bad_att = promote_body.clone();
    prom_bad_att["intent_id"] = json!("prm-bad-att");
    prom_bad_att["acceptance_attestation_digest"] = json!("not-64-hex");

    for (name, token, body, status, code) in [
        (
            "mock_promote_reject_wrong_role",
            AGENT_TOKEN,
            promote_body.clone(),
            403u16,
            "forbidden",
        ),
        (
            "mock_promote_reject_invalid_attestation",
            HOST_TOKEN,
            prom_bad_att,
            409,
            "invalid_attestation",
        ),
        (
            "mock_promote_reject_payload_digest_mismatch",
            HOST_TOKEN,
            prom_bad_sha,
            400,
            "payload_digest_mismatch",
        ),
        (
            "mock_promote_reject_conflict",
            HOST_TOKEN,
            prom_conflict,
            409,
            "promotion_payload_mismatch",
        ),
        (
            "mock_promote_reject_reserved_target",
            HOST_TOKEN,
            prom_reserved_target,
            400,
            "reserved_scope_prefix",
        ),
        (
            "mock_promote_reject_reserved_source",
            HOST_TOKEN,
            prom_reserved_source,
            400,
            "reserved_scope_prefix",
        ),
        (
            "mock_promote_reject_unknown_bank",
            HOST_TOKEN,
            prom_bad_bank,
            404,
            "not_found",
        ),
        (
            "mock_promote_reject_epoch_mismatch",
            HOST_TOKEN,
            prom_bad_epoch,
            409,
            "epoch_mismatch",
        ),
    ] {
        let obs = send_case(
            &client,
            &mock.base_url,
            &CaseSpec {
                name,
                method: Method::POST,
                path: "/v1/host/memory/promote_scope",
                token: Some(token),
                extra_headers: &[],
                raw_body: Some(body.to_string()),
                expected_status: status,
                expected_error_code: Some(code),
                response_schema: None,
            },
        )
        .await;
        assert_eq!(obs.status, status, "[{name}] body={}", obs.body);
        assert_eq!(obs.error_code.as_deref(), Some(code), "[{name}]");
        errors
            .validate_error(
                "POST /v1/host/memory/promote_scope",
                obs.status,
                &obs.body,
                &schemas,
            )
            .unwrap();
    }

    // Query GET /v1/host/memory/promotion allow + rejections.
    let prom_get = client
        .get(format!(
            "{}/v1/host/memory/promotion?bank_id={bank_id}&bank_epoch_id={bank_epoch_id}&intent_id=prm-0001",
            mock.base_url
        ))
        .bearer_auth(HOST_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(prom_get.status().as_u16(), 200);
    let prom_get_body: Value = prom_get.json().await.unwrap();
    schemas
        .validate("memory-promotion.response.schema.json", &prom_get_body)
        .unwrap();

    for (name, token, query, status, code) in [
        (
            "mock_promotion_get_wrong_role",
            AGENT_TOKEN,
            format!("bank_id={bank_id}&bank_epoch_id={bank_epoch_id}&intent_id=prm-0001"),
            403u16,
            "forbidden",
        ),
        (
            "mock_promotion_get_missing_intent",
            HOST_TOKEN,
            format!("bank_id={bank_id}&bank_epoch_id={bank_epoch_id}&intent_id=prm-missing"),
            404,
            "not_found",
        ),
        (
            "mock_promotion_get_unknown_bank",
            HOST_TOKEN,
            format!("bank_id=bank_missing&bank_epoch_id={bank_epoch_id}&intent_id=prm-0001"),
            404,
            "not_found",
        ),
        (
            "mock_promotion_get_epoch_mismatch",
            HOST_TOKEN,
            format!("bank_id={bank_id}&bank_epoch_id=bep_stale&intent_id=prm-0001"),
            409,
            "epoch_mismatch",
        ),
        (
            "mock_promotion_get_bad_query",
            HOST_TOKEN,
            format!("bank_id={bank_id}"),
            400,
            "invalid_memory_promotion_payload",
        ),
    ] {
        let resp = client
            .get(format!(
                "{}/v1/host/memory/promotion?{query}",
                mock.base_url
            ))
            .bearer_auth(token)
            .send()
            .await
            .unwrap();
        let st = resp.status().as_u16();
        let body: Value = resp.json().await.unwrap();
        assert_eq!(st, status, "[{name}] body={body}");
        assert_eq!(body["error"]["code"], code, "[{name}]");
        errors
            .validate_error("GET /v1/host/memory/promotion", st, &body, &schemas)
            .unwrap();
    }

    // Bank-level archived state rejects ingest_trace with 409 bank_archived even with a valid run.
    let mut archived_cfg =
        MockConfig::multi_identity_bridge(NAMESPACE, AGENT_TOKEN, HOST_TOKEN, ADMIN_TOKEN);
    archived_cfg.banks.as_mut().unwrap()[0].state = "archived".into();
    let archived_mock = RunningMock::spawn(archived_cfg).await;
    let arch_run = send_case(
        &client,
        &archived_mock.base_url,
        &CaseSpec {
            name: "archived_prepare_run",
            method: Method::POST,
            path: "/v1/tools/prepare",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(json!({"request_key": "rk-arch", "goal": "seed run"}).to_string()),
            expected_status: 200,
            expected_error_code: None,
            response_schema: None,
        },
    )
    .await;
    assert_eq!(arch_run.status, 200);
    let mut arch_ingest = ingest_body.clone();
    arch_ingest["run_id"] = arch_run.body["run"]["id"].clone();
    let ing_arch = send_case(
        &client,
        &archived_mock.base_url,
        &CaseSpec {
            name: "mock_ingest_reject_bank_archived",
            method: Method::POST,
            path: "/v1/host/memory/ingest_trace",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(arch_ingest.to_string()),
            expected_status: 409,
            expected_error_code: Some("bank_archived"),
            response_schema: None,
        },
    )
    .await;
    assert_eq!(ing_arch.status, 409, "body={}", ing_arch.body);
    assert_eq!(ing_arch.error_code.as_deref(), Some("bank_archived"));
    errors
        .validate_error(
            "POST /v1/host/memory/ingest_trace",
            ing_arch.status,
            &ing_arch.body,
            &schemas,
        )
        .unwrap();

    // Bank-level allow_host_scope_promotion = false (with faults.promotion_disabled = false)
    // must independently reject promote_scope with 403 promotion_disabled.
    let mut no_prom_bank_cfg =
        MockConfig::multi_identity_bridge(NAMESPACE, AGENT_TOKEN, HOST_TOKEN, ADMIN_TOKEN);
    no_prom_bank_cfg.banks.as_mut().unwrap()[0].allow_host_scope_promotion = false;
    assert!(!no_prom_bank_cfg.faults.promotion_disabled);
    let no_prom_bank_mock = RunningMock::spawn(no_prom_bank_cfg).await;
    let prom_bank_dis = send_case(
        &client,
        &no_prom_bank_mock.base_url,
        &CaseSpec {
            name: "mock_promote_reject_bank_disallows_promotion",
            method: Method::POST,
            path: "/v1/host/memory/promote_scope",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(promote_body.to_string()),
            expected_status: 403,
            expected_error_code: Some("promotion_disabled"),
            response_schema: None,
        },
    )
    .await;
    assert_eq!(prom_bank_dis.status, 403, "body={}", prom_bank_dis.body);
    assert_eq!(
        prom_bank_dis.error_code.as_deref(),
        Some("promotion_disabled")
    );
    errors
        .validate_error(
            "POST /v1/host/memory/promote_scope",
            prom_bank_dis.status,
            &prom_bank_dis.body,
            &schemas,
        )
        .unwrap();

    // Fault-injected shutting_down, delivery_mismatch_v2, and promotion_disabled checks.
    let mut fault_cfg =
        MockConfig::multi_identity_bridge(NAMESPACE, AGENT_TOKEN, HOST_TOKEN, ADMIN_TOKEN);
    fault_cfg.faults.delivery_mismatch_v2 = true;
    fault_cfg.faults.promotion_disabled = true;
    fault_cfg.faults.shutting_down = true;
    let fault_mock = RunningMock::spawn(fault_cfg).await;

    let hz_down = send_case(
        &client,
        &fault_mock.base_url,
        &CaseSpec {
            name: "mock_fault_shutting_down",
            method: Method::GET,
            path: "/healthz",
            token: None,
            extra_headers: &[],
            raw_body: None,
            expected_status: 503,
            expected_error_code: Some("shutting_down"),
            response_schema: None,
        },
    )
    .await;
    assert_eq!(hz_down.status, 503);
    assert_eq!(hz_down.error_code.as_deref(), Some("shutting_down"));

    let p2_dm = send_case(
        &client,
        &fault_mock.base_url,
        &CaseSpec {
            name: "mock_fault_delivery_mismatch_v2",
            method: Method::POST,
            path: "/v1/tools/prepare",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(prep_v2_body.to_string()),
            expected_status: 409,
            expected_error_code: Some("delivery_environment_mismatch"),
            response_schema: None,
        },
    )
    .await;
    assert_eq!(p2_dm.status, 409);
    assert_eq!(
        p2_dm.error_code.as_deref(),
        Some("delivery_environment_mismatch")
    );

    let prom_dis = send_case(
        &client,
        &fault_mock.base_url,
        &CaseSpec {
            name: "mock_fault_promotion_disabled",
            method: Method::POST,
            path: "/v1/host/memory/promote_scope",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(promote_body.to_string()),
            expected_status: 403,
            expected_error_code: Some("promotion_disabled"),
            response_schema: None,
        },
    )
    .await;
    assert_eq!(prom_dis.status, 403);
    assert_eq!(prom_dis.error_code.as_deref(), Some("promotion_disabled"));
}

/// Deliberately instructs the mock server to produce (1) a schema-invalid 200
/// response and (2) an unregistered error response, asserting that the mock's
/// pre-emit contract guards panic and abort the connection instead of emitting
/// a contract-violating HTTP response on the wire.
#[tokio::test]
async fn mock_pre_emit_contract_guards_block_invalid_ok_and_error_responses() {
    let client = Client::builder().no_proxy().build().unwrap();

    // 1. Invalid schema-backed 200 response on GET /v1/health must be intercepted.
    let mut bad_ok_cfg =
        MockConfig::multi_identity_bridge(NAMESPACE, AGENT_TOKEN, HOST_TOKEN, ADMIN_TOKEN);
    bad_ok_cfg.faults.emit_invalid_ok_response = true;
    let bad_ok_mock = RunningMock::spawn(bad_ok_cfg).await;

    // Confirm server is alive on /healthz first so connection error on /v1/health
    // proves the pre-emit validator fired.
    let alive = client
        .get(format!("{}/healthz", bad_ok_mock.base_url))
        .send()
        .await
        .expect("healthz must respond");
    assert_eq!(alive.status().as_u16(), 200);

    let ok_res = client
        .get(format!("{}/v1/health", bad_ok_mock.base_url))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await;
    assert!(
        ok_res.is_err(),
        "pre-emit schema guard failed to intercept invalid 200 response: got {:?}",
        ok_res.map(|r| r.status())
    );

    // 2. Unregistered error response on GET /healthz must be intercepted.
    let mut bad_err_cfg =
        MockConfig::multi_identity_bridge(NAMESPACE, AGENT_TOKEN, HOST_TOKEN, ADMIN_TOKEN);
    bad_err_cfg.faults.emit_invalid_error_response = true;
    let bad_err_mock = RunningMock::spawn(bad_err_cfg).await;

    let alive_v1 = client
        .get(format!("{}/v1/health", bad_err_mock.base_url))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await
        .expect("v1/health must respond");
    assert_eq!(alive_v1.status().as_u16(), 200);

    let err_res = client
        .get(format!("{}/healthz", bad_err_mock.base_url))
        .send()
        .await;
    assert!(
        err_res.is_err(),
        "pre-emit error-registry guard failed to intercept invalid error response: got {:?}",
        err_res.map(|r| r.status())
    );
}

#[test]
fn n4_derivation_and_payload_hash_vectors_match() {
    let base = repo_root().join("docs/phase2/norms/n4-http-routes/vectors");
    for file in [
        "prepare-v2-payload-hash.json",
        "snapshot-request-digest.json",
        "derivations.json",
    ] {
        let raw = std::fs::read_to_string(base.join(file)).unwrap();
        let doc: Value = serde_json::from_str(&raw).unwrap();
        for group in doc["groups"].as_array().unwrap() {
            let group_id = group["id"].as_str().unwrap();
            for case in group["cases"].as_array().unwrap() {
                let case_name = case["name"].as_str().unwrap();
                if let Some(expected_jcs) = case.get("jcs").and_then(Value::as_str) {
                    let got_jcs = jcs_canonical(&case["input"]);
                    assert_eq!(
                        got_jcs, expected_jcs,
                        "{file}/{group_id}/{case_name} JCS mismatch"
                    );
                    let got_sha = sha256_hex(got_jcs.as_bytes());
                    assert_eq!(
                        got_sha,
                        case["sha256"].as_str().unwrap(),
                        "{file}/{group_id}/{case_name} sha256 mismatch"
                    );
                } else if let Some(inner) = case.get("inner_utf8").and_then(Value::as_str) {
                    let got_sha = sha256_hex(inner.as_bytes());
                    assert_eq!(
                        got_sha,
                        case["sha256"].as_str().unwrap(),
                        "{file}/{group_id}/{case_name} inner sha256 mismatch"
                    );
                }
            }
        }
    }
}

#[test]
fn schema_and_error_code_validators_reject_contract_violations() {
    let schemas = SchemaStore::load_default();
    let errors = ErrorCodeRegistry::load_default();

    // Every checked-in n4 schema uses only recognized keywords and supported patterns.
    schemas
        .audit_all_schemas()
        .expect("all checked-in n4 schemas must pass keyword and pattern audit");
    assert!(
        !KNOWN_UNENFORCED_X_KEYWORDS.is_empty(),
        "documented unenforced x-* registry must be non-empty"
    );

    // Positive control: a registered error on its registered route passes.
    errors
        .validate_error(
            "POST /v1/tools/prepare",
            409,
            &json!({"error": {"code": "conflict"}}),
            &schemas,
        )
        .expect("valid error body must pass");

    // Missing required field or extra key in error-body.
    let err = errors
        .validate_error("POST /v1/tools/prepare", 400, &json!({}), &schemas)
        .unwrap_err();
    assert!(err.contains("missing required key"), "{err}");

    let err = errors
        .validate_error(
            "POST /v1/tools/prepare",
            400,
            &json!({"error": {"code": "invalid_input", "extra": 1}}),
            &schemas,
        )
        .unwrap_err();
    assert!(err.contains("false schema"), "{err}");

    // Unregistered error code.
    let err = errors
        .validate_error(
            "POST /v1/tools/prepare",
            400,
            &json!({"error": {"code": "made_up_error_code"}}),
            &schemas,
        )
        .unwrap_err();
    assert!(err.contains("unregistered error code"), "{err}");

    // Registered error code with wrong HTTP status (conflict is 409, not 400).
    let err = errors
        .validate_error(
            "POST /v1/tools/prepare",
            400,
            &json!({"error": {"code": "conflict"}}),
            &schemas,
        )
        .unwrap_err();
    assert!(err.contains("expects HTTP status Some(409)"), "{err}");

    // Registered error code on disallowed interface (promotion_disabled is not on prepare).
    let err = errors
        .validate_error(
            "POST /v1/tools/prepare",
            403,
            &json!({"error": {"code": "promotion_disabled"}}),
            &schemas,
        )
        .unwrap_err();
    assert!(err.contains("not registered for route"), "{err}");

    // memory_capacity_exceeded without required details object.
    let err = errors
        .validate_error(
            "POST /v1/tools/prepare",
            409,
            &json!({"error": {"code": "memory_capacity_exceeded"}}),
            &schemas,
        )
        .unwrap_err();
    assert!(err.contains("details"), "{err}");

    // v2-health with unknown property or omitted null field.
    let err = schemas
        .validate(
            "v2-health.response.schema.json",
            &json!({"version": "0.2.0", "extra": true}),
        )
        .unwrap_err();
    assert!(err.contains("missing required key"), "{err}");

    // prepare-v2.request with reserved scope prefix.
    let err = schemas
        .validate(
            "prepare-v2.request.schema.json",
            &json!({
                "protocol_version": 2,
                "request_key": "rk-1",
                "goal": "test",
                "memory": {
                    "bank_id": "bank_1",
                    "bank_epoch_id": "bep_1",
                    "scope_chain": ["sess:00000000000000000000000000000000"]
                }
            }),
        )
        .unwrap_err();
    assert!(err.contains("forbidden `not` schema"), "{err}");

    // Unknown standard keyword and unknown x-* keyword must error, never be ignored.
    let err = schemas
        .validate_inline(
            &json!({"type": "string", "format": "uuid"}),
            &json!("hello"),
        )
        .unwrap_err();
    assert!(err.contains("unrecognized schema keyword"), "{err}");

    let err = schemas
        .validate_inline(
            &json!({"type": "string", "x-unknown-ext": true}),
            &json!("hello"),
        )
        .unwrap_err();
    assert!(err.contains("unrecognized schema keyword"), "{err}");

    // Unknown regex `pattern` inside `not`, `oneOf`, `if`, and `contains` must
    // propagate as a schema error rather than being treated as non-matching.
    let err = schemas
        .validate_inline(
            &json!({"type": "string", "not": {"pattern": "^unsupported_not_rx$"}}),
            &json!("abc"),
        )
        .unwrap_err();
    assert!(err.contains("unsupported schema regex pattern"), "{err}");

    let err = schemas
        .validate_inline(
            &json!({
                "oneOf": [
                    {"type": "string", "pattern": "^unsupported_oneof_rx$"},
                    {"type": "string", "const": "abc"}
                ]
            }),
            &json!("abc"),
        )
        .unwrap_err();
    assert!(err.contains("unsupported schema regex pattern"), "{err}");

    let err = schemas
        .validate_inline(
            &json!({
                "if": {"type": "string", "pattern": "^unsupported_if_rx$"},
                "then": {"const": "abc"}
            }),
            &json!("abc"),
        )
        .unwrap_err();
    assert!(err.contains("unsupported schema regex pattern"), "{err}");

    let err = schemas
        .validate_inline(
            &json!({
                "type": "array",
                "contains": {"type": "string", "pattern": "^unsupported_contains_rx$"}
            }),
            &json!(["abc"]),
        )
        .unwrap_err();
    assert!(err.contains("unsupported schema regex pattern"), "{err}");

    let err = schemas
        .validate_inline(
            &json!({
                "anyOf": [
                    {"type": "string", "const": "abc"},
                    {"type": "string", "pattern": "^unsupported_anyof_rx$"}
                ]
            }),
            &json!("abc"),
        )
        .unwrap_err();
    assert!(err.contains("unsupported schema regex pattern"), "{err}");

    // Fullwidth echo tag in host-trace.request-constraints.schema.json must be rejected.
    let err = schemas
        .validate(
            "host-trace.request-constraints.schema.json",
            &json!({
                "record": {"parent_family": "rsia-capture-sessions"},
                "trace": {
                    "diagnosis": null,
                    "excerpt": "text ＜ＲＳＩＡ＿ＮＯＴＩＣＥ> leaked"
                }
            }),
        )
        .unwrap_err();
    assert!(err.contains("forbidden `not` schema"), "{err}");

    // Object x-maxBytes rejection.
    let err = schemas
        .validate_inline(
            &json!({"type": "object", "x-maxBytes": 8}),
            &json!({"key": "value-longer-than-8"}),
        )
        .unwrap_err();
    assert!(err.contains("x-maxBytes"), "{err}");

    // Explicit rejection cases for oneOf (0 matches and 2 matches), enum,
    // maxLength, maxItems, and uniqueItems.
    let one_of_schema = json!({
        "oneOf": [
            {"type": "integer", "minimum": 0, "maximum": 10},
            {"type": "integer", "minimum": 5, "maximum": 20}
        ]
    });
    let err = schemas
        .validate_inline(&one_of_schema, &json!(100))
        .unwrap_err();
    assert!(err.contains("matched 0"), "{err}");
    let err = schemas
        .validate_inline(&one_of_schema, &json!(7))
        .unwrap_err();
    assert!(err.contains("matched 2"), "{err}");

    let err = schemas
        .validate_inline(&json!({"enum": ["active", "archived"]}), &json!("deleted"))
        .unwrap_err();
    assert!(err.contains("not in enum"), "{err}");

    let err = schemas
        .validate_inline(&json!({"type": "string", "maxLength": 3}), &json!("abcd"))
        .unwrap_err();
    assert!(err.contains("maxLength"), "{err}");

    let err = schemas
        .validate_inline(&json!({"type": "array", "maxItems": 2}), &json!([1, 2, 3]))
        .unwrap_err();
    assert!(err.contains("maxItems"), "{err}");

    let err = schemas
        .validate_inline(
            &json!({"type": "array", "uniqueItems": true}),
            &json!(["a", "b", "a"]),
        )
        .unwrap_err();
    assert!(err.contains("duplicate array item"), "{err}");
}
