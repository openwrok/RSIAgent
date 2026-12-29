//! Contract tests keeping the in-process mock server aligned with the checked-in
//! HTTP route schemas, error-code registry, and the real `rsia serve` binary
//! (plan2:D-64, plan2:D-78, plan2:D-107, plan2:AM-34, plan2:MT-04, plan2:MT-19).

mod support;

use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, Method};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use support::mock_serve::{MockConfig, RunningMock, resolve_rsia_binary, resolve_rsia_binary_from};
use support::schema_check::{
    ErrorCodeRegistry, SchemaStore, jcs_canonical, load_capture_cli_routes, load_routes_manifest,
    repo_root, sha256_hex,
};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::time::timeout;

const NAMESPACE: &str = "contract-ns";
const AGENT_ACTOR: &str = "http-agent";
const EVALUATOR_ACTOR: &str = "evaluator";
const AGENT_TOKEN: &str = "contract-agent-token-0123456789";
const HOST_TOKEN: &str = "contract-host-token-01234567890";
const ADMIN_TOKEN: &str = "contract-admin-token-0123456789";
const EVALUATOR_TOKEN: &str = "contract-eval-token-01234567890";
const WRONG_TOKEN: &str = "contract-wrong-token-0123456789";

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
];

/// Routes present in the normative HTTP route table whose server-side handlers
/// are not yet wired in the real binary. Each is mounted and schema-verified in
/// the mock server and must move out of this list once the real server wires it.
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
    ("POST", "/v1/host/trace"),
    ("POST", "/v1/host/snapshot"),
    ("POST", "/v1/host/application"),
    ("POST", "/v1/manage/control.review"),
    ("POST", "/v1/manage/{operation}"),
    ("GET", "/v1/manage/jobs/{job_id}"),
    ("POST", "/v1/manage/jobs/{job_id}/cancel"),
];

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

#[derive(Debug, Clone, PartialEq, Eq)]
enum KeyTree {
    Scalar,
    Array(BTreeSet<KeyTree>),
    Object(BTreeMap<String, KeyTree>),
}

impl Ord for KeyTree {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        let rank = |k: &KeyTree| match k {
            KeyTree::Scalar => 0u8,
            KeyTree::Array(_) => 1u8,
            KeyTree::Object(_) => 2u8,
        };
        rank(self)
            .cmp(&rank(other))
            .then_with(|| match (self, other) {
                (KeyTree::Scalar, KeyTree::Scalar) => std::cmp::Ordering::Equal,
                (KeyTree::Array(a), KeyTree::Array(b)) => a.cmp(b),
                (KeyTree::Object(a), KeyTree::Object(b)) => a.cmp(b),
                _ => std::cmp::Ordering::Equal,
            })
    }
}

impl PartialOrd for KeyTree {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Captures the exact recursive object key structure while ignoring dynamic values
/// such as run IDs, digests, or timestamps.
fn key_tree(value: &Value) -> KeyTree {
    match value {
        Value::Object(map) => {
            let mut out = BTreeMap::new();
            for (k, v) in map {
                out.insert(k.clone(), key_tree(v));
            }
            KeyTree::Object(out)
        }
        Value::Array(items) => KeyTree::Array(items.iter().map(key_tree).collect()),
        _ => KeyTree::Scalar,
    }
}

#[derive(Debug)]
struct Observed {
    status: u16,
    body: Value,
    error_code: Option<String>,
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

async fn send_case(client: &Client, base_url: &str, spec: &CaseSpec) -> Observed {
    let mut headers = HeaderMap::new();
    if let Some(tok) = spec.token {
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {tok}")).unwrap(),
        );
    }
    for (k, v) in spec.extra_headers {
        headers.insert(
            HeaderName::from_bytes(k.as_bytes()).unwrap(),
            HeaderValue::from_str(v).unwrap(),
        );
    }
    let mut req = client
        .request(spec.method.clone(), format!("{base_url}{}", spec.path))
        .headers(headers);
    if let Some(body) = &spec.raw_body {
        req = req
            .header(CONTENT_TYPE, "application/json")
            .body(body.clone());
    }
    let resp = req
        .send()
        .await
        .unwrap_or_else(|e| panic!("case {} failed to send: {e}", spec.name));
    let status = resp.status().as_u16();
    let bytes = resp.bytes().await.unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap_or_else(|e| {
        panic!(
            "case {} returned non-JSON (status {status}): {e}; raw={}",
            spec.name,
            String::from_utf8_lossy(&bytes)
        )
    });
    let error_code = body
        .get("error")
        .and_then(|e| e.get("code"))
        .and_then(Value::as_str)
        .map(String::from);
    Observed {
        status,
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
    assert_eq!(
        key_tree(&mock.body),
        key_tree(&real.body),
        "[{}] mock vs real JSON key structure diverged:\nmock={}\nreal={}",
        spec.name,
        mock.body,
        real.body
    );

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

#[test]
fn missing_rsia_binary_fails_instead_of_skipping() {
    let missing = PathBuf::from("/nonexistent/rsia-binary-for-contract-test");
    let err = resolve_rsia_binary_from(Some(missing)).expect_err("missing binary must fail");
    assert!(
        err.contains("rsia"),
        "error message should mention rsia binary: {err}"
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
        if spec.name == "v2_health_allow_agent" {
            assert_eq!(mock_obs.body["caller"]["actor"], AGENT_ACTOR);
            assert_eq!(real_obs.body["caller"]["actor"], AGENT_ACTOR);
            assert_eq!(mock_obs.body["caller"]["ingress"], Value::Null);
            assert_eq!(real_obs.body["caller"]["ingress"], Value::Null);
        }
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

    // v2 prepare allow + replay + normalized idempotency + mismatch + reject cases.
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

    // Reserved scope prefix, unsupported protocol version, epoch mismatch, float 2.0.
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

    // Ingest replay & mismatch & wrong role & unknown key & reserved scope prefix.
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
    let obs_mm = send_case(
        &client,
        &mock.base_url,
        &CaseSpec {
            name: "mock_ingest_mismatch",
            method: Method::POST,
            path: "/v1/host/memory/ingest_trace",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(ing_mm.to_string()),
            expected_status: 409,
            expected_error_code: Some("ingest_payload_mismatch"),
            response_schema: None,
        },
    )
    .await;
    assert_eq!(obs_mm.status, 409);
    assert_eq!(
        obs_mm.error_code.as_deref(),
        Some("ingest_payload_mismatch")
    );

    let obs_role = send_case(
        &client,
        &mock.base_url,
        &CaseSpec {
            name: "mock_ingest_wrong_role",
            method: Method::POST,
            path: "/v1/host/memory/ingest_trace",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(ingest_body.to_string()),
            expected_status: 403,
            expected_error_code: Some("forbidden"),
            response_schema: None,
        },
    )
    .await;
    assert_eq!(obs_role.status, 403);
    assert_eq!(obs_role.error_code.as_deref(), Some("forbidden"));

    let mut ing_unk = ingest_body.clone();
    ing_unk["unknown_key"] = json!(1);
    let obs_unk = send_case(
        &client,
        &mock.base_url,
        &CaseSpec {
            name: "mock_ingest_unknown_key",
            method: Method::POST,
            path: "/v1/host/memory/ingest_trace",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(ing_unk.to_string()),
            expected_status: 400,
            expected_error_code: Some("invalid_memory_ingest_trace_payload"),
            response_schema: None,
        },
    )
    .await;
    assert_eq!(obs_unk.status, 400);
    assert_eq!(
        obs_unk.error_code.as_deref(),
        Some("invalid_memory_ingest_trace_payload")
    );

    // POST /v1/host/memory/snapshot + renew.
    let snap_body = json!({
        "schema_version": "rsia.memory_snapshot_request.v1",
        "bank_id": bank_id,
        "bank_epoch_id": bank_epoch_id,
        "freeze_request_id": "freeze-1",
        "anchor_run_id": v2_run_id,
        "scope_chain": ["@session", "proj:3d6616fc5184f154f01ace6a707c2465"],
        "lease_secs": 600
    });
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
    let snap_id = snap.body["snapshot_id"].as_str().unwrap().to_string();

    let renew_ok = send_case(
        &client,
        &mock.base_url,
        &CaseSpec {
            name: "mock_snapshot_renew_allow",
            method: Method::POST,
            path: "/v1/host/memory/snapshot/renew",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                json!({
                    "snapshot_id": snap_id,
                    "bank_epoch_id": bank_epoch_id,
                    "extend_secs": 300
                })
                .to_string(),
            ),
            expected_status: 200,
            expected_error_code: None,
            response_schema: None,
        },
    )
    .await;
    assert_eq!(renew_ok.status, 200);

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

    // Query GET /v1/host/memory/promotion.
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

    // Reject paths across memory routes and host trace.
    let mut ing_sess = ingest_body.clone();
    ing_sess["scope_id"] = json!("sess:00000000000000000000000000000000");
    let obs = send_case(
        &client,
        &mock.base_url,
        &CaseSpec {
            name: "mock_ingest_reject_reserved_scope",
            method: Method::POST,
            path: "/v1/host/memory/ingest_trace",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(ing_sess.to_string()),
            expected_status: 400,
            expected_error_code: Some("reserved_scope_prefix"),
            response_schema: None,
        },
    )
    .await;
    assert_eq!(obs.status, 400);
    assert_eq!(obs.error_code.as_deref(), Some("reserved_scope_prefix"));

    let mut snap_mm = snap_body.clone();
    snap_mm["lease_secs"] = json!(1200);
    let obs = send_case(
        &client,
        &mock.base_url,
        &CaseSpec {
            name: "mock_snapshot_reject_mismatch",
            method: Method::POST,
            path: "/v1/host/memory/snapshot",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(snap_mm.to_string()),
            expected_status: 409,
            expected_error_code: Some("snapshot_request_mismatch"),
            response_schema: None,
        },
    )
    .await;
    assert_eq!(obs.status, 409);
    assert_eq!(obs.error_code.as_deref(), Some("snapshot_request_mismatch"));

    let mut prom_bad_sha = promote_body.clone();
    prom_bad_sha["intent_id"] = json!("prm-bad-sha");
    prom_bad_sha["payload_sha256"] = json!("0".repeat(64));
    let obs = send_case(
        &client,
        &mock.base_url,
        &CaseSpec {
            name: "mock_promote_reject_payload_digest_mismatch",
            method: Method::POST,
            path: "/v1/host/memory/promote_scope",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(prom_bad_sha.to_string()),
            expected_status: 400,
            expected_error_code: Some("payload_digest_mismatch"),
            response_schema: None,
        },
    )
    .await;
    assert_eq!(obs.status, 400);
    assert_eq!(obs.error_code.as_deref(), Some("payload_digest_mismatch"));

    let prom_get_missing = client
        .get(format!(
            "{}/v1/host/memory/promotion?bank_id={bank_id}&bank_epoch_id={bank_epoch_id}&intent_id=prm-missing",
            mock.base_url
        ))
        .bearer_auth(HOST_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(prom_get_missing.status().as_u16(), 404);
    let body: Value = prom_get_missing.json().await.unwrap();
    errors
        .validate_error("GET /v1/host/memory/promotion", 404, &body, &schemas)
        .unwrap();

    let prom_get_bad_query = client
        .get(format!(
            "{}/v1/host/memory/promotion?bank_id={bank_id}",
            mock.base_url
        ))
        .bearer_auth(HOST_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(prom_get_bad_query.status().as_u16(), 400);
    let body: Value = prom_get_bad_query.json().await.unwrap();
    assert_eq!(body["error"]["code"], "invalid_memory_promotion_payload");

    // POST /v1/host/trace rejects diagnosis (plan2:AM-57) and blank excerpt.
    let trace_diag = send_case(
        &client,
        &mock.base_url,
        &CaseSpec {
            name: "mock_host_trace_reject_diagnosis",
            method: Method::POST,
            path: "/v1/host/trace",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                json!({
                    "record": {"id": "strace-1"},
                    "trace": {"excerpt": "valid excerpt", "diagnosis": "forbidden"}
                })
                .to_string(),
            ),
            expected_status: 400,
            expected_error_code: Some("invalid_input"),
            response_schema: None,
        },
    )
    .await;
    assert_eq!(trace_diag.status, 400);
    assert_eq!(trace_diag.error_code.as_deref(), Some("invalid_input"));

    // Fault-injected delivery mismatch and promotion_disabled checks.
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
}
