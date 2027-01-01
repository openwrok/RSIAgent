//! Contract tests keeping the in-process mock server aligned with the checked-in
//! HTTP route schemas, error-code registry, and the real `rsia serve` binary
//! (plan2:D-64, plan2:D-78, plan2:D-107, plan2:AM-34, plan2:AM-57, plan2:MT-04, plan2:MT-19).

mod support;

use evo_core::capacity::{CapacityItem, MAX_PREPARE, MAX_RUNS, MAX_SKILLS};
use evo_core::{CandidateState, Proposal, fingerprint, now};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, Method};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use support::mock_serve::{
    MockConfig, MockIdentity, PrepareHold, RunningMock, check_binary_freshness,
    format_explicit_rsia_bin_notice, resolve_rsia_binary, resolve_rsia_binary_from,
    rsia_dependency_source_paths,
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
const MAX_INGEST_BODY_BYTES: usize = 2 * 1024 * 1024;
const CREATED_AT_WINDOW_SLACK_SECS: i64 = 5;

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
    UnixSeconds,
}

#[derive(Debug, Clone, Copy)]
struct TimeWindow {
    before_secs: i64,
    after_secs: i64,
}

impl TimeWindow {
    fn contains(self, ts: i64) -> bool {
        ts >= self
            .before_secs
            .saturating_sub(CREATED_AT_WINDOW_SLACK_SECS)
            && ts <= self.after_secs.saturating_add(CREATED_AT_WINDOW_SLACK_SECS)
    }
}

/// Per-server identifier alias table mapping server-minted run, snapshot,
/// feedback, candidate, and recomputed proposal digest strings onto stable
/// placeholders (`<run:1>`, `<snapshot:1>`, ...). Replacing known IDs on each
/// side before value comparison verifies every echoed and cross-referenced ID
/// relation strictly without exempting echoed fields in `DYNAMIC_FIELDS`.
#[derive(Debug, Default)]
struct IdAliasTable {
    raw_to_alias: BTreeMap<String, String>,
    counters: BTreeMap<&'static str, usize>,
}

impl IdAliasTable {
    fn register(&mut self, kind: &'static str, raw_id: &str) -> String {
        assert!(
            !raw_id.is_empty(),
            "cannot register empty {kind} identifier in IdAliasTable"
        );
        if let Some(existing) = self.raw_to_alias.get(raw_id) {
            return existing.clone();
        }
        let next = self.counters.entry(kind).or_insert(0);
        *next += 1;
        let alias = format!("<{kind}:{next}>");
        self.raw_to_alias.insert(raw_id.to_string(), alias.clone());
        alias
    }

    fn normalize(&self, value: &Value) -> Value {
        match value {
            Value::String(s) => match self.raw_to_alias.get(s) {
                Some(alias) => Value::String(alias.clone()),
                None => Value::String(s.clone()),
            },
            Value::Array(items) => Value::Array(items.iter().map(|v| self.normalize(v)).collect()),
            Value::Object(map) => {
                let mut out = serde_json::Map::with_capacity(map.len());
                for (k, v) in map {
                    out.insert(k.clone(), self.normalize(v));
                }
                Value::Object(out)
            }
            other => other.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct DynamicFieldRule {
    case_prefix: &'static str,
    json_path: &'static str,
    format: DynamicFormat,
    reason: &'static str,
}

/// Strictly bounded allowlist restricted to three categories only:
/// 1. `git_sha` (build-time commit hash vs deterministic mock zero SHA),
/// 2. newly minted IDs at their creation site only (never echoed/referenced IDs),
/// 3. wall-clock `created_at` timestamps checked as Unix seconds within the live
///    request window (`[before_secs - 5 ..= after_secs + 5]`).
///
/// Every echoed/referenced ID (`request.run_id`, `proposal.run_id`,
/// `proposal.parent_snapshot`, `evidence_refs`, `dependencies`, inspect `id`
/// and `snapshot_id`) and candidate `digest` are NOT exempted here: digests are
/// independently recomputed via `evo_core::fingerprint(&proposal)` on each side
/// and all IDs are aliased via `IdAliasTable` before strict value comparison.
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
        reason: "newly minted run identifier at creation site",
    },
    DynamicFieldRule {
        case_prefix: "prepare_allow_",
        json_path: "$.run.snapshot_id",
        format: DynamicFormat::Identifier,
        reason: "newly minted run snapshot identifier at creation site (relation to run.id verified separately)",
    },
    DynamicFieldRule {
        case_prefix: "prepare_allow_",
        json_path: "$.run.created_at",
        format: DynamicFormat::UnixSeconds,
        reason: "wall-clock run creation timestamp in unix seconds",
    },
    DynamicFieldRule {
        case_prefix: "prepare_replay_",
        json_path: "$.run.created_at",
        format: DynamicFormat::UnixSeconds,
        reason: "replayed run creation timestamp in unix seconds (exact match with original verified per side)",
    },
    DynamicFieldRule {
        case_prefix: "feedback_allow",
        json_path: "$.id",
        format: DynamicFormat::Identifier,
        reason: "newly minted feedback record identifier at creation site",
    },
    DynamicFieldRule {
        case_prefix: "propose_allow",
        json_path: "$.id",
        format: DynamicFormat::Identifier,
        reason: "newly minted candidate identifier at creation site",
    },
    DynamicFieldRule {
        case_prefix: "propose_allow",
        json_path: "$.created_at",
        format: DynamicFormat::UnixSeconds,
        reason: "wall-clock candidate creation timestamp in unix seconds",
    },
    DynamicFieldRule {
        case_prefix: "propose_replay",
        json_path: "$.created_at",
        format: DynamicFormat::UnixSeconds,
        reason: "replayed candidate creation timestamp in unix seconds (exact match with original verified per side)",
    },
    DynamicFieldRule {
        case_prefix: "inspect_allow_run_",
        json_path: "$.created_at",
        format: DynamicFormat::UnixSeconds,
        reason: "inspected run creation timestamp in unix seconds (exact match with original verified per side)",
    },
    DynamicFieldRule {
        case_prefix: "inspect_allow_candidate_",
        json_path: "$.created_at",
        format: DynamicFormat::UnixSeconds,
        reason: "inspected candidate creation timestamp in unix seconds (exact match with original verified per side)",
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

fn verify_run_snapshot_relation(body: &Value) -> Result<(), String> {
    let run_id = body["run"]["id"]
        .as_str()
        .ok_or_else(|| format!("missing run.id string in prepare response: {body}"))?;
    let snap_id = body["run"]["snapshot_id"]
        .as_str()
        .ok_or_else(|| format!("missing run.snapshot_id string in prepare response: {body}"))?;
    let expected = format!("run-snapshot-v3-{run_id}");
    if snap_id != expected {
        return Err(format!(
            "snapshot_id {snap_id:?} does not match expected run-derived {expected:?}"
        ));
    }
    Ok(())
}

fn verify_candidate_digest(body: &Value) -> Result<String, String> {
    let proposal: Proposal = serde_json::from_value(body["proposal"].clone())
        .map_err(|e| format!("invalid proposal object in candidate response: {e}"))?;
    let expected = fingerprint(&proposal).map_err(|e| format!("fingerprint failed: {e}"))?;
    let actual = body["digest"]
        .as_str()
        .ok_or_else(|| format!("missing digest string in candidate response: {body}"))?;
    if actual != expected {
        return Err(format!(
            "candidate digest {actual:?} does not match fingerprint(proposal) {expected:?}"
        ));
    }
    Ok(expected)
}

fn validate_dynamic_value(
    side: &str,
    path: &str,
    value: &Value,
    rule: &DynamicFieldRule,
    time_window: Option<TimeWindow>,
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
        DynamicFormat::UnixSeconds => {
            let Some(ts) = value.as_i64() else {
                return Err(format!(
                    "{side} {path}: expected integer unix-seconds timestamp (reason: {}), got {value}",
                    rule.reason
                ));
            };
            let Some(window) = time_window else {
                return Err(format!(
                    "{side} {path}: timestamp rule requires a live request TimeWindow"
                ));
            };
            if !window.contains(ts) {
                return Err(format!(
                    "{side} {path}: timestamp {ts} outside unix-seconds window [{}..={}]",
                    window
                        .before_secs
                        .saturating_sub(CREATED_AT_WINDOW_SLACK_SECS),
                    window
                        .after_secs
                        .saturating_add(CREATED_AT_WINDOW_SLACK_SECS),
                ));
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
    time_window: Option<TimeWindow>,
) -> Result<(), String> {
    if let Some(rule) = lookup_dynamic_rule(case_name, path) {
        validate_dynamic_value("mock", path, mock, rule, time_window)?;
        validate_dynamic_value("real", path, real, rule, time_window)?;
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
                compare_values_recursive(
                    case_name,
                    &format!("{path}[{idx}]"),
                    ma,
                    rb,
                    time_window,
                )?;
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
                compare_values_recursive(case_name, &format!("{path}.{k}"), mv, rv, time_window)?;
            }
            Ok(())
        }
        _ => Err(format!(
            "{path}: value or type mismatch mock={mock} real={real}"
        )),
    }
}

fn assert_values_match(
    case_name: &str,
    mock: &Value,
    real: &Value,
    time_window: Option<TimeWindow>,
) {
    compare_values_recursive(case_name, "$", mock, real, time_window).unwrap_or_else(|e| {
        panic!("[{case_name}] mock vs real value mismatch: {e}\nmock={mock}\nreal={real}")
    });
}

struct RealServe {
    base_url: String,
    child: tokio::process::Child,
    dir: tempfile::TempDir,
}

impl RealServe {
    async fn spawn(with_tokens: bool) -> Self {
        let dir = {
            let mut builder = tempfile::Builder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                builder.permissions(std::fs::Permissions::from_mode(0o700));
            }
            builder.tempdir().expect("create private temp dir")
        };
        Self::spawn_in_dir(dir, with_tokens).await
    }

    async fn spawn_in_dir(dir: tempfile::TempDir, with_tokens: bool) -> Self {
        let bin = resolve_rsia_binary();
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
            child,
            dir,
        }
    }

    async fn stop_into_dir(mut self) -> tempfile::TempDir {
        let _ = self.child.start_kill();
        let _ = self.child.wait().await;
        self.dir
    }
}

fn seed_real_runs(db_path: &std::path::Path, count: u64) {
    let script = r#"
import json, sqlite3, sys
db_path, namespace, actor, count = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
con = sqlite3.connect(db_path)
rows = []
for i in range(count):
    run_id = f"seed-cap-run-{i:05d}"
    body = json.dumps({
        "id": run_id,
        "owner": actor,
        "goal": "seeded capacity run",
        "snapshot_id": f"run-snapshot-v3-{run_id}",
        "improver_version": "unavailable",
        "capabilities": [],
        "status": "prepared",
        "source": "trusted_host_snapshot",
        "created_at": 1,
    }, separators=(",", ":"))
    rows.append((namespace, "artifact", run_id, actor, body, 1))
with con:
    con.executemany(
        "INSERT INTO objects(namespace, kind, id, owner, body, revision) VALUES(?, ?, ?, ?, ?, ?)",
        rows,
    )
con.close()
"#;
    let output = std::process::Command::new("python3")
        .args(["-B", "-c", script])
        .arg(db_path)
        .args([NAMESPACE, AGENT_ACTOR, &count.to_string()])
        .output()
        .expect("seed real rsia sqlite3 runs");
    assert!(
        output.status.success(),
        "seed_real_runs failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[derive(Debug)]
struct Observed {
    status: u16,
    content_type: Option<String>,
    body: Value,
    error_code: Option<String>,
}

#[derive(Debug)]
struct RawObserved {
    status: u16,
    content_type: Option<String>,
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
    let content_type = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let bytes = resp.bytes().await.unwrap().to_vec();
    RawObserved {
        status,
        content_type,
        bytes,
    }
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
        content_type: raw.content_type,
        body,
        error_code,
    }
}

struct ParityContext<'a> {
    mock_aliases: &'a IdAliasTable,
    real_aliases: &'a IdAliasTable,
    time_window: Option<TimeWindow>,
    schemas: &'a SchemaStore,
    errors: &'a ErrorCodeRegistry,
}

fn assert_case_matches_with_context(
    spec: &CaseSpec,
    mock: &Observed,
    real: &Observed,
    ctx: &ParityContext<'_>,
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
    if spec.expected_status == 200 {
        let mock_ct = mock.content_type.as_deref().unwrap_or("");
        let real_ct = real.content_type.as_deref().unwrap_or("");
        assert!(
            mock_ct.starts_with("application/json"),
            "[{}] mock 200 Content-Type must be application/json, got {mock_ct:?}",
            spec.name
        );
        assert!(
            real_ct.starts_with("application/json"),
            "[{}] real 200 Content-Type must be application/json, got {real_ct:?}",
            spec.name
        );
    }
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
    let mock_norm = ctx.mock_aliases.normalize(&mock.body);
    let real_norm = ctx.real_aliases.normalize(&real.body);
    assert_values_match(spec.name, &mock_norm, &real_norm, ctx.time_window);

    let route = format!("{} {}", spec.method.as_str(), spec.path);
    if spec.expected_status >= 400 {
        ctx.errors
            .validate_error(&route, mock.status, &mock.body, ctx.schemas)
            .unwrap_or_else(|e| panic!("[{}] mock error contract violation: {e}", spec.name));
        ctx.errors
            .validate_error(&route, real.status, &real.body, ctx.schemas)
            .unwrap_or_else(|e| panic!("[{}] real error contract violation: {e}", spec.name));
    } else if let Some(schema) = spec.response_schema {
        ctx.schemas
            .validate(schema, &mock.body)
            .unwrap_or_else(|e| panic!("[{}] mock schema {schema} violation: {e}", spec.name));
        ctx.schemas
            .validate(schema, &real.body)
            .unwrap_or_else(|e| panic!("[{}] real schema {schema} violation: {e}", spec.name));
    }
}

fn assert_case_matches(
    spec: &CaseSpec,
    mock: &Observed,
    real: &Observed,
    schemas: &SchemaStore,
    errors: &ErrorCodeRegistry,
) {
    let empty = IdAliasTable::default();
    let ctx = ParityContext {
        mock_aliases: &empty,
        real_aliases: &empty,
        time_window: None,
        schemas,
        errors,
    };
    assert_case_matches_with_context(spec, mock, real, &ctx);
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

fn padded_json(value: &Value, total_bytes: usize) -> String {
    let base = value.to_string();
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

fn padded_prepare_json(request_key: &str, total_bytes: usize) -> String {
    padded_json(
        &json!({
            "request_key": request_key,
            "goal": "exact boundary check",
            "capabilities": []
        }),
        total_bytes,
    )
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
fn rsia_freshness_source_list_covers_every_workspace_dependency_crate_and_embedded_files() {
    let root = repo_root();
    let covered: BTreeSet<PathBuf> = rsia_dependency_source_paths(&root)
        .into_iter()
        .map(|p| {
            p.canonicalize()
                .unwrap_or_else(|e| panic!("freshness source path {} missing: {e}", p.display()))
        })
        .collect();

    // Query workspace dependency graph offline via cargo metadata and walk every
    // normal + build local path dependency of the `rsia` package.
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let output = std::process::Command::new(&cargo)
        .args([
            "metadata",
            "--format-version",
            "1",
            "--no-deps",
            "--offline",
        ])
        .current_dir(&root)
        .output()
        .expect("run cargo metadata --no-deps --offline");
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let meta: Value = serde_json::from_slice(&output.stdout).expect("parse cargo metadata JSON");
    let packages = meta["packages"]
        .as_array()
        .expect("cargo metadata packages array");
    let by_name: BTreeMap<&str, &Value> = packages
        .iter()
        .map(|p| (p["name"].as_str().expect("package name"), p))
        .collect();

    let mut visited = BTreeSet::new();
    let mut stack = vec!["rsia"];
    while let Some(name) = stack.pop() {
        if !visited.insert(name) {
            continue;
        }
        let pkg = by_name
            .get(name)
            .unwrap_or_else(|| panic!("workspace package {name:?} missing from cargo metadata"));
        for dep in pkg["dependencies"]
            .as_array()
            .expect("package dependencies array")
        {
            let kind = dep["kind"].as_str();
            if matches!(kind, None | Some("build"))
                && dep.get("path").and_then(Value::as_str).is_some()
            {
                let dep_name = dep["name"].as_str().expect("dependency name");
                stack.push(dep_name);
            }
        }
    }
    assert!(
        visited.len() >= 8,
        "expected rsia plus workspace dependency crates, got {visited:?}"
    );

    for name in &visited {
        let manifest = PathBuf::from(by_name[name]["manifest_path"].as_str().unwrap());
        let pkg_dir = manifest.parent().expect("crate dir");
        for required in [pkg_dir.join("Cargo.toml"), pkg_dir.join("src")] {
            let canon = required.canonicalize().expect("canonicalize crate input");
            assert!(
                covered.contains(&canon),
                "rsia_dependency_source_paths missing workspace dependency input {} for crate {name}",
                required.display()
            );
        }
        for optional_dir in ["build.rs", "migrations", "builtin"] {
            let candidate = pkg_dir.join(optional_dir);
            if candidate.exists() {
                let canon = candidate
                    .canonicalize()
                    .expect("canonicalize optional input");
                assert!(
                    covered.contains(&canon),
                    "rsia_dependency_source_paths missing {} for crate {name}",
                    candidate.display()
                );
            }
        }
    }

    // Verify workspace-level and compile-time embedded non-source assets.
    for embedded in [
        "Cargo.toml",
        "Cargo.lock",
        "LICENSE",
        "crates/evo-engine/builtin",
        "examples/reference-host/src/curriculum_target.rs",
    ] {
        let abs = root.join(embedded);
        let canon = abs
            .canonicalize()
            .unwrap_or_else(|e| panic!("expected embedded asset {} to exist: {e}", abs.display()));
        assert!(
            covered.contains(&canon),
            "rsia_dependency_source_paths missing embedded build input {embedded}"
        );
    }
    assert!(
        root.join("crates/evo-engine/builtin/seed-catalog.v1.json")
            .is_file()
    );
    assert!(
        root.join("crates/evo-engine/builtin/improver-i0.v2.json")
            .is_file()
    );

    // Confirm check_binary_freshness fails whenever an embedded non-source asset
    // (LICENSE, builtin/*.json, or curriculum_target.rs) is newer than the binary.
    for rel in [
        "LICENSE",
        "crates/evo-engine/builtin/seed-catalog.v1.json",
        "examples/reference-host/src/curriculum_target.rs",
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        let bin = dir.path().join("rsia");
        std::fs::write(&bin, b"fake-bin").expect("write bin");
        let target = dir.path().join(rel);
        std::fs::create_dir_all(target.parent().unwrap()).expect("mkdir parent");
        std::fs::write(&target, b"updated embedded asset").expect("write asset");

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
            .open(&target)
            .unwrap()
            .set_modified(newer)
            .unwrap();

        let watched = if rel.contains("builtin") {
            dir.path().join("crates/evo-engine/builtin")
        } else {
            target.clone()
        };
        let err = check_binary_freshness(&bin, &[watched])
            .expect_err("newer embedded non-source file must mark binary stale");
        assert!(
            err.contains("cargo build -p rsia"),
            "stale embedded file error for {rel} must mention rebuild: {err}"
        );
    }
}

#[test]
fn value_level_comparator_catches_type_scalar_and_array_drift() {
    let window = TimeWindow {
        before_secs: 1_798_000_000,
        after_secs: 1_798_000_002,
    };

    // Exact match passes.
    compare_values_recursive(
        "healthz_allow",
        "$",
        &json!({"status": "ok"}),
        &json!({"status": "ok"}),
        None,
    )
    .expect("identical values pass");

    // Scalar value drift fails.
    assert!(
        compare_values_recursive(
            "healthz_allow",
            "$",
            &json!({"status": "degraded"}),
            &json!({"status": "ok"}),
            None,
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
            None,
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
            None,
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
            Some(window),
        )
        .is_err()
    );
    assert!(
        compare_values_recursive(
            "prepare_allow_v1",
            "$",
            &json!({"limitations": ["b", "a"]}),
            &json!({"limitations": ["a", "b"]}),
            Some(window),
        )
        .is_err()
    );

    // Dynamic field still rejects wrong type, malformed format, millisecond timestamp,
    // or stale hardcoded timestamp outside the live request window.
    assert!(
        compare_values_recursive(
            "v1_health_allow_agent",
            "$",
            &json!({"git_sha": "not-a-40-hex-sha"}),
            &json!({"git_sha": "unknown"}),
            None,
        )
        .is_err()
    );
    assert!(
        compare_values_recursive(
            "prepare_allow_v1",
            "$",
            &json!({"run": {"created_at": "1798000001"}}),
            &json!({"run": {"created_at": 1_798_000_001}}),
            Some(window),
        )
        .is_err()
    );
    assert!(
        compare_values_recursive(
            "prepare_allow_v1",
            "$",
            &json!({"run": {"created_at": 1_798_000_001_000i64}}),
            &json!({"run": {"created_at": 1_798_000_001i64}}),
            Some(window),
        )
        .is_err(),
        "millisecond created_at must be rejected"
    );
    assert!(
        compare_values_recursive(
            "prepare_allow_v1",
            "$",
            &json!({"run": {"created_at": 1_760_000_001i64}}),
            &json!({"run": {"created_at": 1_798_000_001i64}}),
            Some(window),
        )
        .is_err(),
        "stale hardcoded created_at outside live window must be rejected"
    );

    // Echoed and referenced IDs are NOT exempted in DYNAMIC_FIELDS; IdAliasTable catches
    // wrong/unaliased IDs and swapped IDs across runs.
    let mut mock_aliases = IdAliasTable::default();
    let mut real_aliases = IdAliasTable::default();
    mock_aliases.register("run", "run-mock-1");
    mock_aliases.register("run", "run-mock-2");
    real_aliases.register("run", "run-real-aaa");
    real_aliases.register("run", "run-real-bbb");

    let fb_wrong_mock = mock_aliases.normalize(&json!({"request": {"run_id": "wrong-run"}}));
    let fb_real = real_aliases.normalize(&json!({"request": {"run_id": "run-real-aaa"}}));
    assert!(
        compare_values_recursive("feedback_allow", "$", &fb_wrong_mock, &fb_real, None).is_err(),
        "feedback returning wrong run_id must fail comparison"
    );

    let inspect_swapped_mock = mock_aliases.normalize(&json!({"id": "run-mock-2"}));
    let inspect_real = real_aliases.normalize(&json!({"id": "run-real-aaa"}));
    assert!(
        compare_values_recursive(
            "inspect_allow_run_agent",
            "$",
            &inspect_swapped_mock,
            &inspect_real,
            Some(window),
        )
        .is_err(),
        "inspect returning a different run id must fail comparison"
    );

    // Snapshot relation check rejects unrelated snapshot_id.
    assert!(
        verify_run_snapshot_relation(&json!({
            "run": {"id": "run-mock-1", "snapshot_id": "unrelated-snapshot"}
        }))
        .is_err()
    );
    verify_run_snapshot_relation(&json!({
        "run": {"id": "run-mock-1", "snapshot_id": "run-snapshot-v3-run-mock-1"}
    }))
    .expect("matching run-snapshot-v3-<run_id> passes");

    // Candidate digest recomputation rejects all-zero digest.
    let bad_cand = json!({
        "digest": "0".repeat(64),
        "proposal": {
            "request_key": "p1",
            "run_id": "run-mock-1",
            "kind": "skill",
            "parent_snapshot": "run-snapshot-v3-run-mock-1",
            "hypothesis": "h",
            "applicability": "a",
            "counterexample": "c",
            "content": "body"
        }
    });
    assert!(
        verify_candidate_digest(&bad_cand).is_err(),
        "all-zero candidate digest must fail fingerprint recomputation"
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
    let expected_mounted: BTreeSet<(String, String)> = DUAL_RUN_ROUTES
        .iter()
        .chain(MOCK_ONLY_ROUTES.iter())
        .map(|(method, path)| ((*method).to_string(), (*path).to_string()))
        .collect();
    assert_eq!(
        mounted, expected_mounted,
        "mock_serve mounted routes must exactly equal DUAL_RUN_ROUTES U MOCK_ONLY_ROUTES"
    );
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
        CaseSpec {
            name: "prepare_reject_goal_too_long",
            method: Method::POST,
            path: "/v1/tools/prepare",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                json!({"request_key":"rk-long-goal","goal":"g".repeat(4097)}).to_string(),
            ),
            expected_status: 400,
            expected_error_code: Some("invalid_input"),
            response_schema: None,
        },
        CaseSpec {
            name: "prepare_reject_goal_nul",
            method: Method::POST,
            path: "/v1/tools/prepare",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(json!({"request_key":"rk-nul-goal","goal":"a\0b"}).to_string()),
            expected_status: 400,
            expected_error_code: Some("invalid_input"),
            response_schema: None,
        },
        CaseSpec {
            name: "prepare_reject_too_many_capabilities",
            method: Method::POST,
            path: "/v1/tools/prepare",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                json!({
                    "request_key": "rk-33-caps",
                    "goal": "check cap limit",
                    "capabilities": (0..33).map(|i| format!("cap_{i}")).collect::<Vec<_>>()
                })
                .to_string(),
            ),
            expected_status: 400,
            expected_error_code: Some("invalid_input"),
            response_schema: None,
        },
        CaseSpec {
            name: "prepare_reject_invalid_capability_identifier",
            method: Method::POST,
            path: "/v1/tools/prepare",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                json!({
                    "request_key": "rk-inv-cap",
                    "goal": "check cap id",
                    "capabilities": ["bad cap!"]
                })
                .to_string(),
            ),
            expected_status: 400,
            expected_error_code: Some("invalid_input"),
            response_schema: None,
        },
        CaseSpec {
            name: "prepare_reject_duplicate_capability",
            method: Method::POST,
            path: "/v1/tools/prepare",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                json!({
                    "request_key": "rk-dup-cap",
                    "goal": "check dup cap",
                    "capabilities": ["fs_read", "fs_read"]
                })
                .to_string(),
            ),
            expected_status: 409,
            expected_error_code: Some("conflict"),
            response_schema: None,
        },
        CaseSpec {
            name: "prepare_reject_disallowed_capability",
            method: Method::POST,
            path: "/v1/tools/prepare",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                json!({
                    "request_key": "rk-disallowed-cap",
                    "goal": "check host cap allowlist",
                    "capabilities": ["nope_cap"]
                })
                .to_string(),
            ),
            expected_status: 403,
            expected_error_code: Some("forbidden"),
            response_schema: None,
        },
    ];

    for spec in &phase1 {
        let mock_obs = send_case(&client, &mock.base_url, spec).await;
        let real_obs = send_case(&client, &real.base_url, spec).await;
        assert_case_matches(spec, &mock_obs, &real_obs, &schemas, &errors);
    }

    // Phase 2: Stateful v1 four-tool workflow run identically against mock and real serve.
    let mut mock_aliases = IdAliasTable::default();
    let mut real_aliases = IdAliasTable::default();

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
    let prep1_before = now().expect("unix clock before prepare 1");
    let mock_prep = send_case(&client, &mock.base_url, &prepare_allow).await;
    let real_prep = send_case(&client, &real.base_url, &prepare_allow).await;
    let prep1_window = TimeWindow {
        before_secs: prep1_before,
        after_secs: now().expect("unix clock after prepare 1"),
    };
    verify_run_snapshot_relation(&mock_prep.body)
        .unwrap_or_else(|e| panic!("[prepare_allow_v1] mock snapshot relation: {e}"));
    verify_run_snapshot_relation(&real_prep.body)
        .unwrap_or_else(|e| panic!("[prepare_allow_v1] real snapshot relation: {e}"));
    assert_case_matches_with_context(
        &prepare_allow,
        &mock_prep,
        &real_prep,
        &ParityContext {
            mock_aliases: &mock_aliases,
            real_aliases: &real_aliases,
            time_window: Some(prep1_window),
            schemas: &schemas,
            errors: &errors,
        },
    );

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
    let mock_run1_created_at = mock_prep.body["run"]["created_at"].as_i64().unwrap();
    let real_run1_created_at = real_prep.body["run"]["created_at"].as_i64().unwrap();
    mock_aliases.register("run", &mock_run_id);
    mock_aliases.register("snapshot", &mock_snap_id);
    real_aliases.register("run", &real_run_id);
    real_aliases.register("snapshot", &real_snap_id);

    // Replay same key & payload: non-`_allow_` name has ZERO ID exemptions in
    // DYNAMIC_FIELDS, so IdAliasTable verifies exact same run/snapshot IDs.
    let prepare_replay = CaseSpec {
        name: "prepare_replay_v1",
        ..prepare_allow.clone()
    };
    let mock_prep_replay = send_case(&client, &mock.base_url, &prepare_replay).await;
    let real_prep_replay = send_case(&client, &real.base_url, &prepare_replay).await;
    assert_case_matches_with_context(
        &prepare_replay,
        &mock_prep_replay,
        &real_prep_replay,
        &ParityContext {
            mock_aliases: &mock_aliases,
            real_aliases: &real_aliases,
            time_window: Some(prep1_window),
            schemas: &schemas,
            errors: &errors,
        },
    );
    assert_eq!(
        mock_prep_replay.body["run"]["created_at"].as_i64(),
        Some(mock_run1_created_at)
    );
    assert_eq!(
        real_prep_replay.body["run"]["created_at"].as_i64(),
        Some(real_run1_created_at)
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

    // Second run with empty capabilities so cross-run evidence and undeclared
    // required_capabilities rejections can be dual-run against real rsia serve.
    let prepare_run2 = CaseSpec {
        name: "prepare_allow_v1_no_caps",
        method: Method::POST,
        path: "/v1/tools/prepare",
        token: Some(AGENT_TOKEN),
        extra_headers: &[],
        raw_body: Some(
            json!({
                "request_key": "rk-dual-2",
                "goal": "run without capabilities",
                "capabilities": []
            })
            .to_string(),
        ),
        expected_status: 200,
        expected_error_code: None,
        response_schema: None,
    };
    let prep2_before = now().expect("unix clock before prepare 2");
    let mock_prep2 = send_case(&client, &mock.base_url, &prepare_run2).await;
    let real_prep2 = send_case(&client, &real.base_url, &prepare_run2).await;
    let prep2_window = TimeWindow {
        before_secs: prep2_before,
        after_secs: now().expect("unix clock after prepare 2"),
    };
    verify_run_snapshot_relation(&mock_prep2.body)
        .unwrap_or_else(|e| panic!("[prepare_allow_v1_no_caps] mock snapshot relation: {e}"));
    verify_run_snapshot_relation(&real_prep2.body)
        .unwrap_or_else(|e| panic!("[prepare_allow_v1_no_caps] real snapshot relation: {e}"));
    assert_case_matches_with_context(
        &prepare_run2,
        &mock_prep2,
        &real_prep2,
        &ParityContext {
            mock_aliases: &mock_aliases,
            real_aliases: &real_aliases,
            time_window: Some(prep2_window),
            schemas: &schemas,
            errors: &errors,
        },
    );
    let mock_run2_id = mock_prep2.body["run"]["id"].as_str().unwrap().to_string();
    let real_run2_id = real_prep2.body["run"]["id"].as_str().unwrap().to_string();
    let mock_snap2_id = mock_prep2.body["run"]["snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();
    let real_snap2_id = real_prep2.body["run"]["snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();
    mock_aliases.register("run", &mock_run2_id);
    mock_aliases.register("snapshot", &mock_snap2_id);
    real_aliases.register("run", &real_run2_id);
    real_aliases.register("snapshot", &real_snap2_id);

    // Feedback allow + replay + conflict + full reject parity on run 1 & run 2.
    let mk_feedback = |req_key: &str, run_id: &str| {
        json!({
            "request_key": req_key,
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
        raw_body: Some(mk_feedback("fb-dual-1", &mock_run_id)),
        expected_status: 200,
        expected_error_code: None,
        response_schema: None,
    };
    let fb_real_spec = fb_mock_spec.with_body(mk_feedback("fb-dual-1", &real_run_id));
    let mock_fb = send_case(&client, &mock.base_url, &fb_mock_spec).await;
    let real_fb = send_case(&client, &real.base_url, &fb_real_spec).await;
    assert_case_matches_with_context(
        &fb_mock_spec,
        &mock_fb,
        &real_fb,
        &ParityContext {
            mock_aliases: &mock_aliases,
            real_aliases: &real_aliases,
            time_window: None,
            schemas: &schemas,
            errors: &errors,
        },
    );
    let mock_fb_id = mock_fb.body["id"].as_str().unwrap().to_string();
    let real_fb_id = real_fb.body["id"].as_str().unwrap().to_string();
    mock_aliases.register("feedback", &mock_fb_id);
    real_aliases.register("feedback", &real_fb_id);

    // Feedback replay (non-`_allow_` name -> ZERO DYNAMIC_FIELDS exemptions).
    let fb_replay_mock_spec = CaseSpec {
        name: "feedback_replay",
        ..fb_mock_spec.clone()
    };
    let fb_replay_real_spec = CaseSpec {
        name: "feedback_replay",
        ..fb_real_spec.clone()
    };
    let mock_fb_replay = send_case(&client, &mock.base_url, &fb_replay_mock_spec).await;
    let real_fb_replay = send_case(&client, &real.base_url, &fb_replay_real_spec).await;
    assert_case_matches_with_context(
        &fb_replay_mock_spec,
        &mock_fb_replay,
        &real_fb_replay,
        &ParityContext {
            mock_aliases: &mock_aliases,
            real_aliases: &real_aliases,
            time_window: None,
            schemas: &schemas,
            errors: &errors,
        },
    );

    // Feedback on run 2 (used later to test cross-run evidence_refs conflict).
    let fb2_mock_spec = CaseSpec {
        name: "feedback_allow_run2",
        method: Method::POST,
        path: "/v1/tools/feedback",
        token: Some(AGENT_TOKEN),
        extra_headers: &[],
        raw_body: Some(mk_feedback("fb-dual-2", &mock_run2_id)),
        expected_status: 200,
        expected_error_code: None,
        response_schema: None,
    };
    let fb2_real_spec = fb2_mock_spec.with_body(mk_feedback("fb-dual-2", &real_run2_id));
    let mock_fb2 = send_case(&client, &mock.base_url, &fb2_mock_spec).await;
    let real_fb2 = send_case(&client, &real.base_url, &fb2_real_spec).await;
    assert_case_matches_with_context(
        &fb2_mock_spec,
        &mock_fb2,
        &real_fb2,
        &ParityContext {
            mock_aliases: &mock_aliases,
            real_aliases: &real_aliases,
            time_window: None,
            schemas: &schemas,
            errors: &errors,
        },
    );
    let mock_fb2_id = mock_fb2.body["id"].as_str().unwrap().to_string();
    let real_fb2_id = real_fb2.body["id"].as_str().unwrap().to_string();
    mock_aliases.register("feedback", &mock_fb2_id);
    real_aliases.register("feedback", &real_fb2_id);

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
            name: "feedback_reject_duplicate_json_key",
            method: Method::POST,
            path: "/v1/tools/feedback",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                r#"{"request_key":"fb-dup","run_id":"run-x","outcome":"success","details":"a","details":"b"}"#
                    .into(),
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
        CaseSpec {
            name: "feedback_reject_invalid_request_key",
            method: Method::POST,
            path: "/v1/tools/feedback",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                json!({
                    "request_key": "bad key!",
                    "run_id": "run-x",
                    "outcome": "success",
                    "details": "ok"
                })
                .to_string(),
            ),
            expected_status: 400,
            expected_error_code: Some("invalid_input"),
            response_schema: None,
        },
        CaseSpec {
            name: "feedback_reject_invalid_run_id",
            method: Method::POST,
            path: "/v1/tools/feedback",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                json!({
                    "request_key": "fb-bad-run-id",
                    "run_id": "bad run!",
                    "outcome": "success",
                    "details": "ok"
                })
                .to_string(),
            ),
            expected_status: 400,
            expected_error_code: Some("invalid_input"),
            response_schema: None,
        },
        CaseSpec {
            name: "feedback_reject_blank_details",
            method: Method::POST,
            path: "/v1/tools/feedback",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                json!({
                    "request_key": "fb-blank-det",
                    "run_id": "run-x",
                    "outcome": "success",
                    "details": "   "
                })
                .to_string(),
            ),
            expected_status: 400,
            expected_error_code: Some("invalid_input"),
            response_schema: None,
        },
        CaseSpec {
            name: "feedback_reject_details_too_long",
            method: Method::POST,
            path: "/v1/tools/feedback",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                json!({
                    "request_key": "fb-long-det",
                    "run_id": "run-x",
                    "outcome": "success",
                    "details": "d".repeat(8193)
                })
                .to_string(),
            ),
            expected_status: 400,
            expected_error_code: Some("invalid_input"),
            response_schema: None,
        },
        CaseSpec {
            name: "feedback_reject_details_nul",
            method: Method::POST,
            path: "/v1/tools/feedback",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                json!({
                    "request_key": "fb-nul-det",
                    "run_id": "run-x",
                    "outcome": "success",
                    "details": "a\0b"
                })
                .to_string(),
            ),
            expected_status: 400,
            expected_error_code: Some("invalid_input"),
            response_schema: None,
        },
    ];
    for spec in &feedback_rejects {
        let m = send_case(&client, &mock.base_url, spec).await;
        let r = send_case(&client, &real.base_url, spec).await;
        assert_case_matches(spec, &m, &r, &schemas, &errors);
    }

    // Propose allow + replay + evidence/dep allow + conflict + full reject parity.
    let mk_propose_full = |req_key: &str,
                           run_id: &str,
                           snap_id: &str,
                           evidence_refs: Vec<&str>,
                           required_caps: Vec<&str>,
                           deps: Vec<&str>| {
        json!({
            "request_key": req_key,
            "run_id": run_id,
            "kind": "skill",
            "parent_snapshot": snap_id,
            "hypothesis": "Validate parser boundaries before indexing.",
            "applicability": "When handling untrusted structured inputs.",
            "counterexample": "Do not apply when raw bytes must be preserved verbatim.",
            "content": "Check bounds before slicing and return explicit errors.",
            "evidence_refs": evidence_refs,
            "required_capabilities": required_caps,
            "dependencies": deps
        })
        .to_string()
    };
    let prop_mock_spec = CaseSpec {
        name: "propose_allow",
        method: Method::POST,
        path: "/v1/tools/propose",
        token: Some(AGENT_TOKEN),
        extra_headers: &[],
        raw_body: Some(mk_propose_full(
            "prop-dual-1",
            &mock_run_id,
            &mock_snap_id,
            vec![],
            vec!["fs_read"],
            vec![],
        )),
        expected_status: 200,
        expected_error_code: None,
        response_schema: None,
    };
    let prop_real_spec = prop_mock_spec.with_body(mk_propose_full(
        "prop-dual-1",
        &real_run_id,
        &real_snap_id,
        vec![],
        vec!["fs_read"],
        vec![],
    ));
    let prop1_before = now().expect("unix clock before propose 1");
    let mock_prop = send_case(&client, &mock.base_url, &prop_mock_spec).await;
    let real_prop = send_case(&client, &real.base_url, &prop_real_spec).await;
    let prop1_window = TimeWindow {
        before_secs: prop1_before,
        after_secs: now().expect("unix clock after propose 1"),
    };
    let mock_cand_digest = verify_candidate_digest(&mock_prop.body)
        .unwrap_or_else(|e| panic!("[propose_allow] mock digest: {e}"));
    let real_cand_digest = verify_candidate_digest(&real_prop.body)
        .unwrap_or_else(|e| panic!("[propose_allow] real digest: {e}"));
    mock_aliases.register("digest", &mock_cand_digest);
    real_aliases.register("digest", &real_cand_digest);
    assert_case_matches_with_context(
        &prop_mock_spec,
        &mock_prop,
        &real_prop,
        &ParityContext {
            mock_aliases: &mock_aliases,
            real_aliases: &real_aliases,
            time_window: Some(prop1_window),
            schemas: &schemas,
            errors: &errors,
        },
    );
    let mock_cand_id = mock_prop.body["id"].as_str().unwrap().to_string();
    let real_cand_id = real_prop.body["id"].as_str().unwrap().to_string();
    let mock_cand1_created_at = mock_prop.body["created_at"].as_i64().unwrap();
    let real_cand1_created_at = real_prop.body["created_at"].as_i64().unwrap();
    mock_aliases.register("candidate", &mock_cand_id);
    real_aliases.register("candidate", &real_cand_id);

    // Propose replay (non-`_allow_` name -> ZERO ID exemptions; recomputes digest).
    let prop_replay_mock = CaseSpec {
        name: "propose_replay",
        ..prop_mock_spec.clone()
    };
    let prop_replay_real = CaseSpec {
        name: "propose_replay",
        ..prop_real_spec.clone()
    };
    let mock_prop_replay = send_case(&client, &mock.base_url, &prop_replay_mock).await;
    let real_prop_replay = send_case(&client, &real.base_url, &prop_replay_real).await;
    verify_candidate_digest(&mock_prop_replay.body)
        .unwrap_or_else(|e| panic!("[propose_replay] mock digest: {e}"));
    verify_candidate_digest(&real_prop_replay.body)
        .unwrap_or_else(|e| panic!("[propose_replay] real digest: {e}"));
    assert_case_matches_with_context(
        &prop_replay_mock,
        &mock_prop_replay,
        &real_prop_replay,
        &ParityContext {
            mock_aliases: &mock_aliases,
            real_aliases: &real_aliases,
            time_window: Some(prop1_window),
            schemas: &schemas,
            errors: &errors,
        },
    );
    assert_eq!(
        mock_prop_replay.body["created_at"].as_i64(),
        Some(mock_cand1_created_at)
    );
    assert_eq!(
        real_prop_replay.body["created_at"].as_i64(),
        Some(real_cand1_created_at)
    );

    // Second proposal referencing run 1's feedback and candidate 1 as dependency.
    let prop2_mock_spec = CaseSpec {
        name: "propose_allow_with_evidence_and_dep",
        method: Method::POST,
        path: "/v1/tools/propose",
        token: Some(AGENT_TOKEN),
        extra_headers: &[],
        raw_body: Some(mk_propose_full(
            "prop-dual-2",
            &mock_run_id,
            &mock_snap_id,
            vec![&mock_fb_id],
            vec!["fs_read"],
            vec![&mock_cand_id],
        )),
        expected_status: 200,
        expected_error_code: None,
        response_schema: None,
    };
    let prop2_real_spec = prop2_mock_spec.with_body(mk_propose_full(
        "prop-dual-2",
        &real_run_id,
        &real_snap_id,
        vec![&real_fb_id],
        vec!["fs_read"],
        vec![&real_cand_id],
    ));
    let prop2_before = now().expect("unix clock before propose 2");
    let mock_prop2 = send_case(&client, &mock.base_url, &prop2_mock_spec).await;
    let real_prop2 = send_case(&client, &real.base_url, &prop2_real_spec).await;
    let prop2_window = TimeWindow {
        before_secs: prop2_before,
        after_secs: now().expect("unix clock after propose 2"),
    };
    let mock_cand2_digest = verify_candidate_digest(&mock_prop2.body)
        .unwrap_or_else(|e| panic!("[propose_allow_with_evidence_and_dep] mock digest: {e}"));
    let real_cand2_digest = verify_candidate_digest(&real_prop2.body)
        .unwrap_or_else(|e| panic!("[propose_allow_with_evidence_and_dep] real digest: {e}"));
    mock_aliases.register("digest", &mock_cand2_digest);
    real_aliases.register("digest", &real_cand2_digest);
    assert_case_matches_with_context(
        &prop2_mock_spec,
        &mock_prop2,
        &real_prop2,
        &ParityContext {
            mock_aliases: &mock_aliases,
            real_aliases: &real_aliases,
            time_window: Some(prop2_window),
            schemas: &schemas,
            errors: &errors,
        },
    );
    let mock_cand2_id = mock_prop2.body["id"].as_str().unwrap().to_string();
    let real_cand2_id = real_prop2.body["id"].as_str().unwrap().to_string();
    let mock_cand2_created_at = mock_prop2.body["created_at"].as_i64().unwrap();
    let real_cand2_created_at = real_prop2.body["created_at"].as_i64().unwrap();
    mock_aliases.register("candidate", &mock_cand2_id);
    real_aliases.register("candidate", &real_cand2_id);

    // Stateful propose conflict and service.rs error-branch parity cases.
    let prop_stateful_rejects: Vec<(CaseSpec, CaseSpec)> = vec![
        (
            CaseSpec {
                name: "propose_reject_same_key_different_payload",
                method: Method::POST,
                path: "/v1/tools/propose",
                token: Some(AGENT_TOKEN),
                extra_headers: &[],
                raw_body: Some(
                    json!({
                        "request_key": "prop-dual-1",
                        "run_id": mock_run_id,
                        "kind": "skill",
                        "parent_snapshot": mock_snap_id,
                        "hypothesis": "Mutated hypothesis text.",
                        "applicability": "When handling untrusted structured inputs.",
                        "counterexample": "Do not apply when raw bytes must be preserved verbatim.",
                        "content": "Check bounds before slicing and return explicit errors."
                    })
                    .to_string(),
                ),
                expected_status: 409,
                expected_error_code: Some("conflict"),
                response_schema: None,
            },
            CaseSpec {
                name: "propose_reject_same_key_different_payload",
                method: Method::POST,
                path: "/v1/tools/propose",
                token: Some(AGENT_TOKEN),
                extra_headers: &[],
                raw_body: Some(
                    json!({
                        "request_key": "prop-dual-1",
                        "run_id": real_run_id,
                        "kind": "skill",
                        "parent_snapshot": real_snap_id,
                        "hypothesis": "Mutated hypothesis text.",
                        "applicability": "When handling untrusted structured inputs.",
                        "counterexample": "Do not apply when raw bytes must be preserved verbatim.",
                        "content": "Check bounds before slicing and return explicit errors."
                    })
                    .to_string(),
                ),
                expected_status: 409,
                expected_error_code: Some("conflict"),
                response_schema: None,
            },
        ),
        (
            CaseSpec {
                name: "propose_reject_parent_snapshot_mismatch",
                method: Method::POST,
                path: "/v1/tools/propose",
                token: Some(AGENT_TOKEN),
                extra_headers: &[],
                raw_body: Some(mk_propose_full(
                    "prop-bad-snap",
                    &mock_run_id,
                    &mock_snap2_id,
                    vec![],
                    vec![],
                    vec![],
                )),
                expected_status: 409,
                expected_error_code: Some("conflict"),
                response_schema: None,
            },
            CaseSpec {
                name: "propose_reject_parent_snapshot_mismatch",
                method: Method::POST,
                path: "/v1/tools/propose",
                token: Some(AGENT_TOKEN),
                extra_headers: &[],
                raw_body: Some(mk_propose_full(
                    "prop-bad-snap",
                    &real_run_id,
                    &real_snap2_id,
                    vec![],
                    vec![],
                    vec![],
                )),
                expected_status: 409,
                expected_error_code: Some("conflict"),
                response_schema: None,
            },
        ),
        (
            CaseSpec {
                name: "propose_reject_undeclared_required_capability",
                method: Method::POST,
                path: "/v1/tools/propose",
                token: Some(AGENT_TOKEN),
                extra_headers: &[],
                raw_body: Some(mk_propose_full(
                    "prop-undeclared-cap",
                    &mock_run2_id,
                    &mock_snap2_id,
                    vec![],
                    vec!["fs_read"],
                    vec![],
                )),
                expected_status: 403,
                expected_error_code: Some("forbidden"),
                response_schema: None,
            },
            CaseSpec {
                name: "propose_reject_undeclared_required_capability",
                method: Method::POST,
                path: "/v1/tools/propose",
                token: Some(AGENT_TOKEN),
                extra_headers: &[],
                raw_body: Some(mk_propose_full(
                    "prop-undeclared-cap",
                    &real_run2_id,
                    &real_snap2_id,
                    vec![],
                    vec!["fs_read"],
                    vec![],
                )),
                expected_status: 403,
                expected_error_code: Some("forbidden"),
                response_schema: None,
            },
        ),
        (
            CaseSpec {
                name: "propose_reject_duplicate_required_capability",
                method: Method::POST,
                path: "/v1/tools/propose",
                token: Some(AGENT_TOKEN),
                extra_headers: &[],
                raw_body: Some(mk_propose_full(
                    "prop-dup-cap",
                    &mock_run_id,
                    &mock_snap_id,
                    vec![],
                    vec!["fs_read", "fs_read"],
                    vec![],
                )),
                expected_status: 409,
                expected_error_code: Some("conflict"),
                response_schema: None,
            },
            CaseSpec {
                name: "propose_reject_duplicate_required_capability",
                method: Method::POST,
                path: "/v1/tools/propose",
                token: Some(AGENT_TOKEN),
                extra_headers: &[],
                raw_body: Some(mk_propose_full(
                    "prop-dup-cap",
                    &real_run_id,
                    &real_snap_id,
                    vec![],
                    vec!["fs_read", "fs_read"],
                    vec![],
                )),
                expected_status: 409,
                expected_error_code: Some("conflict"),
                response_schema: None,
            },
        ),
        (
            CaseSpec {
                name: "propose_reject_duplicate_evidence_ref",
                method: Method::POST,
                path: "/v1/tools/propose",
                token: Some(AGENT_TOKEN),
                extra_headers: &[],
                raw_body: Some(mk_propose_full(
                    "prop-dup-ev",
                    &mock_run_id,
                    &mock_snap_id,
                    vec![&mock_fb_id, &mock_fb_id],
                    vec![],
                    vec![],
                )),
                expected_status: 409,
                expected_error_code: Some("conflict"),
                response_schema: None,
            },
            CaseSpec {
                name: "propose_reject_duplicate_evidence_ref",
                method: Method::POST,
                path: "/v1/tools/propose",
                token: Some(AGENT_TOKEN),
                extra_headers: &[],
                raw_body: Some(mk_propose_full(
                    "prop-dup-ev",
                    &real_run_id,
                    &real_snap_id,
                    vec![&real_fb_id, &real_fb_id],
                    vec![],
                    vec![],
                )),
                expected_status: 409,
                expected_error_code: Some("conflict"),
                response_schema: None,
            },
        ),
        (
            CaseSpec {
                name: "propose_reject_duplicate_dependency",
                method: Method::POST,
                path: "/v1/tools/propose",
                token: Some(AGENT_TOKEN),
                extra_headers: &[],
                raw_body: Some(mk_propose_full(
                    "prop-dup-dep",
                    &mock_run_id,
                    &mock_snap_id,
                    vec![],
                    vec![],
                    vec![&mock_cand_id, &mock_cand_id],
                )),
                expected_status: 409,
                expected_error_code: Some("conflict"),
                response_schema: None,
            },
            CaseSpec {
                name: "propose_reject_duplicate_dependency",
                method: Method::POST,
                path: "/v1/tools/propose",
                token: Some(AGENT_TOKEN),
                extra_headers: &[],
                raw_body: Some(mk_propose_full(
                    "prop-dup-dep",
                    &real_run_id,
                    &real_snap_id,
                    vec![],
                    vec![],
                    vec![&real_cand_id, &real_cand_id],
                )),
                expected_status: 409,
                expected_error_code: Some("conflict"),
                response_schema: None,
            },
        ),
        (
            CaseSpec {
                name: "propose_reject_missing_evidence_ref",
                method: Method::POST,
                path: "/v1/tools/propose",
                token: Some(AGENT_TOKEN),
                extra_headers: &[],
                raw_body: Some(mk_propose_full(
                    "prop-miss-ev",
                    &mock_run_id,
                    &mock_snap_id,
                    vec!["nope"],
                    vec![],
                    vec![],
                )),
                expected_status: 404,
                expected_error_code: Some("not_found"),
                response_schema: None,
            },
            CaseSpec {
                name: "propose_reject_missing_evidence_ref",
                method: Method::POST,
                path: "/v1/tools/propose",
                token: Some(AGENT_TOKEN),
                extra_headers: &[],
                raw_body: Some(mk_propose_full(
                    "prop-miss-ev",
                    &real_run_id,
                    &real_snap_id,
                    vec!["nope"],
                    vec![],
                    vec![],
                )),
                expected_status: 404,
                expected_error_code: Some("not_found"),
                response_schema: None,
            },
        ),
        (
            CaseSpec {
                name: "propose_reject_evidence_wrong_run",
                method: Method::POST,
                path: "/v1/tools/propose",
                token: Some(AGENT_TOKEN),
                extra_headers: &[],
                raw_body: Some(mk_propose_full(
                    "prop-wrong-run-ev",
                    &mock_run_id,
                    &mock_snap_id,
                    vec![&mock_fb2_id],
                    vec![],
                    vec![],
                )),
                expected_status: 409,
                expected_error_code: Some("conflict"),
                response_schema: None,
            },
            CaseSpec {
                name: "propose_reject_evidence_wrong_run",
                method: Method::POST,
                path: "/v1/tools/propose",
                token: Some(AGENT_TOKEN),
                extra_headers: &[],
                raw_body: Some(mk_propose_full(
                    "prop-wrong-run-ev",
                    &real_run_id,
                    &real_snap_id,
                    vec![&real_fb2_id],
                    vec![],
                    vec![],
                )),
                expected_status: 409,
                expected_error_code: Some("conflict"),
                response_schema: None,
            },
        ),
        (
            CaseSpec {
                name: "propose_reject_missing_dependency",
                method: Method::POST,
                path: "/v1/tools/propose",
                token: Some(AGENT_TOKEN),
                extra_headers: &[],
                raw_body: Some(mk_propose_full(
                    "prop-miss-dep",
                    &mock_run_id,
                    &mock_snap_id,
                    vec![],
                    vec![],
                    vec!["nope"],
                )),
                expected_status: 404,
                expected_error_code: Some("not_found"),
                response_schema: None,
            },
            CaseSpec {
                name: "propose_reject_missing_dependency",
                method: Method::POST,
                path: "/v1/tools/propose",
                token: Some(AGENT_TOKEN),
                extra_headers: &[],
                raw_body: Some(mk_propose_full(
                    "prop-miss-dep",
                    &real_run_id,
                    &real_snap_id,
                    vec![],
                    vec![],
                    vec!["nope"],
                )),
                expected_status: 404,
                expected_error_code: Some("not_found"),
                response_schema: None,
            },
        ),
    ];
    for (m_spec, r_spec) in &prop_stateful_rejects {
        let m = send_case(&client, &mock.base_url, m_spec).await;
        let r = send_case(&client, &real.base_url, r_spec).await;
        assert_case_matches(m_spec, &m, &r, &schemas, &errors);
    }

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
            name: "propose_reject_duplicate_json_key",
            method: Method::POST,
            path: "/v1/tools/propose",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                r#"{"request_key":"prop-dup-json","run_id":"run-x","kind":"skill","parent_snapshot":"snap-x","hypothesis":"a","hypothesis":"b","applicability":"a","counterexample":"c","content":"body"}"#
                    .into(),
            ),
            expected_status: 400,
            expected_error_code: Some("invalid_proposal_payload"),
            response_schema: None,
        },
        CaseSpec {
            name: "propose_reject_body_identity",
            method: Method::POST,
            path: "/v1/tools/propose",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                json!({
                    "request_key": "prop-id",
                    "run_id": "run-x",
                    "kind": "skill",
                    "parent_snapshot": "snap-x",
                    "hypothesis": "h",
                    "applicability": "a",
                    "counterexample": "c",
                    "content": "body",
                    "actor": "spoof"
                })
                .to_string(),
            ),
            expected_status: 403,
            expected_error_code: Some("body_identity_forbidden"),
            response_schema: None,
        },
        CaseSpec {
            name: "propose_reject_unknown_run",
            method: Method::POST,
            path: "/v1/tools/propose",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(mk_propose_full(
                "prop-miss",
                "run-missing",
                "snap-missing",
                vec![],
                vec![],
                vec![],
            )),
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
            raw_body: Some(mk_propose_full(
                "prop-role",
                "run-missing",
                "snap-missing",
                vec![],
                vec![],
                vec![],
            )),
            expected_status: 403,
            expected_error_code: Some("forbidden"),
            response_schema: None,
        },
        CaseSpec {
            name: "propose_reject_invalid_request_key",
            method: Method::POST,
            path: "/v1/tools/propose",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(mk_propose_full(
                "bad key!",
                "run-x",
                "snap-x",
                vec![],
                vec![],
                vec![],
            )),
            expected_status: 400,
            expected_error_code: Some("invalid_input"),
            response_schema: None,
        },
        CaseSpec {
            name: "propose_reject_invalid_run_id",
            method: Method::POST,
            path: "/v1/tools/propose",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(mk_propose_full(
                "prop-bad-run",
                "bad run!",
                "snap-x",
                vec![],
                vec![],
                vec![],
            )),
            expected_status: 400,
            expected_error_code: Some("invalid_input"),
            response_schema: None,
        },
        CaseSpec {
            name: "propose_reject_invalid_parent_snapshot",
            method: Method::POST,
            path: "/v1/tools/propose",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(mk_propose_full(
                "prop-bad-snap-id",
                "run-x",
                "bad snap!",
                vec![],
                vec![],
                vec![],
            )),
            expected_status: 400,
            expected_error_code: Some("invalid_input"),
            response_schema: None,
        },
        CaseSpec {
            name: "propose_reject_blank_hypothesis",
            method: Method::POST,
            path: "/v1/tools/propose",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                json!({
                    "request_key": "prop-blank-hyp",
                    "run_id": "run-x",
                    "kind": "skill",
                    "parent_snapshot": "snap-x",
                    "hypothesis": "   ",
                    "applicability": "a",
                    "counterexample": "c",
                    "content": "body"
                })
                .to_string(),
            ),
            expected_status: 400,
            expected_error_code: Some("invalid_input"),
            response_schema: None,
        },
        CaseSpec {
            name: "propose_reject_blank_applicability",
            method: Method::POST,
            path: "/v1/tools/propose",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                json!({
                    "request_key": "prop-blank-app",
                    "run_id": "run-x",
                    "kind": "skill",
                    "parent_snapshot": "snap-x",
                    "hypothesis": "h",
                    "applicability": "   ",
                    "counterexample": "c",
                    "content": "body"
                })
                .to_string(),
            ),
            expected_status: 400,
            expected_error_code: Some("invalid_input"),
            response_schema: None,
        },
        CaseSpec {
            name: "propose_reject_blank_counterexample",
            method: Method::POST,
            path: "/v1/tools/propose",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                json!({
                    "request_key": "prop-blank-ce",
                    "run_id": "run-x",
                    "kind": "skill",
                    "parent_snapshot": "snap-x",
                    "hypothesis": "h",
                    "applicability": "a",
                    "counterexample": "   ",
                    "content": "body"
                })
                .to_string(),
            ),
            expected_status: 400,
            expected_error_code: Some("invalid_input"),
            response_schema: None,
        },
        CaseSpec {
            name: "propose_reject_content_too_long",
            method: Method::POST,
            path: "/v1/tools/propose",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                json!({
                    "request_key": "prop-long-content",
                    "run_id": "run-x",
                    "kind": "skill",
                    "parent_snapshot": "snap-x",
                    "hypothesis": "h",
                    "applicability": "a",
                    "counterexample": "c",
                    "content": "c".repeat(16385)
                })
                .to_string(),
            ),
            expected_status: 400,
            expected_error_code: Some("invalid_input"),
            response_schema: None,
        },
        CaseSpec {
            name: "propose_reject_too_many_evidence_refs",
            method: Method::POST,
            path: "/v1/tools/propose",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                json!({
                    "request_key": "prop-33-ev",
                    "run_id": "run-x",
                    "kind": "skill",
                    "parent_snapshot": "snap-x",
                    "hypothesis": "h",
                    "applicability": "a",
                    "counterexample": "c",
                    "content": "body",
                    "evidence_refs": (0..33).map(|i| format!("ev_{i}")).collect::<Vec<_>>()
                })
                .to_string(),
            ),
            expected_status: 400,
            expected_error_code: Some("invalid_input"),
            response_schema: None,
        },
        CaseSpec {
            name: "propose_reject_invalid_evidence_ref_id",
            method: Method::POST,
            path: "/v1/tools/propose",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(mk_propose_full(
                "prop-inv-ev",
                "run-x",
                "snap-x",
                vec!["bad ref!"],
                vec![],
                vec![],
            )),
            expected_status: 400,
            expected_error_code: Some("invalid_input"),
            response_schema: None,
        },
        CaseSpec {
            name: "propose_reject_improver_invalid_strategy_json",
            method: Method::POST,
            path: "/v1/tools/propose",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                json!({
                    "request_key": "prop-bad-strat-json",
                    "run_id": "run-x",
                    "kind": "improver",
                    "parent_snapshot": "snap-x",
                    "hypothesis": "h",
                    "applicability": "a",
                    "counterexample": "c",
                    "content": "not valid strategy json"
                })
                .to_string(),
            ),
            expected_status: 400,
            expected_error_code: Some("invalid_input"),
            response_schema: None,
        },
        CaseSpec {
            name: "propose_reject_improver_unbounded_strategy",
            method: Method::POST,
            path: "/v1/tools/propose",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                json!({
                    "request_key": "prop-unbounded-strat",
                    "run_id": "run-x",
                    "kind": "improver",
                    "parent_snapshot": "snap-x",
                    "hypothesis": "h",
                    "applicability": "a",
                    "counterexample": "c",
                    "content": json!({
                        "schema_version": "evo.strategy.v1",
                        "instruction": "valid instruction",
                        "max_candidates": 5,
                        "max_rounds": 2,
                        "require_counterexample": true
                    }).to_string()
                })
                .to_string(),
            ),
            expected_status: 400,
            expected_error_code: Some("invalid_input"),
            response_schema: None,
        },
    ];
    for spec in &propose_rejects {
        let m = send_case(&client, &mock.base_url, spec).await;
        let r = send_case(&client, &real.base_url, spec).await;
        assert_case_matches(spec, &m, &r, &schemas, &errors);
    }

    // Inspect allow (run, feedback, candidate with refs/deps, host read, admin read) + rejects.
    for (name, kind, mock_id, real_id, token, time_window, expected_created_at) in [
        (
            "inspect_allow_run_agent",
            "run",
            &mock_run_id,
            &real_run_id,
            AGENT_TOKEN,
            Some(prep1_window),
            Some((mock_run1_created_at, real_run1_created_at)),
        ),
        (
            "inspect_allow_feedback_agent",
            "feedback",
            &mock_fb_id,
            &real_fb_id,
            AGENT_TOKEN,
            None,
            None,
        ),
        (
            "inspect_allow_candidate_agent",
            "candidate",
            &mock_cand2_id,
            &real_cand2_id,
            AGENT_TOKEN,
            Some(prop2_window),
            Some((mock_cand2_created_at, real_cand2_created_at)),
        ),
        (
            "inspect_allow_run_host",
            "run",
            &mock_run_id,
            &real_run_id,
            HOST_TOKEN,
            Some(prep1_window),
            Some((mock_run1_created_at, real_run1_created_at)),
        ),
        (
            "inspect_allow_run_admin",
            "run",
            &mock_run_id,
            &real_run_id,
            ADMIN_TOKEN,
            Some(prep1_window),
            Some((mock_run1_created_at, real_run1_created_at)),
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
        if kind == "candidate" {
            verify_candidate_digest(&m.body)
                .unwrap_or_else(|e| panic!("[{name}] mock digest: {e}"));
            verify_candidate_digest(&r.body)
                .unwrap_or_else(|e| panic!("[{name}] real digest: {e}"));
        }
        assert_case_matches_with_context(
            &m_spec,
            &m,
            &r,
            &ParityContext {
                mock_aliases: &mock_aliases,
                real_aliases: &real_aliases,
                time_window,
                schemas: &schemas,
                errors: &errors,
            },
        );
        if let Some((mock_ts, real_ts)) = expected_created_at {
            assert_eq!(m.body["created_at"].as_i64(), Some(mock_ts));
            assert_eq!(r.body["created_at"].as_i64(), Some(real_ts));
        }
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
            name: "inspect_reject_not_found_run_host",
            method: Method::POST,
            path: "/v1/tools/inspect",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(json!({"kind": "run", "id": "run-does-not-exist"}).to_string()),
            expected_status: 404,
            expected_error_code: Some("not_found"),
            response_schema: None,
        },
        CaseSpec {
            name: "inspect_reject_not_found_feedback",
            method: Method::POST,
            path: "/v1/tools/inspect",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(json!({"kind": "feedback", "id": "fb-does-not-exist"}).to_string()),
            expected_status: 404,
            expected_error_code: Some("not_found"),
            response_schema: None,
        },
        CaseSpec {
            name: "inspect_reject_not_found_candidate",
            method: Method::POST,
            path: "/v1/tools/inspect",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(json!({"kind": "candidate", "id": "cand-does-not-exist"}).to_string()),
            expected_status: 404,
            expected_error_code: Some("not_found"),
            response_schema: None,
        },
        CaseSpec {
            name: "inspect_reject_not_found_job",
            method: Method::POST,
            path: "/v1/tools/inspect",
            token: Some(ADMIN_TOKEN),
            extra_headers: &[],
            raw_body: Some(json!({"kind": "job", "id": "job-does-not-exist"}).to_string()),
            expected_status: 404,
            expected_error_code: Some("not_found"),
            response_schema: None,
        },
        CaseSpec {
            name: "inspect_reject_not_found_release",
            method: Method::POST,
            path: "/v1/tools/inspect",
            token: Some(ADMIN_TOKEN),
            extra_headers: &[],
            raw_body: Some(json!({"kind": "release", "id": "rel-does-not-exist"}).to_string()),
            expected_status: 404,
            expected_error_code: Some("not_found"),
            response_schema: None,
        },
        CaseSpec {
            name: "inspect_reject_not_found_receipt",
            method: Method::POST,
            path: "/v1/tools/inspect",
            token: Some(ADMIN_TOKEN),
            extra_headers: &[],
            raw_body: Some(json!({"kind": "receipt", "id": "rcpt-does-not-exist"}).to_string()),
            expected_status: 404,
            expected_error_code: Some("not_found"),
            response_schema: None,
        },
        CaseSpec {
            name: "inspect_reject_not_found_improvement",
            method: Method::POST,
            path: "/v1/tools/inspect",
            token: Some(ADMIN_TOKEN),
            extra_headers: &[],
            raw_body: Some(json!({"kind": "improvement", "id": "imp-does-not-exist"}).to_string()),
            expected_status: 404,
            expected_error_code: Some("not_found"),
            response_schema: None,
        },
        CaseSpec {
            name: "inspect_reject_invalid_id",
            method: Method::POST,
            path: "/v1/tools/inspect",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(json!({"kind": "run", "id": "bad id!"}).to_string()),
            expected_status: 400,
            expected_error_code: Some("invalid_input"),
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
            name: "inspect_reject_duplicate_json_key",
            method: Method::POST,
            path: "/v1/tools/inspect",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(r#"{"kind":"run","id":"run-a","id":"run-b"}"#.into()),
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

    // After host_trace_allow (`trace-dual-1`), inspect {kind: "run", id: "trace-dual-1"}
    // returns the exact 10-field trusted_host view for Host and Admin (ZERO DYNAMIC_FIELDS)
    // and 404 not_found for Agent on BOTH mock and real rsia serve.
    for spec in [
        CaseSpec {
            name: "inspect_allow_host_trace_host",
            method: Method::POST,
            path: "/v1/tools/inspect",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(json!({"kind": "run", "id": "trace-dual-1"}).to_string()),
            expected_status: 200,
            expected_error_code: None,
            response_schema: None,
        },
        CaseSpec {
            name: "inspect_allow_host_trace_admin",
            method: Method::POST,
            path: "/v1/tools/inspect",
            token: Some(ADMIN_TOKEN),
            extra_headers: &[],
            raw_body: Some(json!({"kind": "run", "id": "trace-dual-1"}).to_string()),
            expected_status: 200,
            expected_error_code: None,
            response_schema: None,
        },
        CaseSpec {
            name: "inspect_reject_host_trace_agent",
            method: Method::POST,
            path: "/v1/tools/inspect",
            token: Some(AGENT_TOKEN),
            extra_headers: &[],
            raw_body: Some(json!({"kind": "run", "id": "trace-dual-1"}).to_string()),
            expected_status: 404,
            expected_error_code: Some("not_found"),
            response_schema: None,
        },
    ] {
        let m = send_case(&client, &mock.base_url, &spec).await;
        let r = send_case(&client, &real.base_url, &spec).await;
        assert_case_matches(&spec, &m, &r, &schemas, &errors);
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
    let exact_before = now().expect("unix clock before exact 64k prepare");
    let m_exact = send_case(&client, &mock.base_url, &exact_64k_spec).await;
    let r_exact = send_case(&client, &real.base_url, &exact_64k_spec).await;
    let exact_window = TimeWindow {
        before_secs: exact_before,
        after_secs: now().expect("unix clock after exact 64k prepare"),
    };
    verify_run_snapshot_relation(&m_exact.body).unwrap_or_else(|e| {
        panic!("[prepare_allow_exact_65536_bytes] mock snapshot relation: {e}")
    });
    verify_run_snapshot_relation(&r_exact.body).unwrap_or_else(|e| {
        panic!("[prepare_allow_exact_65536_bytes] real snapshot relation: {e}")
    });
    let empty_aliases = IdAliasTable::default();
    assert_case_matches_with_context(
        &exact_64k_spec,
        &m_exact,
        &r_exact,
        &ParityContext {
            mock_aliases: &empty_aliases,
            real_aliases: &empty_aliases,
            time_window: Some(exact_window),
            schemas: &schemas,
            errors: &errors,
        },
    );
    let m_exact_run_id = m_exact.body["run"]["id"].as_str().unwrap().to_string();
    let r_exact_run_id = r_exact.body["run"]["id"].as_str().unwrap().to_string();
    let m_exact_snap_id = m_exact.body["run"]["snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();
    let r_exact_snap_id = r_exact.body["run"]["snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. 65,537-byte body (1 byte over 64 KiB) across all four tool routes
    //    (prepare, feedback, propose, inspect):
    //    both mock and real return normative JSON 413 payload_too_large.
    let over_64k = padded_prepare_json("rk-over-64k", MAX_HTTP_BODY_BYTES + 1);
    let over_64k_tool_cases = [
        (
            "prepare_65537_bytes_mock",
            "/v1/tools/prepare",
            over_64k.clone(),
            over_64k.clone(),
        ),
        (
            "feedback_65537_bytes_mock",
            "/v1/tools/feedback",
            padded_json(
                &json!({
                    "request_key": "fb-over-64k",
                    "run_id": m_exact_run_id,
                    "outcome": "success",
                    "details": "boundary check"
                }),
                MAX_HTTP_BODY_BYTES + 1,
            ),
            padded_json(
                &json!({
                    "request_key": "fb-over-64k",
                    "run_id": r_exact_run_id,
                    "outcome": "success",
                    "details": "boundary check"
                }),
                MAX_HTTP_BODY_BYTES + 1,
            ),
        ),
        (
            "propose_65537_bytes_mock",
            "/v1/tools/propose",
            padded_json(
                &json!({
                    "request_key": "prop-over-64k",
                    "run_id": m_exact_run_id,
                    "kind": "skill",
                    "parent_snapshot": m_exact_snap_id,
                    "hypothesis": "h",
                    "applicability": "a",
                    "counterexample": "c",
                    "content": "body"
                }),
                MAX_HTTP_BODY_BYTES + 1,
            ),
            padded_json(
                &json!({
                    "request_key": "prop-over-64k",
                    "run_id": r_exact_run_id,
                    "kind": "skill",
                    "parent_snapshot": r_exact_snap_id,
                    "hypothesis": "h",
                    "applicability": "a",
                    "counterexample": "c",
                    "content": "body"
                }),
                MAX_HTTP_BODY_BYTES + 1,
            ),
        ),
        (
            "inspect_65537_bytes_mock",
            "/v1/tools/inspect",
            padded_json(
                &json!({"kind": "run", "id": m_exact_run_id}),
                MAX_HTTP_BODY_BYTES + 1,
            ),
            padded_json(
                &json!({"kind": "run", "id": r_exact_run_id}),
                MAX_HTTP_BODY_BYTES + 1,
            ),
        ),
    ];
    for (case_name, path, m_body, r_body) in over_64k_tool_cases {
        let m_over = send_case(
            &client,
            &mock.base_url,
            &CaseSpec {
                name: case_name,
                method: Method::POST,
                path,
                token: Some(AGENT_TOKEN),
                extra_headers: &[],
                raw_body: Some(m_body),
                expected_status: 413,
                expected_error_code: Some("payload_too_large"),
                response_schema: None,
            },
        )
        .await;
        assert_eq!(
            m_over.status, 413,
            "[{case_name}] mock body={}",
            m_over.body
        );
        assert_eq!(
            m_over.error_code.as_deref(),
            Some("payload_too_large"),
            "[{case_name}]"
        );
        errors
            .validate_error(
                &format!("POST {path}"),
                m_over.status,
                &m_over.body,
                &schemas,
            )
            .unwrap();

        let r_over = send_case(
            &client,
            &real.base_url,
            &CaseSpec {
                name: case_name,
                method: Method::POST,
                path,
                token: Some(AGENT_TOKEN),
                extra_headers: &[],
                raw_body: Some(r_body),
                expected_status: 413,
                expected_error_code: Some("payload_too_large"),
                response_schema: None,
            },
        )
        .await;
        assert_eq!(
            r_over.status, 413,
            "[{case_name}] real server must reject 65,537 B with 413; body={}",
            r_over.body
        );
        assert_eq!(
            r_over.error_code.as_deref(),
            Some("payload_too_large"),
            "[{case_name}] real server must return JSON payload_too_large; body={}",
            r_over.body
        );
        errors
            .validate_error(
                &format!("POST {path}"),
                r_over.status,
                &r_over.body,
                &schemas,
            )
            .unwrap();
    }

    // 3. 65,537-byte body to a nonexistent route:
    //    both mock and real return 404 (route check runs before body limit).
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
        r_unmounted_over.status, 404,
        "real server must return 404 before body limit on /v1/does-not-exist"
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
        r_diag.status, 400,
        "real server must reject diagnosis on /v1/host/trace ({})",
        r_diag.body
    );
    assert_eq!(r_diag.error_code.as_deref(), Some("invalid_input"));
    assert_eq!(r_diag.body, m_diag.body);

    // Blank excerpt matching record.body: exact parity 400 invalid_input.
    let trace_blank =
        make_trace_authority_json("trace-diff-blank", "fam-diff", b"   ", None, Value::Null, 1);
    let blank_spec = CaseSpec {
        name: "host_trace_blank_excerpt_parity",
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
        r_blank.status, 400,
        "real server must reject blank excerpt ({})",
        r_blank.body
    );
    assert_eq!(r_blank.error_code.as_deref(), Some("invalid_input"));
    assert_eq!(r_blank.body, m_blank.body);

    // Oversized excerpt (16,385 bytes, under 64 KiB total HTTP body):
    // both mock and real enforce 16 KiB excerpt limit before existing_validate -> 400 invalid_input.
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
        name: "host_trace_oversized_excerpt_parity",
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
        r_over_ex.status, 400,
        "real server must enforce 16 KiB excerpt limit before existing_validate ({})",
        r_over_ex.body
    );
    assert_eq!(r_over_ex.error_code.as_deref(), Some("invalid_input"));
    assert_eq!(r_over_ex.body, m_over_ex.body);

    // Capture-family echo tag in excerpt: exact parity 400 invalid_input.
    let trace_echo = make_trace_authority_json(
        "trace-diff-echo",
        "rsia-capture-sessions",
        b"contains <rsia_memory_context watermark=\"x\"> tag",
        None,
        Value::Null,
        1,
    );
    let echo_spec = CaseSpec {
        name: "host_trace_capture_echo_tag_parity",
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
        r_echo.status, 400,
        "real server must reject capture echo tags ({})",
        r_echo.body
    );
    assert_eq!(r_echo.error_code.as_deref(), Some("invalid_input"));
    assert_eq!(r_echo.body, m_echo.body);

    // NUL byte in excerpt: exact parity 400 invalid_input (plan2:AM-57).
    let trace_nul = make_trace_authority_json(
        "trace-diff-nul",
        "fam-diff",
        b"before\0after",
        None,
        Value::Null,
        1,
    );
    let nul_spec = CaseSpec {
        name: "host_trace_nul_excerpt_parity",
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
        r_nul.status, 400,
        "real server must reject NUL excerpt ({})",
        r_nul.body
    );
    assert_eq!(r_nul.error_code.as_deref(), Some("invalid_input"));
    assert_eq!(r_nul.body, m_nul.body);

    // >64 KiB body on POST /v1/host/trace: both mock and real return JSON 413 payload_too_large.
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
    let r_trace_over = send_case(
        &client,
        &real.base_url,
        &CaseSpec {
            name: "host_trace_65537_bytes_real",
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
    assert_eq!(r_trace_over.status, 413, "body={}", r_trace_over.body);
    assert_eq!(
        r_trace_over.error_code.as_deref(),
        Some("payload_too_large")
    );
    errors
        .validate_error(
            "POST /v1/host/trace",
            r_trace_over.status,
            &r_trace_over.body,
            &schemas,
        )
        .unwrap();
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

    // Agent B creates its own run, then tries to propose referencing Agent A's
    // feedback (evidence_refs) or Agent A's candidate (dependencies) -> 404 not_found.
    let prep_b = send_case(
        &client,
        &mock.base_url,
        &CaseSpec {
            name: "iso_prep_b",
            method: Method::POST,
            path: "/v1/tools/prepare",
            token: Some(AGENT_B_TOKEN),
            extra_headers: &[],
            raw_body: Some(json!({"request_key": "iso-rk-b1", "goal": "agent b run"}).to_string()),
            expected_status: 200,
            expected_error_code: None,
            response_schema: None,
        },
    )
    .await;
    assert_eq!(prep_b.status, 200);
    let run_b_id = prep_b.body["run"]["id"].as_str().unwrap().to_string();
    let snap_b_id = prep_b.body["run"]["snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();

    let prop_b_other_ev = send_case(
        &client,
        &mock.base_url,
        &CaseSpec {
            name: "iso_prop_b_other_agent_evidence_denied",
            method: Method::POST,
            path: "/v1/tools/propose",
            token: Some(AGENT_B_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                json!({
                    "request_key": "iso-prop-b-ev",
                    "run_id": run_b_id,
                    "kind": "skill",
                    "parent_snapshot": snap_b_id,
                    "hypothesis": "h",
                    "applicability": "a",
                    "counterexample": "c",
                    "content": "body",
                    "evidence_refs": [fb_id]
                })
                .to_string(),
            ),
            expected_status: 404,
            expected_error_code: Some("not_found"),
            response_schema: None,
        },
    )
    .await;
    assert_eq!(prop_b_other_ev.status, 404);
    assert_eq!(prop_b_other_ev.error_code.as_deref(), Some("not_found"));

    let prop_b_other_dep = send_case(
        &client,
        &mock.base_url,
        &CaseSpec {
            name: "iso_prop_b_other_agent_dep_denied",
            method: Method::POST,
            path: "/v1/tools/propose",
            token: Some(AGENT_B_TOKEN),
            extra_headers: &[],
            raw_body: Some(
                json!({
                    "request_key": "iso-prop-b-dep",
                    "run_id": run_b_id,
                    "kind": "skill",
                    "parent_snapshot": snap_b_id,
                    "hypothesis": "h",
                    "applicability": "a",
                    "counterexample": "c",
                    "content": "body",
                    "dependencies": [cand_id]
                })
                .to_string(),
            ),
            expected_status: 404,
            expected_error_code: Some("not_found"),
            response_schema: None,
        },
    )
    .await;
    assert_eq!(prop_b_other_dep.status, 404);
    assert_eq!(prop_b_other_dep.error_code.as_deref(), Some("not_found"));

    // Parent candidate transitioned to Rejected, Retired, or Revoked must fail
    // both as a dependency on a new proposal AND on idempotent replay (403 forbidden).
    for (idx, blocked_state) in [
        CandidateState::Rejected,
        CandidateState::Retired,
        CandidateState::Revoked,
    ]
    .into_iter()
    .enumerate()
    {
        mock.set_candidate_state(&cand_id, blocked_state);

        let dep_blocked = send_case(
            &client,
            &mock.base_url,
            &CaseSpec {
                name: "iso_prop_a_blocked_parent_dep",
                method: Method::POST,
                path: "/v1/tools/propose",
                token: Some(AGENT_TOKEN),
                extra_headers: &[],
                raw_body: Some(
                    json!({
                        "request_key": format!("iso-prop-dep-blocked-{idx}"),
                        "run_id": run_id,
                        "kind": "skill",
                        "parent_snapshot": snap_id,
                        "hypothesis": "h",
                        "applicability": "a",
                        "counterexample": "c",
                        "content": "body",
                        "dependencies": [cand_id]
                    })
                    .to_string(),
                ),
                expected_status: 403,
                expected_error_code: Some("forbidden"),
                response_schema: None,
            },
        )
        .await;
        assert_eq!(
            dep_blocked.status, 403,
            "dependency in state {blocked_state:?} must return 403: body={}",
            dep_blocked.body
        );
        assert_eq!(dep_blocked.error_code.as_deref(), Some("forbidden"));

        let replay_blocked = send_case(
            &client,
            &mock.base_url,
            &CaseSpec {
                name: "iso_prop_a_blocked_replay",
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
                expected_status: 403,
                expected_error_code: Some("forbidden"),
                response_schema: None,
            },
        )
        .await;
        assert_eq!(
            replay_blocked.status, 403,
            "replay of candidate in state {blocked_state:?} must return 403: body={}",
            replay_blocked.body
        );
        assert_eq!(replay_blocked.error_code.as_deref(), Some("forbidden"));
    }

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

    // Reserved scope prefixes (both `sess:` and `@session`), unsupported protocol version,
    // float 2.0, unknown bank, and epoch mismatch.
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
            "prepare_v2_reject_reserved_scope_at_session",
            json!({
                "protocol_version": 2,
                "request_key": "rk-v2-at-session",
                "goal": "reject @session in prepare scope_chain",
                "memory": {
                    "bank_id": bank_id,
                    "bank_epoch_id": bank_epoch_id,
                    "scope_chain": ["@session"]
                }
            }),
            400,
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

    // Ingest body limit is 2 MiB (not 64 KiB): 65,537 B valid payload succeeds,
    // while 2 MiB + 1 B (2,097,153 B) returns normative JSON 413 payload_too_large.
    let mut ing_over_64k_val = ingest_body.clone();
    ing_over_64k_val["ingest_id"] = json!("ing-over-64k");
    let ing_over_64k = send_case(
        &client,
        &mock.base_url,
        &CaseSpec {
            name: "mock_ingest_allow_over_64k",
            method: Method::POST,
            path: "/v1/host/memory/ingest_trace",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(padded_json(&ing_over_64k_val, MAX_HTTP_BODY_BYTES + 1)),
            expected_status: 200,
            expected_error_code: None,
            response_schema: Some("ingest-trace.response.schema.json"),
        },
    )
    .await;
    assert_eq!(ing_over_64k.status, 200, "body={}", ing_over_64k.body);
    schemas
        .validate("ingest-trace.response.schema.json", &ing_over_64k.body)
        .unwrap();

    let mut ing_over_2m_val = ingest_body.clone();
    ing_over_2m_val["ingest_id"] = json!("ing-over-2m");
    let ing_over_2m = send_case(
        &client,
        &mock.base_url,
        &CaseSpec {
            name: "mock_ingest_reject_over_2m",
            method: Method::POST,
            path: "/v1/host/memory/ingest_trace",
            token: Some(HOST_TOKEN),
            extra_headers: &[],
            raw_body: Some(padded_json(&ing_over_2m_val, MAX_INGEST_BODY_BYTES + 1)),
            expected_status: 413,
            expected_error_code: Some("payload_too_large"),
            response_schema: None,
        },
    )
    .await;
    assert_eq!(ing_over_2m.status, 413, "body={}", ing_over_2m.body);
    assert_eq!(ing_over_2m.error_code.as_deref(), Some("payload_too_large"));
    errors
        .validate_error(
            "POST /v1/host/memory/ingest_trace",
            ing_over_2m.status,
            &ing_over_2m.body,
            &schemas,
        )
        .unwrap();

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
    let mut snap_lease_zero = snap_body.clone();
    snap_lease_zero["freeze_request_id"] = json!("freeze-lease-0");
    snap_lease_zero["lease_secs"] = json!(0);
    let mut snap_lease_over = snap_body.clone();
    snap_lease_over["freeze_request_id"] = json!("freeze-lease-over");
    snap_lease_over["lease_secs"] = json!(86401);
    let mut snap_lease_float = snap_body.clone();
    snap_lease_float["freeze_request_id"] = json!("freeze-lease-float");
    snap_lease_float["lease_secs"] = json!(600.5);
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
        (
            "mock_snapshot_reject_lease_secs_zero",
            snap_lease_zero,
            400,
            "invalid_memory_snapshot_payload",
        ),
        (
            "mock_snapshot_reject_lease_secs_over_max",
            snap_lease_over,
            400,
            "invalid_memory_snapshot_payload",
        ),
        (
            "mock_snapshot_reject_lease_secs_float",
            snap_lease_float,
            400,
            "invalid_memory_snapshot_payload",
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
        errors
            .validate_error(
                "POST /v1/host/memory/snapshot",
                obs.status,
                &obs.body,
                &schemas,
            )
            .unwrap();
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

    // Object, string (multi-byte UTF-8 under maxLength), and array x-maxBytes
    // rejections, plus positive controls.
    let err = schemas
        .validate_inline(
            &json!({"type": "object", "x-maxBytes": 8}),
            &json!({"key": "value-longer-than-8"}),
        )
        .unwrap_err();
    assert!(err.contains("x-maxBytes"), "{err}");

    let str_max_bytes_schema = json!({"type": "string", "maxLength": 10, "x-maxBytes": 8});
    schemas
        .validate_inline(&str_max_bytes_schema, &json!("ab\u{00e9}\u{00e9}"))
        .expect("6-byte UTF-8 string passes x-maxBytes 8");
    let err = schemas
        .validate_inline(&str_max_bytes_schema, &json!("\u{00e9}".repeat(5)))
        .unwrap_err();
    assert!(err.contains("x-maxBytes"), "{err}");

    let arr_max_bytes_schema = json!({"type": "array", "x-maxBytes": 8});
    schemas
        .validate_inline(&arr_max_bytes_schema, &json!(["a"]))
        .expect("5-byte JCS array passes x-maxBytes 8");
    let err = schemas
        .validate_inline(&arr_max_bytes_schema, &json!(["abcd", "efgh"]))
        .unwrap_err();
    assert!(err.contains("x-maxBytes"), "{err}");

    // Explicit rejection cases for oneOf (0 matches and 2 matches), enum,
    // maxLength, minItems, maxItems, and uniqueItems.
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

    let min_items_schema = json!({"type": "array", "minItems": 2});
    schemas
        .validate_inline(&min_items_schema, &json!([1, 2]))
        .expect("array of length 2 passes minItems 2");
    let err = schemas
        .validate_inline(&min_items_schema, &json!([1]))
        .unwrap_err();
    assert!(err.contains("minItems"), "{err}");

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

#[tokio::test]
async fn feedback_and_prepare_can_share_same_request_key_on_both_servers() {
    let client = Client::builder().no_proxy().build().unwrap();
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
    let real = RealServe::spawn(true).await;
    let schemas = SchemaStore::load_default();
    let errors = ErrorCodeRegistry::load_default();

    let shared_key = "shared-prepare-feedback-key";
    let prep_spec = CaseSpec {
        name: "prepare_allow_shared_key",
        method: Method::POST,
        path: "/v1/tools/prepare",
        token: Some(AGENT_TOKEN),
        extra_headers: &[],
        raw_body: Some(
            json!({
                "request_key": shared_key,
                "goal": "shared key prepare",
                "capabilities": ["fs_read"]
            })
            .to_string(),
        ),
        expected_status: 200,
        expected_error_code: None,
        response_schema: None,
    };
    let before = now().unwrap();
    let mock_prep = send_case(&client, &mock.base_url, &prep_spec).await;
    let real_prep = send_case(&client, &real.base_url, &prep_spec).await;
    let after = now().unwrap();
    let mut mock_aliases = IdAliasTable::default();
    let mut real_aliases = IdAliasTable::default();
    assert_case_matches_with_context(
        &prep_spec,
        &mock_prep,
        &real_prep,
        &ParityContext {
            mock_aliases: &mock_aliases,
            real_aliases: &real_aliases,
            time_window: Some(TimeWindow {
                before_secs: before,
                after_secs: after,
            }),
            schemas: &schemas,
            errors: &errors,
        },
    );
    let mock_run_id = mock_prep.body["run"]["id"].as_str().unwrap().to_owned();
    let real_run_id = real_prep.body["run"]["id"].as_str().unwrap().to_owned();
    mock_aliases.register("run", &mock_run_id);
    real_aliases.register("run", &real_run_id);

    // Feedback reusing the EXACT SAME request_key used by prepare succeeds on both servers.
    let fb_base = CaseSpec {
        name: "feedback_allow_shared_key",
        method: Method::POST,
        path: "/v1/tools/feedback",
        token: Some(AGENT_TOKEN),
        extra_headers: &[],
        raw_body: None,
        expected_status: 200,
        expected_error_code: None,
        response_schema: None,
    };
    let fb_body = |run_id: &str| {
        json!({
            "request_key": shared_key,
            "run_id": run_id,
            "outcome": "success",
            "details": "feedback using same request_key as prepare"
        })
        .to_string()
    };
    let mock_fb = send_case(
        &client,
        &mock.base_url,
        &fb_base.with_body(fb_body(&mock_run_id)),
    )
    .await;
    let real_fb = send_case(
        &client,
        &real.base_url,
        &fb_base.with_body(fb_body(&real_run_id)),
    )
    .await;
    assert_case_matches_with_context(
        &fb_base,
        &mock_fb,
        &real_fb,
        &ParityContext {
            mock_aliases: &mock_aliases,
            real_aliases: &real_aliases,
            time_window: None,
            schemas: &schemas,
            errors: &errors,
        },
    );
}

#[tokio::test]
async fn capacity_bounds_runs_and_skills_match_real_serve() {
    assert_eq!(MAX_PREPARE, 5);
    assert_eq!(MAX_RUNS, 10_000);
    assert_eq!(MAX_SKILLS, 1_000);
    assert_eq!(CapacityItem::InflightPrepare.label(), "inflight_prepare");
    assert_eq!(CapacityItem::Run.label(), "runs");
    assert_eq!(CapacityItem::Skill.label(), "skills");

    let client = Client::builder().no_proxy().build().unwrap();
    let schemas = SchemaStore::load_default();
    let errors = ErrorCodeRegistry::load_default();

    // 1. Run capacity (MAX_RUNS = 10,000): pre-seed to MAX_RUNS - 1 (1 live
    //    prepare + 9,998 seeded runs), verify run 10,000 passes, replays at
    //    full pass, and run 10,001 -> 409 conflict with exact runs details
    //    (plan2:AM-50, plan2:A1-13).
    let mock_runs = RunningMock::spawn(MockConfig::single_identity_parity(
        NAMESPACE,
        AGENT_ACTOR,
        AGENT_TOKEN,
        HOST_TOKEN,
        ADMIN_TOKEN,
        EVALUATOR_ACTOR,
        EVALUATOR_TOKEN,
    ))
    .await;
    let real_init = RealServe::spawn(true).await;

    let first_body = json!({
        "request_key": "cap-run-0",
        "goal": "capacity run fill",
        "capabilities": []
    })
    .to_string();
    let m0 = send_raw(
        &client,
        &mock_runs.base_url,
        Method::POST,
        "/v1/tools/prepare",
        Some(AGENT_TOKEN),
        &[],
        Some(&first_body),
    )
    .await;
    let r0 = send_raw(
        &client,
        &real_init.base_url,
        Method::POST,
        "/v1/tools/prepare",
        Some(AGENT_TOKEN),
        &[],
        Some(&first_body),
    )
    .await;
    assert_eq!(m0.status, 200);
    assert_eq!(r0.status, 200);

    let seeded_count = MAX_RUNS - 2;
    let real_dir = real_init.stop_into_dir().await;
    seed_real_runs(&real_dir.path().join("rsia.sqlite3"), seeded_count);
    let real_runs = RealServe::spawn_in_dir(real_dir, true).await;
    mock_runs.seed_runs(AGENT_ACTOR, seeded_count as usize);

    // 10,000th distinct run (one below the bound -> exact bound) succeeds on both servers.
    let last_body = json!({
        "request_key": format!("cap-run-{}", MAX_RUNS - 1),
        "goal": "capacity run last admitted",
        "capabilities": []
    })
    .to_string();
    let m_last = send_raw(
        &client,
        &mock_runs.base_url,
        Method::POST,
        "/v1/tools/prepare",
        Some(AGENT_TOKEN),
        &[],
        Some(&last_body),
    )
    .await;
    let r_last = send_raw(
        &client,
        &real_runs.base_url,
        Method::POST,
        "/v1/tools/prepare",
        Some(AGENT_TOKEN),
        &[],
        Some(&last_body),
    )
    .await;
    assert_eq!(
        m_last.status,
        200,
        "mock final run failed: {}",
        String::from_utf8_lossy(&m_last.bytes)
    );
    assert_eq!(
        r_last.status,
        200,
        "real final run failed: {}",
        String::from_utf8_lossy(&r_last.bytes)
    );

    // Zero-delta replay of earlier and final keys remains 200 at full run capacity on both servers.
    for replay_body in [&first_body, &last_body] {
        let m_rep = send_raw(
            &client,
            &mock_runs.base_url,
            Method::POST,
            "/v1/tools/prepare",
            Some(AGENT_TOKEN),
            &[],
            Some(replay_body),
        )
        .await;
        let r_rep = send_raw(
            &client,
            &real_runs.base_url,
            Method::POST,
            "/v1/tools/prepare",
            Some(AGENT_TOKEN),
            &[],
            Some(replay_body),
        )
        .await;
        assert_eq!(m_rep.status, 200);
        assert_eq!(r_rep.status, 200);
    }

    // 10,001st distinct prepare must fail with 409 conflict + exact runs details on both servers,
    // and repeating it proves no idempotency record was written.
    let over_run_spec = CaseSpec {
        name: "prepare_reject_runs_capacity",
        method: Method::POST,
        path: "/v1/tools/prepare",
        token: Some(AGENT_TOKEN),
        extra_headers: &[],
        raw_body: Some(
            json!({
                "request_key": format!("cap-run-{MAX_RUNS}"),
                "goal": "capacity run overflow",
                "capabilities": []
            })
            .to_string(),
        ),
        expected_status: 409,
        expected_error_code: Some("conflict"),
        response_schema: None,
    };
    for _ in 0..2 {
        let m_over = send_case(&client, &mock_runs.base_url, &over_run_spec).await;
        let r_over = send_case(&client, &real_runs.base_url, &over_run_spec).await;
        assert_case_matches(&over_run_spec, &m_over, &r_over, &schemas, &errors);
        assert_eq!(
            m_over.body,
            json!({
                "error": {
                    "code": "conflict",
                    "details": {
                        "item": "runs",
                        "used": MAX_RUNS,
                        "limit": MAX_RUNS,
                        "delta": 1
                    }
                }
            })
        );
    }
    drop(real_runs);
    drop(mock_runs);

    // 2. Skill capacity (MAX_SKILLS = 1,000): 1..=1,000 skill proposes pass, replay passes,
    //    1,001st skill propose -> 409 skills, while an improver propose still succeeds (200).
    let mock_skills = RunningMock::spawn(MockConfig::single_identity_parity(
        NAMESPACE,
        AGENT_ACTOR,
        AGENT_TOKEN,
        HOST_TOKEN,
        ADMIN_TOKEN,
        EVALUATOR_ACTOR,
        EVALUATOR_TOKEN,
    ))
    .await;
    let real_skills = RealServe::spawn(true).await;

    let seed_prep = json!({
        "request_key": "cap-skill-seed-run",
        "goal": "seed run for skills capacity",
        "capabilities": []
    })
    .to_string();
    let m_seed: Value = serde_json::from_slice(
        &send_raw(
            &client,
            &mock_skills.base_url,
            Method::POST,
            "/v1/tools/prepare",
            Some(AGENT_TOKEN),
            &[],
            Some(&seed_prep),
        )
        .await
        .bytes,
    )
    .unwrap();
    let r_seed: Value = serde_json::from_slice(
        &send_raw(
            &client,
            &real_skills.base_url,
            Method::POST,
            "/v1/tools/prepare",
            Some(AGENT_TOKEN),
            &[],
            Some(&seed_prep),
        )
        .await
        .bytes,
    )
    .unwrap();
    let m_run_id = m_seed["run"]["id"].as_str().unwrap();
    let m_snap_id = m_seed["run"]["snapshot_id"].as_str().unwrap();
    let r_run_id = r_seed["run"]["id"].as_str().unwrap();
    let r_snap_id = r_seed["run"]["snapshot_id"].as_str().unwrap();

    let make_skill_proposal = |run_id: &str, snap_id: &str, key: &str| {
        json!({
            "request_key": key,
            "run_id": run_id,
            "kind": "skill",
            "parent_snapshot": snap_id,
            "hypothesis": "bounded capacity skill",
            "applicability": "capacity test",
            "counterexample": "none",
            "content": "skill body",
            "required_capabilities": [],
            "evidence_refs": [],
            "dependencies": []
        })
        .to_string()
    };

    for i in 0..MAX_SKILLS {
        let key = format!("cap-skill-{i}");
        let m_body = make_skill_proposal(m_run_id, m_snap_id, &key);
        let r_body = make_skill_proposal(r_run_id, r_snap_id, &key);
        let m = send_raw(
            &client,
            &mock_skills.base_url,
            Method::POST,
            "/v1/tools/propose",
            Some(AGENT_TOKEN),
            &[],
            Some(&m_body),
        )
        .await;
        let r = send_raw(
            &client,
            &real_skills.base_url,
            Method::POST,
            "/v1/tools/propose",
            Some(AGENT_TOKEN),
            &[],
            Some(&r_body),
        )
        .await;
        assert_eq!(
            m.status,
            200,
            "mock skill #{i} failed: {}",
            String::from_utf8_lossy(&m.bytes)
        );
        assert_eq!(
            r.status,
            200,
            "real skill #{i} failed: {}",
            String::from_utf8_lossy(&r.bytes)
        );
    }

    // Zero-delta replay of skill #0 at full skill capacity stays 200 on both servers.
    let m_srep = send_raw(
        &client,
        &mock_skills.base_url,
        Method::POST,
        "/v1/tools/propose",
        Some(AGENT_TOKEN),
        &[],
        Some(&make_skill_proposal(m_run_id, m_snap_id, "cap-skill-0")),
    )
    .await;
    let r_srep = send_raw(
        &client,
        &real_skills.base_url,
        Method::POST,
        "/v1/tools/propose",
        Some(AGENT_TOKEN),
        &[],
        Some(&make_skill_proposal(r_run_id, r_snap_id, "cap-skill-0")),
    )
    .await;
    assert_eq!(m_srep.status, 200);
    assert_eq!(r_srep.status, 200);

    // 1,001st skill propose must fail with 409 conflict + exact skills details on both servers.
    let over_skill_spec = CaseSpec {
        name: "propose_reject_skills_capacity",
        method: Method::POST,
        path: "/v1/tools/propose",
        token: Some(AGENT_TOKEN),
        extra_headers: &[],
        raw_body: None,
        expected_status: 409,
        expected_error_code: Some("conflict"),
        response_schema: None,
    };
    let overflow_key = format!("cap-skill-{MAX_SKILLS}");
    let m_sover = send_case(
        &client,
        &mock_skills.base_url,
        &over_skill_spec.with_body(make_skill_proposal(m_run_id, m_snap_id, &overflow_key)),
    )
    .await;
    let r_sover = send_case(
        &client,
        &real_skills.base_url,
        &over_skill_spec.with_body(make_skill_proposal(r_run_id, r_snap_id, &overflow_key)),
    )
    .await;
    assert_case_matches(&over_skill_spec, &m_sover, &r_sover, &schemas, &errors);
    assert_eq!(
        m_sover.body,
        json!({
            "error": {
                "code": "conflict",
                "details": {
                    "item": "skills",
                    "used": MAX_SKILLS,
                    "limit": MAX_SKILLS,
                    "delta": 1
                }
            }
        })
    );

    // An `improver` proposal does NOT consume a skill slot and still succeeds (200) on both servers.
    let make_improver = |run_id: &str, snap_id: &str| {
        json!({
            "request_key": "cap-improver-after-max-skills",
            "run_id": run_id,
            "kind": "improver",
            "parent_snapshot": snap_id,
            "hypothesis": "improver exempt from skill cap",
            "applicability": "capacity test",
            "counterexample": "none",
            "content": json!({
                "schema_version": "evo.strategy.v1",
                "instruction": "bounded strategy",
                "max_candidates": 2,
                "max_rounds": 2,
                "require_counterexample": true
            })
            .to_string(),
            "required_capabilities": [],
            "evidence_refs": [],
            "dependencies": []
        })
        .to_string()
    };
    let m_imp = send_raw(
        &client,
        &mock_skills.base_url,
        Method::POST,
        "/v1/tools/propose",
        Some(AGENT_TOKEN),
        &[],
        Some(&make_improver(m_run_id, m_snap_id)),
    )
    .await;
    let r_imp = send_raw(
        &client,
        &real_skills.base_url,
        Method::POST,
        "/v1/tools/propose",
        Some(AGENT_TOKEN),
        &[],
        Some(&make_improver(r_run_id, r_snap_id)),
    )
    .await;
    assert_eq!(
        m_imp.status,
        200,
        "mock improver: {}",
        String::from_utf8_lossy(&m_imp.bytes)
    );
    assert_eq!(
        r_imp.status,
        200,
        "real improver: {}",
        String::from_utf8_lossy(&r_imp.bytes)
    );

    // A new `prepare` when skills are full is also refused with 409 `skills` on both servers (`admit_new_run`).
    let prep_at_max_skills_spec = CaseSpec {
        name: "prepare_reject_skills_capacity",
        method: Method::POST,
        path: "/v1/tools/prepare",
        token: Some(AGENT_TOKEN),
        extra_headers: &[],
        raw_body: Some(
            json!({
                "request_key": "cap-prep-when-skills-full",
                "goal": "new prepare at max skills",
                "capabilities": []
            })
            .to_string(),
        ),
        expected_status: 409,
        expected_error_code: Some("conflict"),
        response_schema: None,
    };
    let m_ps = send_case(&client, &mock_skills.base_url, &prep_at_max_skills_spec).await;
    let r_ps = send_case(&client, &real_skills.base_url, &prep_at_max_skills_spec).await;
    assert_case_matches(&prep_at_max_skills_spec, &m_ps, &r_ps, &schemas, &errors);
    assert_eq!(
        m_ps.body,
        json!({
            "error": {
                "code": "conflict",
                "details": {
                    "item": "skills",
                    "used": MAX_SKILLS,
                    "limit": MAX_SKILLS,
                    "delta": 1
                }
            }
        })
    );
}

#[tokio::test]
async fn capacity_bound_inflight_prepare_matches_max_prepare_on_mock() {
    assert_eq!(MAX_PREPARE, 5);
    assert_eq!(CapacityItem::InflightPrepare.label(), "inflight_prepare");

    let hold = PrepareHold::new(MAX_PREPARE as usize);
    let mut cfg = MockConfig::single_identity_parity(
        NAMESPACE,
        AGENT_ACTOR,
        AGENT_TOKEN,
        HOST_TOKEN,
        ADMIN_TOKEN,
        EVALUATOR_ACTOR,
        EVALUATOR_TOKEN,
    );
    cfg.faults.prepare_hold = Some(hold.clone());
    let mock = RunningMock::spawn(cfg).await;
    let client = Client::builder().no_proxy().build().unwrap();
    let schemas = SchemaStore::load_default();
    let errors = ErrorCodeRegistry::load_default();

    // Launch MAX_PREPARE (5) concurrent prepares and hold them in flight.
    let mut admitted_tasks = Vec::new();
    for i in 0..MAX_PREPARE {
        let client = client.clone();
        let base_url = mock.base_url.clone();
        admitted_tasks.push(tokio::spawn(async move {
            let body = json!({
                "request_key": format!("inflight-admitted-{i}"),
                "goal": "hold inflight slot",
                "capabilities": []
            })
            .to_string();
            send_raw(
                &client,
                &base_url,
                Method::POST,
                "/v1/tools/prepare",
                Some(AGENT_TOKEN),
                &[],
                Some(&body),
            )
            .await
        }));
    }
    timeout(Duration::from_secs(5), hold.wait_all_entered())
        .await
        .expect("all MAX_PREPARE requests must enter in-flight slot");

    // Send 59 additional concurrent prepares (64 distinct keys total): every one
    // must be refused with 409 conflict + exact inflight_prepare details.
    let mut rejected_tasks = Vec::new();
    for i in MAX_PREPARE..64 {
        let client = client.clone();
        let base_url = mock.base_url.clone();
        rejected_tasks.push(tokio::spawn(async move {
            let body = json!({
                "request_key": format!("inflight-overflow-{i}"),
                "goal": "overflow inflight slot",
                "capabilities": []
            })
            .to_string();
            send_raw(
                &client,
                &base_url,
                Method::POST,
                "/v1/tools/prepare",
                Some(AGENT_TOKEN),
                &[],
                Some(&body),
            )
            .await
        }));
    }

    let mut count_409 = 0usize;
    for task in rejected_tasks {
        let raw = timeout(Duration::from_secs(5), task)
            .await
            .expect("overflow prepare must return 409 immediately instead of entering hold")
            .expect("overflow task join");
        assert_eq!(
            raw.status,
            409,
            "overflow prepare must return 409, got {}: {}",
            raw.status,
            String::from_utf8_lossy(&raw.bytes)
        );
        let parsed: Value = serde_json::from_slice(&raw.bytes).unwrap();
        assert_eq!(
            parsed,
            json!({
                "error": {
                    "code": "conflict",
                    "details": {
                        "item": "inflight_prepare",
                        "used": MAX_PREPARE,
                        "limit": MAX_PREPARE,
                        "delta": 1
                    }
                }
            })
        );
        errors
            .validate_error("POST /v1/tools/prepare", raw.status, &parsed, &schemas)
            .expect("409 inflight_prepare error must conform to error-body schema");
        count_409 += 1;
    }
    assert_eq!(count_409, 59);

    // Release the 5 held prepares and confirm all 5 finish with 200 OK.
    hold.release();
    let mut count_200 = 0usize;
    for task in admitted_tasks {
        let raw = task.await.expect("admitted task join");
        assert_eq!(
            raw.status,
            200,
            "admitted prepare must return 200, got {}: {}",
            raw.status,
            String::from_utf8_lossy(&raw.bytes)
        );
        count_200 += 1;
    }
    assert_eq!(count_200, MAX_PREPARE as usize);

    // After release, all in-flight slots are freed so a new prepare succeeds.
    let after_body = json!({
        "request_key": "inflight-after-release",
        "goal": "verify slot release",
        "capabilities": []
    })
    .to_string();
    let after = send_raw(
        &client,
        &mock.base_url,
        Method::POST,
        "/v1/tools/prepare",
        Some(AGENT_TOKEN),
        &[],
        Some(&after_body),
    )
    .await;
    assert_eq!(after.status, 200);
}

#[tokio::test]
async fn mock_prepare_inflight_slot_release_ordering_and_v2_capacity_bounds() {
    let client = Client::builder().no_proxy().build().unwrap();
    let schemas = SchemaStore::load_default();
    let errors = ErrorCodeRegistry::load_default();

    // ------------------------------------------------------------------
    // 1. v1 replay-conflict slot release (must NOT leak inflight slots)
    // ------------------------------------------------------------------
    {
        let cfg = MockConfig::single_identity_parity(
            NAMESPACE,
            AGENT_ACTOR,
            AGENT_TOKEN,
            HOST_TOKEN,
            ADMIN_TOKEN,
            EVALUATOR_ACTOR,
            EVALUATOR_TOKEN,
        );
        let mock = RunningMock::spawn(cfg).await;
        let seed_body = json!({
            "request_key": "rc-seed",
            "goal": "original goal",
            "capabilities": []
        })
        .to_string();
        let seed = send_raw(
            &client,
            &mock.base_url,
            Method::POST,
            "/v1/tools/prepare",
            Some(AGENT_TOKEN),
            &[],
            Some(&seed_body),
        )
        .await;
        assert_eq!(seed.status, 200);

        for i in 0..(MAX_PREPARE + 2) {
            let conflict_body = json!({
                "request_key": "rc-seed",
                "goal": format!("conflicting goal {i}"),
                "capabilities": []
            })
            .to_string();
            let resp = send_raw(
                &client,
                &mock.base_url,
                Method::POST,
                "/v1/tools/prepare",
                Some(AGENT_TOKEN),
                &[],
                Some(&conflict_body),
            )
            .await;
            assert_eq!(resp.status, 409, "conflict #{i}");
            let parsed: Value = serde_json::from_slice(&resp.bytes).unwrap();
            assert_eq!(
                parsed,
                json!({"error": {"code": "conflict"}}),
                "replay conflict #{i} must not leak inflight slots into inflight_prepare error"
            );
        }

        let after_body = json!({
            "request_key": "rc-after-conflicts",
            "goal": "fresh prepare after conflicts",
            "capabilities": []
        })
        .to_string();
        let after = send_raw(
            &client,
            &mock.base_url,
            Method::POST,
            "/v1/tools/prepare",
            Some(AGENT_TOKEN),
            &[],
            Some(&after_body),
        )
        .await;
        assert_eq!(
            after.status,
            200,
            "fresh prepare after replay conflicts must succeed: {}",
            String::from_utf8_lossy(&after.bytes)
        );
    }

    // ------------------------------------------------------------------
    // 2. v1 slot ordering:
    //    - role/input/capability validation runs BEFORE slot acquisition
    //    - slot acquisition runs BEFORE idempotent replay lookup
    // ------------------------------------------------------------------
    {
        let hold = PrepareHold::new_disarmed(MAX_PREPARE as usize);
        let mut cfg = MockConfig::single_identity_parity(
            NAMESPACE,
            AGENT_ACTOR,
            AGENT_TOKEN,
            HOST_TOKEN,
            ADMIN_TOKEN,
            EVALUATOR_ACTOR,
            EVALUATOR_TOKEN,
        );
        cfg.faults.prepare_hold = Some(hold.clone());
        let mock = RunningMock::spawn(cfg).await;

        // Pre-seed a v1 request key while the latch is disarmed.
        let seeded_body = json!({
            "request_key": "ord-seeded-replay",
            "goal": "seeded before saturation",
            "capabilities": []
        })
        .to_string();
        let seeded = send_raw(
            &client,
            &mock.base_url,
            Method::POST,
            "/v1/tools/prepare",
            Some(AGENT_TOKEN),
            &[],
            Some(&seeded_body),
        )
        .await;
        assert_eq!(seeded.status, 200);

        // Arm latch and fill all MAX_PREPARE slots.
        hold.arm();
        let mut held = Vec::new();
        for i in 0..MAX_PREPARE {
            let client = client.clone();
            let base_url = mock.base_url.clone();
            held.push(tokio::spawn(async move {
                let body = json!({
                    "request_key": format!("ord-held-{i}"),
                    "goal": "hold slot for ordering check",
                    "capabilities": []
                })
                .to_string();
                send_raw(
                    &client,
                    &base_url,
                    Method::POST,
                    "/v1/tools/prepare",
                    Some(AGENT_TOKEN),
                    &[],
                    Some(&body),
                )
                .await
            }));
        }
        timeout(Duration::from_secs(5), hold.wait_all_entered())
            .await
            .expect("all MAX_PREPARE requests must enter hold");

        // Replay of the pre-seeded key while all slots are full MUST hit
        // 409 inflight_prepare (proving slot acquisition runs BEFORE replay lookup).
        let replay_while_full = timeout(
            Duration::from_secs(3),
            send_raw(
                &client,
                &mock.base_url,
                Method::POST,
                "/v1/tools/prepare",
                Some(AGENT_TOKEN),
                &[],
                Some(&seeded_body),
            ),
        )
        .await
        .expect("v1 replay during saturation must return 409 immediately without entering hold");
        assert_eq!(
            replay_while_full.status,
            409,
            "v1 replay during saturation must hit 409 inflight_prepare, got {}: {}",
            replay_while_full.status,
            String::from_utf8_lossy(&replay_while_full.bytes)
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&replay_while_full.bytes).unwrap(),
            json!({
                "error": {
                    "code": "conflict",
                    "details": {
                        "item": "inflight_prepare",
                        "used": MAX_PREPARE,
                        "limit": MAX_PREPARE,
                        "delta": 1
                    }
                }
            })
        );

        // Role check (403 forbidden) must fire BEFORE slot acquisition (not 409 inflight_prepare).
        let non_agent = send_raw(
            &client,
            &mock.base_url,
            Method::POST,
            "/v1/tools/prepare",
            Some(HOST_TOKEN),
            &[],
            Some(
                &json!({
                    "request_key": "ord-non-agent",
                    "goal": "host cannot prepare",
                    "capabilities": []
                })
                .to_string(),
            ),
        )
        .await;
        assert_eq!(non_agent.status, 403);
        assert_eq!(
            serde_json::from_slice::<Value>(&non_agent.bytes).unwrap(),
            json!({"error": {"code": "forbidden"}})
        );

        // Input validation (400 invalid_input) must fire BEFORE slot acquisition.
        let invalid_input = send_raw(
            &client,
            &mock.base_url,
            Method::POST,
            "/v1/tools/prepare",
            Some(AGENT_TOKEN),
            &[],
            Some(
                &json!({
                    "request_key": "ord-bad-input",
                    "goal": "",
                    "capabilities": []
                })
                .to_string(),
            ),
        )
        .await;
        assert_eq!(invalid_input.status, 400);
        assert_eq!(
            serde_json::from_slice::<Value>(&invalid_input.bytes).unwrap(),
            json!({"error": {"code": "invalid_input"}})
        );

        // Duplicate capabilities (409 conflict without details) must fire BEFORE slot acquisition.
        let dup_caps = send_raw(
            &client,
            &mock.base_url,
            Method::POST,
            "/v1/tools/prepare",
            Some(AGENT_TOKEN),
            &[],
            Some(
                &json!({
                    "request_key": "ord-dup-caps",
                    "goal": "dup caps",
                    "capabilities": ["fs_read", "fs_read"]
                })
                .to_string(),
            ),
        )
        .await;
        assert_eq!(dup_caps.status, 409);
        assert_eq!(
            serde_json::from_slice::<Value>(&dup_caps.bytes).unwrap(),
            json!({"error": {"code": "conflict"}})
        );

        // Disallowed capability (403 forbidden) must fire BEFORE slot acquisition.
        let bad_cap = send_raw(
            &client,
            &mock.base_url,
            Method::POST,
            "/v1/tools/prepare",
            Some(AGENT_TOKEN),
            &[],
            Some(
                &json!({
                    "request_key": "ord-bad-cap",
                    "goal": "disallowed cap",
                    "capabilities": ["shell_exec"]
                })
                .to_string(),
            ),
        )
        .await;
        assert_eq!(bad_cap.status, 403);
        assert_eq!(
            serde_json::from_slice::<Value>(&bad_cap.bytes).unwrap(),
            json!({"error": {"code": "forbidden"}})
        );

        hold.release();
        for t in held {
            assert_eq!(t.await.unwrap().status, 200);
        }
    }

    // ------------------------------------------------------------------
    // 3. v1 capacity-rejection slot release (runs cap hit must drop slot)
    //    AND v2 runs capacity check + v2 capacity-rejection slot release
    // ------------------------------------------------------------------
    {
        let cfg =
            MockConfig::multi_identity_bridge(NAMESPACE, AGENT_TOKEN, HOST_TOKEN, ADMIN_TOKEN);
        let mock = RunningMock::spawn(cfg).await;

        // Seed #0 as a v2 prepare and #1..MAX_RUNS as v1 prepares so store.runs reaches MAX_RUNS.
        let v2_seed_body = json!({
            "protocol_version": 2,
            "request_key": "v2-cap-seed-0",
            "goal": "seed v2 run 0",
            "capabilities": ["fs_read"]
        })
        .to_string();
        let v2_seed = send_raw(
            &client,
            &mock.base_url,
            Method::POST,
            "/v1/tools/prepare",
            Some(AGENT_TOKEN),
            &[],
            Some(&v2_seed_body),
        )
        .await;
        assert_eq!(
            v2_seed.status,
            200,
            "v2 seed failed: {}",
            String::from_utf8_lossy(&v2_seed.bytes)
        );

        let v1_seed_body = json!({
            "request_key": "v1-cap-seed-1",
            "goal": "seed v1 run 1",
            "capabilities": ["fs_read"]
        })
        .to_string();
        let v1_seed = send_raw(
            &client,
            &mock.base_url,
            Method::POST,
            "/v1/tools/prepare",
            Some(AGENT_TOKEN),
            &[],
            Some(&v1_seed_body),
        )
        .await;
        assert_eq!(v1_seed.status, 200);

        for i in 2..MAX_RUNS {
            let body = json!({
                "request_key": format!("cap-fill-run-{i}"),
                "goal": "fill runs cap",
                "capabilities": []
            })
            .to_string();
            let resp = send_raw(
                &client,
                &mock.base_url,
                Method::POST,
                "/v1/tools/prepare",
                Some(AGENT_TOKEN),
                &[],
                Some(&body),
            )
            .await;
            assert_eq!(resp.status, 200, "fill run #{i}");
        }

        // Send MAX_PREPARE + 2 rejected v1 prepares at MAX_RUNS: every one must
        // report item="runs" (never "inflight_prepare") and release its slot.
        for i in 0..(MAX_PREPARE + 2) {
            let body = json!({
                "request_key": format!("v1-over-runs-{i}"),
                "goal": "overflow v1 runs",
                "capabilities": []
            })
            .to_string();
            let resp = send_raw(
                &client,
                &mock.base_url,
                Method::POST,
                "/v1/tools/prepare",
                Some(AGENT_TOKEN),
                &[],
                Some(&body),
            )
            .await;
            assert_eq!(resp.status, 409, "v1 overflow #{i}");
            let parsed: Value = serde_json::from_slice(&resp.bytes).unwrap();
            assert_eq!(
                parsed,
                json!({
                    "error": {
                        "code": "conflict",
                        "details": {
                            "item": "runs",
                            "used": MAX_RUNS,
                            "limit": MAX_RUNS,
                            "delta": 1
                        }
                    }
                }),
                "v1 capacity rejection #{i} must not leak inflight slots"
            );
        }

        // Zero-delta v1 replay must still succeed (proving inflight counter returned to 0).
        let v1_rep = send_raw(
            &client,
            &mock.base_url,
            Method::POST,
            "/v1/tools/prepare",
            Some(AGENT_TOKEN),
            &[],
            Some(&v1_seed_body),
        )
        .await;
        assert_eq!(v1_rep.status, 200);

        // Zero-delta v2 replay stays 200 (replayed=true) at full run capacity.
        let v2_rep = send_raw(
            &client,
            &mock.base_url,
            Method::POST,
            "/v1/tools/prepare",
            Some(AGENT_TOKEN),
            &[],
            Some(&v2_seed_body),
        )
        .await;
        assert_eq!(v2_rep.status, 200);
        assert_eq!(
            serde_json::from_slice::<Value>(&v2_rep.bytes).unwrap()["replayed"],
            json!(true)
        );

        // Send MAX_PREPARE + 2 new v2 prepares at MAX_RUNS: every one must be
        // refused with 409 item="runs" and drop its inflight slot.
        for i in 0..(MAX_PREPARE + 2) {
            let body = json!({
                "protocol_version": 2,
                "request_key": format!("v2-over-runs-{i}"),
                "goal": "overflow v2 runs",
                "capabilities": ["fs_read"]
            })
            .to_string();
            let resp = send_raw(
                &client,
                &mock.base_url,
                Method::POST,
                "/v1/tools/prepare",
                Some(AGENT_TOKEN),
                &[],
                Some(&body),
            )
            .await;
            assert_eq!(resp.status, 409, "v2 overflow #{i}");
            let parsed: Value = serde_json::from_slice(&resp.bytes).unwrap();
            assert_eq!(
                parsed,
                json!({
                    "error": {
                        "code": "conflict",
                        "details": {
                            "item": "runs",
                            "used": MAX_RUNS,
                            "limit": MAX_RUNS,
                            "delta": 1
                        }
                    }
                }),
                "v2 runs capacity check #{i} failed"
            );
            errors
                .validate_error("POST /v1/tools/prepare", resp.status, &parsed, &schemas)
                .expect("409 runs error conforms to schema");
        }

        // After 7 rejected v2 prepares, replay still returns 200 (no leaked inflight slots).
        let v2_rep_after = send_raw(
            &client,
            &mock.base_url,
            Method::POST,
            "/v1/tools/prepare",
            Some(AGENT_TOKEN),
            &[],
            Some(&v2_seed_body),
        )
        .await;
        assert_eq!(v2_rep_after.status, 200);
    }

    // ------------------------------------------------------------------
    // 4. v2 inflight_prepare slot enforcement, validation ordering, and
    //    v2 replay-conflict slot release
    // ------------------------------------------------------------------
    {
        let hold = PrepareHold::new_disarmed(MAX_PREPARE as usize);
        let mut cfg =
            MockConfig::multi_identity_bridge(NAMESPACE, AGENT_TOKEN, HOST_TOKEN, ADMIN_TOKEN);
        cfg.faults.prepare_hold = Some(hold.clone());
        let mock = RunningMock::spawn(cfg).await;

        let v2_seeded_body = json!({
            "protocol_version": 2,
            "request_key": "v2-seeded-replay",
            "goal": "seeded v2 before saturation",
            "capabilities": ["fs_read"]
        })
        .to_string();
        let v2_seeded = send_raw(
            &client,
            &mock.base_url,
            Method::POST,
            "/v1/tools/prepare",
            Some(AGENT_TOKEN),
            &[],
            Some(&v2_seeded_body),
        )
        .await;
        assert_eq!(v2_seeded.status, 200);

        hold.arm();
        let mut held = Vec::new();
        for i in 0..MAX_PREPARE {
            let client = client.clone();
            let base_url = mock.base_url.clone();
            held.push(tokio::spawn(async move {
                let body = json!({
                    "protocol_version": 2,
                    "request_key": format!("v2-held-{i}"),
                    "goal": "hold v2 inflight slot",
                    "capabilities": ["fs_read"]
                })
                .to_string();
                send_raw(
                    &client,
                    &base_url,
                    Method::POST,
                    "/v1/tools/prepare",
                    Some(AGENT_TOKEN),
                    &[],
                    Some(&body),
                )
                .await
            }));
        }
        timeout(Duration::from_secs(5), hold.wait_all_entered())
            .await
            .expect("all MAX_PREPARE v2 requests must enter hold");

        // v2 replay while all slots are full must also hit 409 inflight_prepare.
        let v2_rep_full = timeout(
            Duration::from_secs(3),
            send_raw(
                &client,
                &mock.base_url,
                Method::POST,
                "/v1/tools/prepare",
                Some(AGENT_TOKEN),
                &[],
                Some(&v2_seeded_body),
            ),
        )
        .await
        .expect("v2 replay during saturation must return 409 immediately without entering hold");
        assert_eq!(v2_rep_full.status, 409);
        assert_eq!(
            serde_json::from_slice::<Value>(&v2_rep_full.bytes).unwrap(),
            json!({
                "error": {
                    "code": "conflict",
                    "details": {
                        "item": "inflight_prepare",
                        "used": MAX_PREPARE,
                        "limit": MAX_PREPARE,
                        "delta": 1
                    }
                }
            })
        );

        // 6th concurrent v2 prepare must be refused with 409 inflight_prepare.
        let v2_over = timeout(
            Duration::from_secs(3),
            send_raw(
                &client,
                &mock.base_url,
                Method::POST,
                "/v1/tools/prepare",
                Some(AGENT_TOKEN),
                &[],
                Some(
                    &json!({
                        "protocol_version": 2,
                        "request_key": "v2-overflow-6",
                        "goal": "overflow v2 inflight",
                        "capabilities": ["fs_read"]
                    })
                    .to_string(),
                ),
            ),
        )
        .await
        .expect("6th concurrent v2 prepare must return 409 immediately without entering hold");
        assert_eq!(v2_over.status, 409);
        assert_eq!(
            serde_json::from_slice::<Value>(&v2_over.bytes).unwrap(),
            json!({
                "error": {
                    "code": "conflict",
                    "details": {
                        "item": "inflight_prepare",
                        "used": MAX_PREPARE,
                        "limit": MAX_PREPARE,
                        "delta": 1
                    }
                }
            })
        );

        // Non-agent v2 prepare must still return 403 forbidden before slot check.
        let v2_non_agent = send_raw(
            &client,
            &mock.base_url,
            Method::POST,
            "/v1/tools/prepare",
            Some(HOST_TOKEN),
            &[],
            Some(
                &json!({
                    "protocol_version": 2,
                    "request_key": "v2-host-denied",
                    "goal": "host cannot v2 prepare",
                    "capabilities": ["fs_read"]
                })
                .to_string(),
            ),
        )
        .await;
        assert_eq!(v2_non_agent.status, 403);

        hold.release();
        for t in held {
            assert_eq!(t.await.unwrap().status, 200);
        }

        // Conflicting v2 replays must release their inflight slots too.
        for i in 0..(MAX_PREPARE + 2) {
            let resp = send_raw(
                &client,
                &mock.base_url,
                Method::POST,
                "/v1/tools/prepare",
                Some(AGENT_TOKEN),
                &[],
                Some(
                    &json!({
                        "protocol_version": 2,
                        "request_key": "v2-held-0",
                        "goal": format!("v2 conflicting goal {i}"),
                        "capabilities": ["fs_read"]
                    })
                    .to_string(),
                ),
            )
            .await;
            assert_eq!(resp.status, 409, "v2 conflict #{i}");
            assert_eq!(
                serde_json::from_slice::<Value>(&resp.bytes).unwrap(),
                json!({"error": {"code": "idempotency_payload_mismatch"}})
            );
        }

        let v2_fresh = send_raw(
            &client,
            &mock.base_url,
            Method::POST,
            "/v1/tools/prepare",
            Some(AGENT_TOKEN),
            &[],
            Some(
                &json!({
                    "protocol_version": 2,
                    "request_key": "v2-after-conflicts",
                    "goal": "fresh v2 prepare after conflicts",
                    "capabilities": ["fs_read"]
                })
                .to_string(),
            ),
        )
        .await;
        assert_eq!(v2_fresh.status, 200);
    }
}

/// Real `rsia serve` coverage of `prepare` inflight slot acquisition order and
/// slot release across concurrent saturation, pre-slot rejections, replay
/// conflicts, and `MAX_RUNS` capacity rejection without production test hooks
/// (plan2:D-64, plan2:MT-04).
#[cfg(unix)]
#[tokio::test]
async fn real_serve_prepare_inflight_slot_release_ordering_and_conflict_recovery() {
    use tokio::io::AsyncWriteExt as _;

    let real = RealServe::spawn(true).await;
    let client = Client::new();
    let shm_path = real.dir.path().join("rsia.sqlite3-shm");

    // 1. Pre-seed one prepare so replay-vs-inflight ordering can be probed while
    //    all `MAX_PREPARE` inflight slots are occupied on the real server.
    let seeded_body = json!({
        "request_key": "real-ord-seeded",
        "goal": "seed replay before saturation",
        "capabilities": ["fs_read"]
    })
    .to_string();
    let seeded = send_raw(
        &client,
        &real.base_url,
        Method::POST,
        "/v1/tools/prepare",
        Some(AGENT_TOKEN),
        &[],
        Some(&seeded_body),
    )
    .await;
    assert_eq!(
        seeded.status,
        200,
        "initial real serve prepare failed: {}",
        String::from_utf8_lossy(&seeded.bytes)
    );

    // 2. Hold SQLite's POSIX WAL `-shm` advisory lock range (bytes 120..128)
    //    from a separate process with zero file writes (<1 s, well below
    //    evo-storage's 5 s busy_timeout). Task 0 sleeps inside SQLite's
    //    busy_timeout on its first SELECT (zero SQLITE_BUSY_SNAPSHOT) while
    //    Tasks 1..MAX_PREPARE wait on the 1-connection pool, keeping all
    //    MAX_PREPARE inflight slots occupied.
    let lock_script = r#"
import fcntl, os, select, sys
fd = os.open(sys.argv[1], os.O_RDWR)
fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB, 8, 120, os.SEEK_SET)
sys.stdout.write("LOCKED\n")
sys.stdout.flush()
select.select([sys.stdin], [], [], 3.0)
try:
    fcntl.lockf(fd, fcntl.LOCK_UN, 8, 120, os.SEEK_SET)
finally:
    os.close(fd)
"#;
    let mut lock_child = Command::new("python3")
        .args(["-B", "-u", "-c", lock_script])
        .arg(&shm_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn external WAL -shm lock helper");
    let mut lock_stdin = lock_child.stdin.take().expect("lock helper stdin");
    let lock_stdout = lock_child.stdout.take().expect("lock helper stdout");
    let mut lock_lines = BufReader::new(lock_stdout).lines();
    let locked_line = timeout(Duration::from_secs(5), lock_lines.next_line())
        .await
        .expect("timed out waiting for WAL -shm lock")
        .expect("read LOCKED line")
        .expect("helper closed before printing LOCKED");
    assert_eq!(locked_line.trim(), "LOCKED");

    let mut held_tasks = Vec::with_capacity(MAX_PREPARE as usize);
    for i in 0..MAX_PREPARE {
        let client = client.clone();
        let base_url = real.base_url.clone();
        held_tasks.push(tokio::spawn(async move {
            let body = json!({
                "request_key": format!("real-ord-held-{i}"),
                "goal": "hold real serve inflight prepare slot",
                "capabilities": ["fs_read"]
            })
            .to_string();
            send_raw(
                &client,
                &base_url,
                Method::POST,
                "/v1/tools/prepare",
                Some(AGENT_TOKEN),
                &[],
                Some(&body),
            )
            .await
        }));
    }

    // Wait until all MAX_PREPARE tasks hold inflight slots: once saturated,
    // replaying `"real-ord-seeded"` MUST return 409 `inflight_prepare`
    // immediately BEFORE calling `self.store.session()` / `session.cached()`.
    let expected_inflight_conflict = json!({
        "error": {
            "code": "conflict",
            "details": {
                "item": "inflight_prepare",
                "used": MAX_PREPARE,
                "limit": MAX_PREPARE,
                "delta": 1
            }
        }
    });
    // Give the 5 spawned tasks a brief head start on loopback before probing
    // replay so we do not block on the 1-connection SQLite pool during ramp-up.
    tokio::time::sleep(Duration::from_millis(120)).await;
    let replay = timeout(
        Duration::from_millis(800),
        send_raw(
            &client,
            &real.base_url,
            Method::POST,
            "/v1/tools/prepare",
            Some(AGENT_TOKEN),
            &[],
            Some(&seeded_body),
        ),
    )
    .await
    .expect("replay during saturation must return 409 immediately without blocking on session");
    assert_eq!(
        replay.status,
        409,
        "replay during saturation must hit 409 inflight_prepare, got {}: {}",
        replay.status,
        String::from_utf8_lossy(&replay.bytes)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&replay.bytes).unwrap(),
        expected_inflight_conflict,
        "replay during saturation must report inflight_prepare conflict"
    );

    // While all MAX_PREPARE slots remain occupied, every pre-slot check MUST
    // fire BEFORE inflight slot acquisition (never 409 inflight_prepare).
    let non_agent = send_raw(
        &client,
        &real.base_url,
        Method::POST,
        "/v1/tools/prepare",
        Some(HOST_TOKEN),
        &[],
        Some(
            &json!({
                "request_key": "real-ord-non-agent",
                "goal": "host cannot prepare",
                "capabilities": []
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(non_agent.status, 403);
    assert_eq!(
        serde_json::from_slice::<Value>(&non_agent.bytes).unwrap(),
        json!({"error": {"code": "forbidden"}})
    );

    let invalid_input = send_raw(
        &client,
        &real.base_url,
        Method::POST,
        "/v1/tools/prepare",
        Some(AGENT_TOKEN),
        &[],
        Some(
            &json!({
                "request_key": "real-ord-bad-input",
                "goal": "",
                "capabilities": []
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(invalid_input.status, 400);
    assert_eq!(
        serde_json::from_slice::<Value>(&invalid_input.bytes).unwrap(),
        json!({"error": {"code": "invalid_input"}})
    );

    let dup_caps = send_raw(
        &client,
        &real.base_url,
        Method::POST,
        "/v1/tools/prepare",
        Some(AGENT_TOKEN),
        &[],
        Some(
            &json!({
                "request_key": "real-ord-dup-caps",
                "goal": "duplicate capability check",
                "capabilities": ["fs_read", "fs_read"]
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(dup_caps.status, 409);
    assert_eq!(
        serde_json::from_slice::<Value>(&dup_caps.bytes).unwrap(),
        json!({"error": {"code": "conflict"}})
    );

    let bad_cap = send_raw(
        &client,
        &real.base_url,
        Method::POST,
        "/v1/tools/prepare",
        Some(AGENT_TOKEN),
        &[],
        Some(
            &json!({
                "request_key": "real-ord-bad-cap",
                "goal": "disallowed capability check",
                "capabilities": ["shell_exec"]
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(bad_cap.status, 403);
    assert_eq!(
        serde_json::from_slice::<Value>(&bad_cap.bytes).unwrap(),
        json!({"error": {"code": "forbidden"}})
    );

    // Release the SQLite write lock promptly and verify all MAX_PREPARE held
    // requests complete cleanly and release their slots.
    let _ = lock_stdin.shutdown().await;
    drop(lock_stdin);
    let lock_status = timeout(Duration::from_secs(5), lock_child.wait())
        .await
        .expect("lock helper must exit cleanly")
        .expect("wait lock helper");
    assert!(lock_status.success(), "lock helper failed: {lock_status}");

    for (idx, task) in held_tasks.into_iter().enumerate() {
        let resp = task.await.expect("join held prepare task");
        assert_eq!(
            resp.status,
            200,
            "held prepare #{idx} must succeed after SQLite lock release: {}",
            String::from_utf8_lossy(&resp.bytes)
        );
    }

    // 3. Replay conflicts (same key, different goal) MUST release inflight slots.
    for i in 0..(MAX_PREPARE + 2) {
        let resp = send_raw(
            &client,
            &real.base_url,
            Method::POST,
            "/v1/tools/prepare",
            Some(AGENT_TOKEN),
            &[],
            Some(
                &json!({
                    "request_key": "real-ord-held-0",
                    "goal": format!("conflicting goal {i}"),
                    "capabilities": ["fs_read"]
                })
                .to_string(),
            ),
        )
        .await;
        assert_eq!(resp.status, 409, "real serve replay conflict #{i}");
        assert_eq!(
            serde_json::from_slice::<Value>(&resp.bytes).unwrap(),
            json!({"error": {"code": "conflict"}}),
            "replay conflict #{i} must not leak inflight slots"
        );
    }

    let fresh_after_conflicts = send_raw(
        &client,
        &real.base_url,
        Method::POST,
        "/v1/tools/prepare",
        Some(AGENT_TOKEN),
        &[],
        Some(
            &json!({
                "request_key": "real-ord-after-conflicts",
                "goal": "fresh prepare after conflicts",
                "capabilities": ["fs_read"]
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(
        fresh_after_conflicts.status,
        200,
        "fresh prepare after conflicts failed (leaked inflight slot?): {}",
        String::from_utf8_lossy(&fresh_after_conflicts.bytes)
    );

    // 4. Capacity-rejected prepares at MAX_RUNS MUST also release inflight slots.
    //    So far the real DB holds 1 (seeded) + MAX_PREPARE (held) + 1 (after_conflicts) runs.
    let existing_runs = 2 + MAX_PREPARE;
    let dir = real.stop_into_dir().await;
    seed_real_runs(&dir.path().join("rsia.sqlite3"), MAX_RUNS - existing_runs);
    let real_full = RealServe::spawn_in_dir(dir, true).await;

    for i in 0..(MAX_PREPARE + 2) {
        let resp = send_raw(
            &client,
            &real_full.base_url,
            Method::POST,
            "/v1/tools/prepare",
            Some(AGENT_TOKEN),
            &[],
            Some(
                &json!({
                    "request_key": format!("real-ord-over-runs-{i}"),
                    "goal": "overflow MAX_RUNS on real serve",
                    "capabilities": ["fs_read"]
                })
                .to_string(),
            ),
        )
        .await;
        assert_eq!(resp.status, 409, "real serve MAX_RUNS overflow #{i}");
        assert_eq!(
            serde_json::from_slice::<Value>(&resp.bytes).unwrap(),
            json!({
                "error": {
                    "code": "conflict",
                    "details": {
                        "item": "runs",
                        "used": MAX_RUNS,
                        "limit": MAX_RUNS,
                        "delta": 1
                    }
                }
            }),
            "capacity rejection #{i} must report item=runs and release its inflight slot"
        );
    }

    // Zero-delta replay of the seeded run still succeeds at MAX_RUNS (proving
    // none of the MAX_PREPARE + 2 capacity rejections leaked an inflight slot).
    let replay_at_cap = send_raw(
        &client,
        &real_full.base_url,
        Method::POST,
        "/v1/tools/prepare",
        Some(AGENT_TOKEN),
        &[],
        Some(&seeded_body),
    )
    .await;
    assert_eq!(
        replay_at_cap.status,
        200,
        "replay after MAX_RUNS rejections failed: {}",
        String::from_utf8_lossy(&replay_at_cap.bytes)
    );
}
