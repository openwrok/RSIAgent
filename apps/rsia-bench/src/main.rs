//! Benchmark runner for RSIAgent workloads (`plan2:A1-20`, `plan2:D-45`,
//! `plan2:H1-07`, `plan2:H3-03`).
//!
//! `views` and `mixed` communicate strictly over loopback HTTP against running
//! `rsia serve` instances and never open a SQLite data directory
//! (`plan2:AM-43`). They report raw measurements and whether this run satisfied
//! configured measurement thresholds (`thresholds_met`), while always marking
//! `"contract_verdict": "not_evaluated"` because authoritative contract
//! verdicts belong to the full `plan2:D-45` benchmark suite. `capacity`
//! benchmarks exact capacity counts on ephemeral temporary stores.

#![forbid(unsafe_code)]

mod capacity;

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const RESPONSE_MAX_BYTES: usize = 448 * 1024;
const RESPONSE_READ_CAP: usize = 512 * 1024;
const DEFAULT_PAGE_SIZE: usize = 25;
const MIN_VIEW_REQUESTS: usize = 1_000;
const MIN_MIXED_REQUESTS: usize = 2_000;
const DEFAULT_VIEW_REQUESTS: usize = MIN_VIEW_REQUESTS;
const DEFAULT_MIXED_REQUESTS: usize = MIN_MIXED_REQUESTS;
const DEFAULT_P99_LIMIT_MS: f64 = 200.0;
const DEFAULT_PREPARE_P95_LIMIT_MS: f64 = 500.0;
const DEFAULT_MAX_DEGRADATION_PCT: f64 = 10.0;
const IO_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    H1,
    H3,
}

impl Stage {
    fn as_str(self) -> &'static str {
        match self {
            Self::H1 => "h1",
            Self::H3 => "h3",
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct ViewSpec {
    name: &'static str,
    max_page: Option<usize>,
}

const H1_VIEWS: [ViewSpec; 9] = [
    ViewSpec {
        name: "view.candidates.list",
        max_page: Some(100),
    },
    ViewSpec {
        name: "view.candidates.pending",
        max_page: Some(100),
    },
    ViewSpec {
        name: "view.candidate.diff",
        max_page: None,
    },
    ViewSpec {
        name: "view.releases.chain",
        max_page: None,
    },
    ViewSpec {
        name: "view.reports.list",
        max_page: Some(100),
    },
    ViewSpec {
        name: "view.skills.list",
        max_page: Some(50),
    },
    ViewSpec {
        name: "view.skills.search",
        max_page: Some(50),
    },
    ViewSpec {
        name: "view.jobs.list",
        max_page: Some(100),
    },
    ViewSpec {
        name: "view.budget.summary",
        max_page: Some(100),
    },
];

const H3_VIEWS: [ViewSpec; 10] = [
    H1_VIEWS[0],
    H1_VIEWS[1],
    H1_VIEWS[2],
    H1_VIEWS[3],
    H1_VIEWS[4],
    H1_VIEWS[5],
    H1_VIEWS[6],
    H1_VIEWS[7],
    H1_VIEWS[8],
    ViewSpec {
        name: "view.findings.list",
        max_page: Some(50),
    },
];

#[derive(Debug, Clone, PartialEq, Eq)]
struct LoopbackEndpoint {
    addr: SocketAddr,
    host_header: String,
}

fn parse_loopback_endpoint(raw: &str) -> Result<LoopbackEndpoint, String> {
    let rest = raw
        .strip_prefix("http://")
        .ok_or_else(|| "endpoint must start with http://".to_owned())?;
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.contains('/') || authority.contains('?') || authority.contains('#') {
        return Err("endpoint must not include path, query, or fragment".to_owned());
    }
    let addr: SocketAddr = authority.parse().map_err(|_| {
        "endpoint must be loopback IP literal 127.0.0.1:<port> or [::1]:<port>".to_owned()
    })?;
    let is_loopback = match addr.ip() {
        IpAddr::V4(ip) => ip == Ipv4Addr::LOCALHOST,
        IpAddr::V6(ip) => ip == Ipv6Addr::LOCALHOST,
    };
    if !is_loopback || addr.port() == 0 {
        return Err("endpoint must target 127.0.0.1:<port> or [::1]:<port>".to_owned());
    }
    let host_header = match addr.ip() {
        IpAddr::V4(ip) => format!("{ip}:{}", addr.port()),
        IpAddr::V6(ip) => format!("[{ip}]:{}", addr.port()),
    };
    Ok(LoopbackEndpoint { addr, host_header })
}

fn parse_positive_finite_f64(flag: &str, raw: &str) -> Result<f64, String> {
    let val = raw
        .parse::<f64>()
        .map_err(|_| format!("invalid {flag}: {raw}"))?;
    if !val.is_finite() || val <= 0.0 {
        return Err(format!("{flag} must be a positive finite number"));
    }
    Ok(val)
}

fn read_token_file(path: &PathBuf) -> Result<String, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read token file {}: {e}", path.display()))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(format!("invalid bearer token in {}", path.display()));
    }
    Ok(trimmed.to_owned())
}

fn json_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

enum PostOnceError {
    /// Idle keep-alive disconnect observed before receiving any response byte.
    IdleDisconnect(String),
    /// Non-retryable transport/framing failure (including mid-response cut-off).
    Hard(String),
}

struct HttpClient {
    endpoint: LoopbackEndpoint,
    bearer_token: String,
    stream: Option<TcpStream>,
}

struct HttpResponse {
    status: u16,
    body_bytes: usize,
    exceeded_read_cap: bool,
    body: Vec<u8>,
}

impl HttpClient {
    fn new(endpoint: LoopbackEndpoint, bearer_token: String) -> Self {
        Self {
            endpoint,
            bearer_token,
            stream: None,
        }
    }

    fn connect(&mut self) -> Result<(), String> {
        let stream = TcpStream::connect_timeout(&self.endpoint.addr, IO_TIMEOUT)
            .map_err(|e| format!("connect failed: {e}"))?;
        let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
        let _ = stream.set_nodelay(true);
        self.stream = Some(stream);
        Ok(())
    }

    /// Execute one JSON POST, returning `(response, retries_used)` or `(error, retries_used)`.
    ///
    /// Only an idle keep-alive disconnect on a reused connection before any
    /// response byte is retried once; retries are always accounted for and
    /// caller-measured latency spans the full duration including the retry.
    fn post_json(
        &mut self,
        path: &str,
        body: &str,
    ) -> Result<(HttpResponse, usize), (String, usize)> {
        let mut retries = 0usize;
        for attempt in 0..2 {
            let reused = self.stream.is_some();
            if !reused && let Err(err) = self.connect() {
                return Err((err, retries));
            }
            match self.post_once(path, body, reused) {
                Ok(resp) => return Ok((resp, retries)),
                Err(PostOnceError::IdleDisconnect(_)) if attempt == 0 && reused => {
                    self.stream = None;
                    retries += 1;
                }
                Err(PostOnceError::IdleDisconnect(err) | PostOnceError::Hard(err)) => {
                    self.stream = None;
                    return Err((err, retries));
                }
            }
        }
        Err(("unreachable".to_owned(), retries))
    }

    fn post_once(
        &mut self,
        path: &str,
        body: &str,
        reused: bool,
    ) -> Result<HttpResponse, PostOnceError> {
        let stream = self
            .stream
            .as_mut()
            .ok_or_else(|| PostOnceError::Hard("no stream".to_owned()))?;
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
            self.endpoint.host_header,
            self.bearer_token,
            body.len()
        );
        if let Err(e) = stream
            .write_all(req.as_bytes())
            .and_then(|_| stream.flush())
        {
            let msg = format!("write failed: {e}");
            return Err(if reused {
                PostOnceError::IdleDisconnect(msg)
            } else {
                PostOnceError::Hard(msg)
            });
        }

        let cloned = stream
            .try_clone()
            .map_err(|e| PostOnceError::Hard(format!("clone failed: {e}")))?;
        let mut reader = BufReader::new(cloned);

        let mut status_line = String::new();
        let n = match reader.read_line(&mut status_line) {
            Ok(n) => n,
            Err(e) => {
                let msg = format!("status read failed: {e}");
                return Err(if reused {
                    PostOnceError::IdleDisconnect(msg)
                } else {
                    PostOnceError::Hard(msg)
                });
            }
        };
        if n == 0 {
            let msg = "unexpected EOF reading status line".to_owned();
            return Err(if reused {
                PostOnceError::IdleDisconnect(msg)
            } else {
                PostOnceError::Hard(msg)
            });
        }
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| {
                PostOnceError::Hard(format!("malformed status line: {}", status_line.trim()))
            })?;

        let mut content_length: Option<usize> = None;
        let mut chunked = false;
        let mut close_after = false;
        loop {
            let mut line = String::new();
            let read = reader
                .read_line(&mut line)
                .map_err(|e| PostOnceError::Hard(format!("header read failed: {e}")))?;
            if read == 0 {
                return Err(PostOnceError::Hard("unexpected EOF in headers".to_owned()));
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let vl = v.trim();
                if kl == "content-length" {
                    content_length = vl.parse().ok();
                } else if kl == "transfer-encoding" && vl.to_ascii_lowercase().contains("chunked") {
                    chunked = true;
                } else if kl == "connection" && vl.eq_ignore_ascii_case("close") {
                    close_after = true;
                }
            }
        }

        let (body_bytes, exceeded_read_cap, resp_body) = if chunked {
            read_chunked_bounded(&mut reader, RESPONSE_READ_CAP).map_err(PostOnceError::Hard)?
        } else if let Some(len) = content_length {
            if len > RESPONSE_READ_CAP {
                self.stream = None;
                return Ok(HttpResponse {
                    status,
                    body_bytes: len,
                    exceeded_read_cap: true,
                    body: Vec::new(),
                });
            }
            let mut buf = vec![0u8; len];
            reader
                .read_exact(&mut buf)
                .map_err(|e| PostOnceError::Hard(format!("body read failed: {e}")))?;
            (len, false, buf)
        } else {
            close_after = true;
            let mut total = 0usize;
            let mut buf = [0u8; 8192];
            let mut exceeded = false;
            let mut collected = Vec::new();
            loop {
                let got = reader
                    .read(&mut buf)
                    .map_err(|e| PostOnceError::Hard(format!("eof body read failed: {e}")))?;
                if got == 0 {
                    break;
                }
                total = total.saturating_add(got);
                if total > RESPONSE_READ_CAP {
                    exceeded = true;
                    break;
                }
                collected.extend_from_slice(&buf[..got]);
            }
            (total, exceeded, collected)
        };

        if close_after || exceeded_read_cap {
            self.stream = None;
        }
        Ok(HttpResponse {
            status,
            body_bytes,
            exceeded_read_cap,
            body: resp_body,
        })
    }
}

fn read_chunked_bounded<R: BufRead>(
    reader: &mut R,
    cap: usize,
) -> Result<(usize, bool, Vec<u8>), String> {
    let mut total = 0usize;
    let mut collected = Vec::new();
    loop {
        let mut size_line = String::new();
        let n = reader
            .read_line(&mut size_line)
            .map_err(|e| format!("chunk size read failed: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF in chunked response".to_owned());
        }
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| format!("invalid chunk size: {hex_part}"))?;
        if chunk_len == 0 {
            let mut crlf = String::new();
            let _ = reader.read_line(&mut crlf);
            return Ok((total, false, collected));
        }
        total = total.saturating_add(chunk_len);
        if total > cap {
            return Ok((total, true, Vec::new()));
        }
        let mut buf = vec![0u8; chunk_len];
        reader
            .read_exact(&mut buf)
            .map_err(|e| format!("chunk body read failed: {e}"))?;
        collected.extend_from_slice(&buf);
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|e| format!("chunk crlf read failed: {e}"))?;
    }
}

fn is_stub_item(obj: &serde_json::Map<String, Value>, allow_unreadable: bool) -> bool {
    let state_ok = matches!(obj.get("state").and_then(Value::as_str), Some("revoked"))
        || (allow_unreadable
            && matches!(obj.get("state").and_then(Value::as_str), Some("unreadable")));
    state_ok && obj.get("id").and_then(Value::as_str).is_some()
}

/// Validate that a `200 OK` view response body parses as JSON matching the
/// target view's envelope and item shape (`plan2:H1-04`, `plan2:H3-01`).
fn validate_view_response_shape(view_name: &str, raw_body: &[u8]) -> Result<(), &'static str> {
    let val: Value = serde_json::from_slice(raw_body).map_err(|_| "invalid_json")?;
    let obj = val.as_object().ok_or("non_object_root")?;
    if !obj.get("as_of_ms").is_some_and(Value::is_i64) {
        return Err("missing_as_of_ms");
    }
    let items = obj
        .get("items")
        .and_then(Value::as_array)
        .ok_or("missing_items_array")?;
    let next_cursor = obj.get("next_cursor").ok_or("missing_next_cursor")?;
    if !(next_cursor.is_null() || next_cursor.is_string()) {
        return Err("invalid_next_cursor");
    }

    match view_name {
        "view.candidate.diff" => {
            if !next_cursor.is_null() {
                return Err("single_page_view_has_cursor");
            }
            if !obj.get("candidate_id").is_some_and(Value::is_string) {
                return Err("missing_candidate_id");
            }
            if !obj.get("truncated").is_some_and(Value::is_boolean) {
                return Err("missing_truncated");
            }
            for key in ["bundle_digest", "parent_digest", "edit_manifest_digest"] {
                let field = obj.get(key).ok_or("missing_diff_digest_field")?;
                if !(field.is_null() || field.is_string()) {
                    return Err("invalid_diff_digest_field");
                }
            }
            for item in items {
                let it = item.as_object().ok_or("non_object_item")?;
                if !is_stub_item(it, false)
                    && !(it.get("path").is_some_and(Value::is_string)
                        && it.get("unified_diff").is_some_and(Value::is_string))
                {
                    return Err("invalid_diff_item");
                }
            }
        }
        "view.releases.chain" => {
            if !next_cursor.is_null() {
                return Err("single_page_view_has_cursor");
            }
            if !obj.get("truncated").is_some_and(Value::is_boolean) {
                return Err("missing_truncated");
            }
            let ptr = obj
                .get("pointer")
                .and_then(Value::as_object)
                .ok_or("missing_pointer")?;
            let active = ptr
                .get("active_release_id")
                .ok_or("missing_pointer_active")?;
            if !(active.is_null() || active.is_string()) {
                return Err("invalid_pointer_active");
            }
            let epoch = ptr.get("epoch").ok_or("missing_pointer_epoch")?;
            if !(epoch.is_null() || epoch.is_i64()) {
                return Err("invalid_pointer_epoch");
            }
            for item in items {
                let it = item.as_object().ok_or("non_object_item")?;
                if !is_stub_item(it, true)
                    && !(it.get("id").is_some_and(Value::is_string)
                        && it.get("candidate_id").is_some_and(Value::is_string)
                        && it.get("bundle_digest").is_some_and(Value::is_string))
                {
                    return Err("invalid_release_item");
                }
            }
        }
        "view.budget.summary" => {
            let binding = obj
                .get("routing_binding")
                .ok_or("missing_routing_binding")?;
            if !(binding.is_null() || binding.is_object()) {
                return Err("invalid_routing_binding");
            }
            for item in items {
                let it = item.as_object().ok_or("non_object_item")?;
                if !(it.get("billing_scope").is_some_and(Value::is_string)
                    && it.get("root_budget_id").is_some_and(Value::is_string))
                {
                    return Err("invalid_budget_item");
                }
            }
        }
        "view.findings.list" => {
            let trunc = obj
                .get("truncated_kinds")
                .and_then(Value::as_array)
                .ok_or("missing_truncated_kinds")?;
            if !trunc.iter().all(Value::is_string) {
                return Err("invalid_truncated_kinds");
            }
            for item in items {
                let it = item.as_object().ok_or("non_object_item")?;
                if !(it.get("finding_key").is_some_and(Value::is_string)
                    && it.get("kind").is_some_and(Value::is_string)
                    && it.get("severity").is_some_and(Value::is_string)
                    && it.get("acked").is_some_and(Value::is_boolean))
                {
                    return Err("invalid_finding_item");
                }
            }
        }
        "view.candidates.list" => {
            for item in items {
                let it = item.as_object().ok_or("non_object_item")?;
                if !is_stub_item(it, false)
                    && !(it.get("candidate_id").is_some_and(Value::is_string)
                        && it.get("state").is_some_and(Value::is_string))
                {
                    return Err("invalid_candidate_item");
                }
            }
        }
        "view.candidates.pending" => {
            for item in items {
                let it = item.as_object().ok_or("non_object_item")?;
                if !is_stub_item(it, false) && !it.get("candidate_id").is_some_and(Value::is_string)
                {
                    return Err("invalid_pending_candidate_item");
                }
            }
        }
        "view.reports.list" => {
            for item in items {
                let it = item.as_object().ok_or("non_object_item")?;
                if !is_stub_item(it, false)
                    && !(it.get("report_id").is_some_and(Value::is_string)
                        && it.get("record_kind").is_some_and(Value::is_string)
                        && it.get("report_kind").is_some_and(Value::is_string))
                {
                    return Err("invalid_report_item");
                }
            }
        }
        "view.skills.list" => {
            for item in items {
                let it = item.as_object().ok_or("non_object_item")?;
                if !is_stub_item(it, false)
                    && !(it.get("skill_id").is_some_and(Value::is_string)
                        && it.get("digest").is_some_and(Value::is_string)
                        && it.get("content_bytes").is_some_and(Value::is_i64))
                {
                    return Err("invalid_skill_item");
                }
            }
        }
        "view.skills.search" => {
            for item in items {
                let it = item.as_object().ok_or("non_object_item")?;
                if !(it.get("skill_id").is_some_and(Value::is_string)
                    && it.get("score").is_some_and(Value::is_i64))
                {
                    return Err("invalid_skill_search_item");
                }
            }
        }
        "view.jobs.list" => {
            for item in items {
                let it = item.as_object().ok_or("non_object_item")?;
                if !(it.get("job_id").is_some_and(Value::is_string)
                    && it.get("operation").is_some_and(Value::is_string)
                    && it.get("state").is_some_and(Value::is_string))
                {
                    return Err("invalid_job_item");
                }
            }
        }
        _ => return Err("unknown_view"),
    }
    Ok(())
}

/// Validate a Phase-1 `/v1/tools/prepare` response and extract `(run_id, snapshot_id)`.
fn parse_prepare_response(raw_body: &[u8]) -> Result<(String, String), &'static str> {
    let val: Value = serde_json::from_slice(raw_body).map_err(|_| "invalid_json")?;
    let run = val
        .as_object()
        .and_then(|obj| obj.get("run"))
        .and_then(Value::as_object)
        .ok_or("missing_run_object")?;
    let run_id = run
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("missing_run_id")?
        .to_owned();
    let snapshot_id = run
        .get("snapshot_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("missing_snapshot_id")?
        .to_owned();
    Ok((run_id, snapshot_id))
}

fn validate_json_object(raw_body: &[u8]) -> Result<(), &'static str> {
    let val: Value = serde_json::from_slice(raw_body).map_err(|_| "invalid_json")?;
    if !val.is_object() {
        return Err("non_object_root");
    }
    Ok(())
}

fn view_request_body(
    spec: ViewSpec,
    page_size: Option<usize>,
    profile_id: &str,
    candidate_id: &str,
    query: &str,
) -> String {
    let ps = page_size
        .map(|n| format!("\"page_size\":{n}"))
        .unwrap_or_default();
    let join = |fields: &[String]| format!("{{{}}}", fields.join(","));
    let mut fields: Vec<String> = Vec::new();
    match spec.name {
        "view.candidate.diff" => {
            fields.push(format!("\"candidate_id\":{}", json_escape(candidate_id)));
        }
        "view.releases.chain" | "view.skills.list" => {
            fields.push(format!("\"profile_id\":{}", json_escape(profile_id)));
        }
        "view.skills.search" => {
            fields.push(format!("\"profile_id\":{}", json_escape(profile_id)));
            fields.push(format!("\"query\":{}", json_escape(query)));
        }
        _ => {}
    }
    if !ps.is_empty() {
        fields.push(ps);
    }
    join(&fields)
}

/// Nearest-rank percentile in milliseconds; failures count as `+inf` (`plan2:D-45`).
/// Uses exact integer ceiling `ceil(total * pct / 100)` so floating-point
/// rounding can never shift a rank boundary.
fn nearest_rank_ms(latencies_ms: &[f64], failures: usize, pct: usize) -> f64 {
    let total = latencies_ms.len().saturating_add(failures);
    if total == 0 {
        return f64::NAN;
    }
    let rank = total.saturating_mul(pct).div_ceil(100);
    let idx = rank.saturating_sub(1);
    if idx >= latencies_ms.len() {
        return f64::INFINITY;
    }
    let mut sorted = latencies_ms.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    sorted[idx]
}

fn finite_json_ms(val: f64) -> Value {
    if val.is_finite() {
        let rounded = (val * 1_000.0).round() / 1_000.0;
        serde_json::Number::from_f64(rounded).map_or(Value::Null, Value::Number)
    } else {
        Value::Null
    }
}

struct ViewsArgs {
    endpoint: LoopbackEndpoint,
    observer_token: String,
    stage: Stage,
    requests: usize,
    profile_id: String,
    candidate_id: String,
    query: String,
    p99_limit_ms: f64,
}

#[derive(Debug, Clone)]
struct ViewsStats {
    stage: Stage,
    views_count: usize,
    requests: usize,
    successes: usize,
    failures: usize,
    shape_violations: usize,
    response_size_violations: usize,
    retries: usize,
    page_size_mix_balanced: bool,
    max_response_bytes: usize,
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    max_ms: f64,
}

struct MixedViewSync {
    ready_lock: Mutex<bool>,
    ready_cv: Condvar,
    mixed_done: AtomicBool,
    views_exited: AtomicBool,
    started: AtomicUsize,
    completed: AtomicUsize,
}

impl MixedViewSync {
    fn new() -> Self {
        Self {
            ready_lock: Mutex::new(false),
            ready_cv: Condvar::new(),
            mixed_done: AtomicBool::new(false),
            views_exited: AtomicBool::new(false),
            started: AtomicUsize::new(0),
            completed: AtomicUsize::new(0),
        }
    }

    fn mark_ready(&self) {
        if let Ok(mut ready) = self.ready_lock.lock()
            && !*ready
        {
            *ready = true;
            self.ready_cv.notify_all();
        }
    }

    fn mark_exited(&self) {
        self.views_exited.store(true, Ordering::Release);
        if let Ok(_guard) = self.ready_lock.lock() {
            self.ready_cv.notify_all();
        }
    }
}

struct FlagOnDrop<'a>(&'a AtomicBool);

impl Drop for FlagOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

struct ExitOnDrop<'a>(&'a MixedViewSync);

impl Drop for ExitOnDrop<'_> {
    fn drop(&mut self) {
        self.0.mark_exited();
    }
}

fn run_views_workload(args: &ViewsArgs, sync: Option<&MixedViewSync>) -> ViewsStats {
    let _exit_guard = sync.map(ExitOnDrop);
    let views: &[ViewSpec] = match args.stage {
        Stage::H1 => &H1_VIEWS,
        Stage::H3 => &H3_VIEWS,
    };
    let mut client = HttpClient::new(args.endpoint.clone(), args.observer_token.clone());
    let mut latencies_ms = Vec::with_capacity(args.requests);
    let mut failures = 0usize;
    let mut shape_violations = 0usize;
    let mut response_size_violations = 0usize;
    let mut retries = 0usize;
    let mut max_response_bytes = 0usize;
    let mut page_counts: Vec<(usize, usize)> = vec![(0, 0); views.len()];

    let mut i = 0usize;
    loop {
        let should_stop = match sync {
            None => i >= args.requests,
            Some(s) => i >= args.requests && s.mixed_done.load(Ordering::Acquire),
        };
        if should_stop {
            break;
        }
        if let Some(s) = sync {
            s.started.fetch_add(1, Ordering::Release);
        }
        let view_idx = i % views.len();
        let round = i / views.len();
        let spec = views[view_idx];
        let page_size = spec.max_page.map(|max_ps| {
            if round.is_multiple_of(2) {
                page_counts[view_idx].0 += 1;
                DEFAULT_PAGE_SIZE
            } else {
                page_counts[view_idx].1 += 1;
                max_ps
            }
        });
        let body = view_request_body(
            spec,
            page_size,
            &args.profile_id,
            &args.candidate_id,
            &args.query,
        );
        let path = format!("/v1/manage/{}", spec.name);
        let start = Instant::now();
        match client.post_json(&path, &body) {
            Ok((resp, req_retries)) => {
                retries = retries.saturating_add(req_retries);
                let elapsed_ms = start.elapsed().as_secs_f64() * 1_000.0;
                max_response_bytes = max_response_bytes.max(resp.body_bytes);
                let size_bad = resp.exceeded_read_cap || resp.body_bytes > RESPONSE_MAX_BYTES;
                if size_bad {
                    response_size_violations += 1;
                }
                if resp.status != 200 || size_bad {
                    failures += 1;
                } else if validate_view_response_shape(spec.name, &resp.body).is_err() {
                    shape_violations += 1;
                    failures += 1;
                } else {
                    latencies_ms.push(elapsed_ms);
                }
            }
            Err((_, req_retries)) => {
                retries = retries.saturating_add(req_retries);
                failures += 1;
            }
        }
        i += 1;
        if let Some(s) = sync {
            s.completed.fetch_add(1, Ordering::Release);
            if i == 1 {
                s.mark_ready();
            }
        }
    }

    let page_size_mix_balanced = views.iter().enumerate().all(|(idx, spec)| {
        if spec.max_page.is_none() {
            true
        } else {
            let (def_n, max_n) = page_counts[idx];
            def_n > 0 && max_n > 0 && def_n.abs_diff(max_n) <= 1
        }
    });

    let p50_ms = nearest_rank_ms(&latencies_ms, failures, 50);
    let p95_ms = nearest_rank_ms(&latencies_ms, failures, 95);
    let p99_ms = nearest_rank_ms(&latencies_ms, failures, 99);
    let max_ms = if latencies_ms.is_empty() && failures == 0 {
        f64::NAN
    } else if failures > 0 {
        f64::INFINITY
    } else {
        latencies_ms.iter().copied().fold(0.0_f64, |a, b| a.max(b))
    };

    ViewsStats {
        stage: args.stage,
        views_count: views.len(),
        requests: i,
        successes: latencies_ms.len(),
        failures,
        shape_violations,
        response_size_violations,
        retries,
        page_size_mix_balanced,
        max_response_bytes,
        p50_ms,
        p95_ms,
        p99_ms,
        max_ms,
    }
}

#[derive(Debug, Clone)]
struct MixedPassStats {
    requests: usize,
    prepare_samples: usize,
    failures: usize,
    shape_violations: usize,
    retries: usize,
    prepare_p95_ms: f64,
}

fn run_mixed_pass(
    endpoint: &LoopbackEndpoint,
    agent_token: &str,
    requests: usize,
    pass_tag: &str,
) -> MixedPassStats {
    let mut client = HttpClient::new(endpoint.clone(), agent_token.to_owned());
    let mut prepare_latencies = Vec::new();
    let mut prepare_failures = 0usize;
    let mut total_failures = 0usize;
    let mut shape_violations = 0usize;
    let mut retries = 0usize;
    let mut last_run_id = format!("bench-m-{pass_tag}-0");
    let mut last_snapshot_id = "none".to_owned();

    // Phase-1 mixed workload ratio prepare:feedback:propose:inspect = 4:2:1:1 (`plan2:D-45`).
    // Distinct `pass_tag` values prevent the concurrent pass from replaying baseline keys.
    for i in 0..requests {
        let slot = i % 8;
        let key_idx = i % 300;
        let req_key = format!("bench-m-{pass_tag}-{key_idx}");
        let (path, body, is_prepare) = match slot {
            0..=3 => (
                "/v1/tools/prepare",
                format!(
                    r#"{{"request_key":{},"goal":"bench mixed prepare","capabilities":[]}}"#,
                    json_escape(&req_key)
                ),
                true,
            ),
            4 | 5 => (
                "/v1/tools/feedback",
                format!(
                    r#"{{"request_key":{},"run_id":{},"outcome":"success","details":"bench mixed"}}"#,
                    json_escape(&format!("fb-{pass_tag}-{i}")),
                    json_escape(&last_run_id)
                ),
                false,
            ),
            6 => (
                "/v1/tools/propose",
                format!(
                    r#"{{"request_key":{},"run_id":{},"kind":"skill","parent_snapshot":{},"hypothesis":"bench","applicability":"bench","counterexample":"none","content":"bench"}}"#,
                    json_escape(&format!("pr-{pass_tag}-{i}")),
                    json_escape(&last_run_id),
                    json_escape(&last_snapshot_id)
                ),
                false,
            ),
            _ => (
                "/v1/tools/inspect",
                format!(r#"{{"kind":"run","id":{}}}"#, json_escape(&last_run_id)),
                false,
            ),
        };
        let start = Instant::now();
        match client.post_json(path, &body) {
            Ok((resp, req_retries)) => {
                retries = retries.saturating_add(req_retries);
                let elapsed_ms = start.elapsed().as_secs_f64() * 1_000.0;
                if !(200..300).contains(&resp.status) || resp.exceeded_read_cap {
                    total_failures += 1;
                    if is_prepare {
                        prepare_failures += 1;
                    }
                } else if is_prepare {
                    match parse_prepare_response(&resp.body) {
                        Ok((id, snap)) => {
                            last_run_id = id;
                            last_snapshot_id = snap;
                            prepare_latencies.push(elapsed_ms);
                        }
                        Err(_) => {
                            shape_violations += 1;
                            total_failures += 1;
                            prepare_failures += 1;
                        }
                    }
                } else if validate_json_object(&resp.body).is_err() {
                    shape_violations += 1;
                    total_failures += 1;
                }
            }
            Err((_, req_retries)) => {
                retries = retries.saturating_add(req_retries);
                total_failures += 1;
                if is_prepare {
                    prepare_failures += 1;
                }
            }
        }
    }

    let prepare_samples = prepare_latencies.len().saturating_add(prepare_failures);
    let prepare_p95_ms = nearest_rank_ms(&prepare_latencies, prepare_failures, 95);
    MixedPassStats {
        requests,
        prepare_samples,
        failures: total_failures,
        shape_violations,
        retries,
        prepare_p95_ms,
    }
}

#[derive(Debug, PartialEq)]
struct ViewsEvaluation {
    insufficient_samples: bool,
    thresholds_met: bool,
    failure_reasons: Vec<&'static str>,
}

fn evaluate_views_thresholds(stats: &ViewsStats, p99_limit_ms: f64) -> ViewsEvaluation {
    let insufficient_samples = stats.requests < MIN_VIEW_REQUESTS;
    let mut reasons = Vec::new();
    if insufficient_samples {
        reasons.push("insufficient_samples");
    }
    if !stats.page_size_mix_balanced {
        reasons.push("page_size_mix_unbalanced");
    }
    if stats.failures > 0 {
        reasons.push("view_failures");
    }
    if stats.shape_violations > 0 {
        reasons.push("shape_violations");
    }
    if stats.response_size_violations > 0 || stats.max_response_bytes > RESPONSE_MAX_BYTES {
        reasons.push("response_size_violations");
    }
    if !stats.p99_ms.is_finite() || stats.p99_ms > p99_limit_ms {
        reasons.push("p99_exceeded");
    }
    ViewsEvaluation {
        insufficient_samples,
        thresholds_met: reasons.is_empty(),
        failure_reasons: reasons,
    }
}

#[derive(Debug, PartialEq)]
struct MixedEvaluation {
    insufficient_samples: bool,
    degradation_pct: Option<f64>,
    degradation_status: &'static str,
    thresholds_met: bool,
    failure_reasons: Vec<&'static str>,
}

#[allow(clippy::too_many_arguments)]
fn evaluate_mixed_thresholds(
    view_stats: &ViewsStats,
    baseline: &MixedPassStats,
    concurrent: &MixedPassStats,
    baseline_isolated: bool,
    views_covered_mixed: bool,
    p99_limit_ms: f64,
    prepare_p95_limit_ms: f64,
    max_degradation_pct: f64,
) -> MixedEvaluation {
    let insufficient_samples = view_stats.requests < MIN_VIEW_REQUESTS
        || baseline.requests < MIN_MIXED_REQUESTS
        || concurrent.requests < MIN_MIXED_REQUESTS
        || baseline.prepare_samples == 0
        || concurrent.prepare_samples == 0;

    let mut reasons = Vec::new();
    if insufficient_samples {
        reasons.push("insufficient_samples");
    }
    if !view_stats.page_size_mix_balanced {
        reasons.push("page_size_mix_unbalanced");
    }
    if !baseline_isolated {
        reasons.push("baseline_not_isolated");
    }
    if !views_covered_mixed {
        reasons.push("views_did_not_cover_mixed");
    }
    if view_stats.failures > 0 {
        reasons.push("view_failures");
    }
    if view_stats.shape_violations > 0 {
        reasons.push("view_shape_violations");
    }
    if view_stats.response_size_violations > 0 || view_stats.max_response_bytes > RESPONSE_MAX_BYTES
    {
        reasons.push("response_size_violations");
    }
    if baseline.failures + concurrent.failures > 0 {
        reasons.push("mixed_failures");
    }
    if baseline.shape_violations + concurrent.shape_violations > 0 {
        reasons.push("mixed_shape_violations");
    }
    if !view_stats.p99_ms.is_finite() || view_stats.p99_ms > p99_limit_ms {
        reasons.push("p99_exceeded");
    }
    if !concurrent.prepare_p95_ms.is_finite() || concurrent.prepare_p95_ms > prepare_p95_limit_ms {
        reasons.push("prepare_p95_exceeded");
    }

    let can_measure_degradation = !insufficient_samples
        && baseline_isolated
        && views_covered_mixed
        && baseline.failures == 0
        && concurrent.failures == 0
        && baseline.prepare_p95_ms.is_finite()
        && baseline.prepare_p95_ms > 0.0
        && concurrent.prepare_p95_ms.is_finite();

    let (degradation_pct, degradation_status) = if can_measure_degradation {
        let pct = ((concurrent.prepare_p95_ms - baseline.prepare_p95_ms) / baseline.prepare_p95_ms)
            * 100.0;
        if !pct.is_finite() {
            reasons.push("degradation_not_measured");
            (None, "not_measured")
        } else if pct > max_degradation_pct {
            reasons.push("degradation_exceeded");
            (Some(pct), "exceeded")
        } else {
            (Some(pct), "within_limit")
        }
    } else {
        reasons.push("degradation_not_measured");
        (None, "not_measured")
    };

    MixedEvaluation {
        insufficient_samples,
        degradation_pct,
        degradation_status,
        thresholds_met: reasons.is_empty(),
        failure_reasons: reasons,
    }
}

fn next_flag_value(args: &[String], idx: &mut usize, flag: &str) -> Result<String, String> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn parse_stage(raw: &str) -> Result<Stage, String> {
    match raw {
        "h1" => Ok(Stage::H1),
        "h3" => Ok(Stage::H3),
        other => Err(format!("unsupported --stage {other} (expected h1 or h3)")),
    }
}

fn run_views_cmd(args: &[String]) -> Result<ExitCode, String> {
    let mut endpoint_raw: Option<String> = None;
    let mut token_file: Option<PathBuf> = None;
    let mut stage = Stage::H3;
    let mut requests = DEFAULT_VIEW_REQUESTS;
    let mut profile_id = "default".to_owned();
    let mut candidate_id = "cand-1".to_owned();
    let mut query = "skill".to_owned();
    let mut p99_limit_ms = DEFAULT_P99_LIMIT_MS;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--endpoint" => endpoint_raw = Some(next_flag_value(args, &mut i, "--endpoint")?),
            "--observer-token-file" => {
                token_file = Some(PathBuf::from(next_flag_value(
                    args,
                    &mut i,
                    "--observer-token-file",
                )?))
            }
            "--stage" => stage = parse_stage(&next_flag_value(args, &mut i, "--stage")?)?,
            "--requests" => {
                let raw = next_flag_value(args, &mut i, "--requests")?;
                requests = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --requests: {raw}"))?;
                if requests == 0 {
                    return Err("--requests must be >= 1".to_owned());
                }
            }
            "--profile-id" => profile_id = next_flag_value(args, &mut i, "--profile-id")?,
            "--candidate-id" => candidate_id = next_flag_value(args, &mut i, "--candidate-id")?,
            "--query" => query = next_flag_value(args, &mut i, "--query")?,
            "--p99-limit-ms" => {
                let raw = next_flag_value(args, &mut i, "--p99-limit-ms")?;
                p99_limit_ms = parse_positive_finite_f64("--p99-limit-ms", &raw)?;
            }
            other => return Err(format!("unknown flag: {other}")),
        }
        i += 1;
    }

    let endpoint =
        parse_loopback_endpoint(&endpoint_raw.ok_or_else(|| "missing --endpoint".to_owned())?)?;
    let observer_token =
        read_token_file(&token_file.ok_or_else(|| "missing --observer-token-file".to_owned())?)?;

    let parsed = ViewsArgs {
        endpoint,
        observer_token,
        stage,
        requests,
        profile_id,
        candidate_id,
        query,
        p99_limit_ms,
    };
    let stats = run_views_workload(&parsed, None);
    let eval = evaluate_views_thresholds(&stats, parsed.p99_limit_ms);

    let report = json!({
        "report_kind": "views_benchmark",
        "contract_verdict": "not_evaluated",
        "thresholds_met": eval.thresholds_met,
        "failure_reasons": eval.failure_reasons,
        "stage": stats.stage.as_str(),
        "views_count": stats.views_count,
        "requests": stats.requests,
        "min_view_requests": MIN_VIEW_REQUESTS,
        "insufficient_samples": eval.insufficient_samples,
        "page_size_mix_balanced": stats.page_size_mix_balanced,
        "successes": stats.successes,
        "failures": stats.failures,
        "shape_violations": stats.shape_violations,
        "response_size_violations": stats.response_size_violations,
        "retries": stats.retries,
        "max_response_bytes": stats.max_response_bytes,
        "p50_ms": finite_json_ms(stats.p50_ms),
        "p95_ms": finite_json_ms(stats.p95_ms),
        "p99_ms": finite_json_ms(stats.p99_ms),
        "max_ms": finite_json_ms(stats.max_ms),
        "thresholds": {
            "p99_limit_ms": finite_json_ms(parsed.p99_limit_ms),
            "response_max_bytes_limit": RESPONSE_MAX_BYTES,
            "min_view_requests": MIN_VIEW_REQUESTS,
        },
        "environment": {
            "debug_build": cfg!(debug_assertions),
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
        },
    });
    println!("{report}");

    Ok(if eval.thresholds_met {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn run_mixed_cmd(args: &[String]) -> Result<ExitCode, String> {
    let mut endpoint_raw: Option<String> = None;
    let mut baseline_endpoint_raw: Option<String> = None;
    let mut obs_file: Option<PathBuf> = None;
    let mut agent_file: Option<PathBuf> = None;
    let mut baseline_agent_file: Option<PathBuf> = None;
    let mut stage = Stage::H3;
    let mut view_requests = DEFAULT_VIEW_REQUESTS;
    let mut mixed_requests = DEFAULT_MIXED_REQUESTS;
    let mut profile_id = "default".to_owned();
    let mut candidate_id = "cand-1".to_owned();
    let mut query = "skill".to_owned();
    let mut p99_limit_ms = DEFAULT_P99_LIMIT_MS;
    let mut prepare_p95_limit_ms = DEFAULT_PREPARE_P95_LIMIT_MS;
    let mut max_degradation_pct = DEFAULT_MAX_DEGRADATION_PCT;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--endpoint" => endpoint_raw = Some(next_flag_value(args, &mut i, "--endpoint")?),
            "--baseline-endpoint" => {
                baseline_endpoint_raw = Some(next_flag_value(args, &mut i, "--baseline-endpoint")?)
            }
            "--observer-token-file" => {
                obs_file = Some(PathBuf::from(next_flag_value(
                    args,
                    &mut i,
                    "--observer-token-file",
                )?))
            }
            "--agent-token-file" => {
                agent_file = Some(PathBuf::from(next_flag_value(
                    args,
                    &mut i,
                    "--agent-token-file",
                )?))
            }
            "--baseline-agent-token-file" => {
                baseline_agent_file = Some(PathBuf::from(next_flag_value(
                    args,
                    &mut i,
                    "--baseline-agent-token-file",
                )?))
            }
            "--stage" => stage = parse_stage(&next_flag_value(args, &mut i, "--stage")?)?,
            "--view-requests" => {
                let raw = next_flag_value(args, &mut i, "--view-requests")?;
                view_requests = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --view-requests: {raw}"))?;
                if view_requests == 0 {
                    return Err("--view-requests must be >= 1".to_owned());
                }
            }
            "--mixed-requests" => {
                let raw = next_flag_value(args, &mut i, "--mixed-requests")?;
                mixed_requests = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --mixed-requests: {raw}"))?;
                if mixed_requests == 0 {
                    return Err("--mixed-requests must be >= 1".to_owned());
                }
            }
            "--profile-id" => profile_id = next_flag_value(args, &mut i, "--profile-id")?,
            "--candidate-id" => candidate_id = next_flag_value(args, &mut i, "--candidate-id")?,
            "--query" => query = next_flag_value(args, &mut i, "--query")?,
            "--p99-limit-ms" => {
                let raw = next_flag_value(args, &mut i, "--p99-limit-ms")?;
                p99_limit_ms = parse_positive_finite_f64("--p99-limit-ms", &raw)?;
            }
            "--prepare-p95-limit-ms" => {
                let raw = next_flag_value(args, &mut i, "--prepare-p95-limit-ms")?;
                prepare_p95_limit_ms = parse_positive_finite_f64("--prepare-p95-limit-ms", &raw)?;
            }
            "--max-degradation-pct" => {
                let raw = next_flag_value(args, &mut i, "--max-degradation-pct")?;
                max_degradation_pct = parse_positive_finite_f64("--max-degradation-pct", &raw)?;
            }
            other => return Err(format!("unknown flag: {other}")),
        }
        i += 1;
    }

    let endpoint =
        parse_loopback_endpoint(&endpoint_raw.ok_or_else(|| "missing --endpoint".to_owned())?)?;
    let baseline_endpoint = match baseline_endpoint_raw {
        Some(raw) => parse_loopback_endpoint(&raw)?,
        None => endpoint.clone(),
    };
    let baseline_isolated = baseline_endpoint.addr != endpoint.addr;
    let observer_token =
        read_token_file(&obs_file.ok_or_else(|| "missing --observer-token-file".to_owned())?)?;
    let agent_token =
        read_token_file(&agent_file.ok_or_else(|| "missing --agent-token-file".to_owned())?)?;
    let baseline_agent_token = match baseline_agent_file {
        Some(path) => read_token_file(&path)?,
        None => agent_token.clone(),
    };

    // 1. Baseline mixed workload without concurrent views (distinct request keys).
    let baseline = run_mixed_pass(
        &baseline_endpoint,
        &baseline_agent_token,
        mixed_requests,
        "base",
    );

    // 2. Concurrent mixed workload + Observer views covering the full mixed pass.
    let sync = Arc::new(MixedViewSync::new());
    let views_args = ViewsArgs {
        endpoint: endpoint.clone(),
        observer_token,
        stage,
        requests: view_requests,
        profile_id,
        candidate_id,
        query,
        p99_limit_ms,
    };
    let sync_bg = Arc::clone(&sync);
    let view_handle = thread::spawn(move || run_views_workload(&views_args, Some(&sync_bg)));

    let views_started_before_mixed = {
        let guard = sync.ready_lock.lock().unwrap();
        let (ready, _) = sync
            .ready_cv
            .wait_timeout_while(guard, IO_TIMEOUT, |r| {
                !*r && !sync.views_exited.load(Ordering::Acquire)
            })
            .unwrap();
        *ready && !sync.views_exited.load(Ordering::Acquire)
    };
    let views_before_mixed = sync.completed.load(Ordering::Acquire);
    let concurrent = {
        let _done_guard = FlagOnDrop(&sync.mixed_done);
        run_mixed_pass(&endpoint, &agent_token, mixed_requests, "conc")
    };
    let views_alive_at_mixed_end = !sync.views_exited.load(Ordering::Acquire);
    let views_after_mixed = sync.completed.load(Ordering::Acquire);
    let views_started_after_mixed = sync.started.load(Ordering::Acquire);
    let views_completed_during_mixed = views_after_mixed.saturating_sub(views_before_mixed);
    let views_active_during_mixed =
        views_completed_during_mixed > 0 || views_started_after_mixed > views_before_mixed;

    let view_stats = view_handle
        .join()
        .map_err(|_| "views worker thread panicked".to_owned())?;
    let views_covered_mixed = views_started_before_mixed
        && views_alive_at_mixed_end
        && views_active_during_mixed
        && view_stats.successes > 0;

    let eval = evaluate_mixed_thresholds(
        &view_stats,
        &baseline,
        &concurrent,
        baseline_isolated,
        views_covered_mixed,
        p99_limit_ms,
        prepare_p95_limit_ms,
        max_degradation_pct,
    );

    let report = json!({
        "report_kind": "mixed_benchmark",
        "contract_verdict": "not_evaluated",
        "thresholds_met": eval.thresholds_met,
        "failure_reasons": eval.failure_reasons,
        "stage": view_stats.stage.as_str(),
        "views_count": view_stats.views_count,
        "view_requests_target": view_requests,
        "view_requests_completed": view_stats.requests,
        "mixed_requests": concurrent.requests,
        "baseline_prepare_samples": baseline.prepare_samples,
        "concurrent_prepare_samples": concurrent.prepare_samples,
        "insufficient_samples": eval.insufficient_samples,
        "page_size_mix_balanced": view_stats.page_size_mix_balanced,
        "baseline_isolated": baseline_isolated,
        "views_covered_mixed": views_covered_mixed,
        "views_completed_during_mixed": views_completed_during_mixed,
        "view_failures": view_stats.failures,
        "view_shape_violations": view_stats.shape_violations,
        "view_retries": view_stats.retries,
        "mixed_failures": baseline.failures + concurrent.failures,
        "mixed_shape_violations": baseline.shape_violations + concurrent.shape_violations,
        "mixed_retries": baseline.retries + concurrent.retries,
        "response_size_violations": view_stats.response_size_violations,
        "max_view_response_bytes": view_stats.max_response_bytes,
        "views_p50_ms": finite_json_ms(view_stats.p50_ms),
        "views_p95_ms": finite_json_ms(view_stats.p95_ms),
        "views_p99_ms": finite_json_ms(view_stats.p99_ms),
        "baseline_prepare_p95_ms": finite_json_ms(baseline.prepare_p95_ms),
        "concurrent_prepare_p95_ms": finite_json_ms(concurrent.prepare_p95_ms),
        "degradation_pct": eval.degradation_pct.map_or(Value::Null, finite_json_ms),
        "degradation_status": eval.degradation_status,
        "thresholds": {
            "p99_limit_ms": finite_json_ms(p99_limit_ms),
            "response_max_bytes_limit": RESPONSE_MAX_BYTES,
            "prepare_p95_limit_ms": finite_json_ms(prepare_p95_limit_ms),
            "max_degradation_pct": finite_json_ms(max_degradation_pct),
            "min_view_requests": MIN_VIEW_REQUESTS,
            "min_mixed_requests": MIN_MIXED_REQUESTS,
        },
        "environment": {
            "debug_build": cfg!(debug_assertions),
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
        },
    });
    println!("{report}");

    Ok(if eval.thresholds_met {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if matches!(args.first().map(String::as_str), Some("capacity")) {
        return capacity::run().await;
    }
    let result = match args.first().map(String::as_str) {
        Some("views") => run_views_cmd(&args[1..]),
        Some("mixed") => run_mixed_cmd(&args[1..]),
        _ => Err("usage: rsia-bench <capacity|views|mixed> [flags]".to_owned()),
    };
    match result {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("rsia-bench: {msg}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_views_stats(requests: usize, p99_ms: f64) -> ViewsStats {
        ViewsStats {
            stage: Stage::H3,
            views_count: 10,
            requests,
            successes: requests,
            failures: 0,
            shape_violations: 0,
            response_size_violations: 0,
            retries: 0,
            page_size_mix_balanced: true,
            max_response_bytes: 512,
            p50_ms: p99_ms * 0.5,
            p95_ms: p99_ms * 0.9,
            p99_ms,
            max_ms: p99_ms,
        }
    }

    fn sample_mixed_stats(requests: usize, prepare_p95_ms: f64) -> MixedPassStats {
        MixedPassStats {
            requests,
            prepare_samples: requests / 2,
            failures: 0,
            shape_violations: 0,
            retries: 0,
            prepare_p95_ms,
        }
    }

    #[test]
    fn nearest_rank_p99_exact_boundaries_and_failures_as_infinity() {
        // 1. Unsorted 1..=100: exact rank 50, 95, 99.
        let mut s100: Vec<f64> = (1..=100).rev().map(|i| i as f64).collect();
        assert_eq!(nearest_rank_ms(&s100, 0, 50), 50.0);
        assert_eq!(nearest_rank_ms(&s100, 0, 95), 95.0);
        assert_eq!(nearest_rank_ms(&s100, 0, 99), 99.0);
        s100.sort_by(|a, b| a.total_cmp(b));
        // 98 successes + 2 failures => 100 total, 99th rank falls into failures (+inf).
        assert!(nearest_rank_ms(&s100[..98], 2, 99).is_infinite());
        // 99 successes + 1 failure => 99th rank is still 99.0.
        assert_eq!(nearest_rank_ms(&s100[..99], 1, 99), 99.0);

        // 2. Non-multiple-of-100 size N=101: kills floor (99.0) and off-by-one +1 (101.0).
        let s101: Vec<f64> = (1..=101).map(|i| i as f64).collect();
        assert_eq!(nearest_rank_ms(&s101, 0, 50), 51.0);
        assert_eq!(nearest_rank_ms(&s101, 0, 95), 96.0);
        assert_eq!(nearest_rank_ms(&s101, 0, 99), 100.0);

        // 3. N=300 and N=1,000 exact ranks (no float rounding drift).
        let s300: Vec<f64> = (1..=300).map(|i| i as f64).collect();
        assert_eq!(nearest_rank_ms(&s300, 0, 99), 297.0);
        let s1000: Vec<f64> = (1..=1_000).map(|i| i as f64).collect();
        assert_eq!(nearest_rank_ms(&s1000, 0, 50), 500.0);
        assert_eq!(nearest_rank_ms(&s1000, 0, 95), 950.0);
        assert_eq!(nearest_rank_ms(&s1000, 0, 99), 990.0);
        assert_eq!(nearest_rank_ms(&s1000[..990], 10, 99), 990.0);
        assert!(nearest_rank_ms(&s1000[..989], 11, 99).is_infinite());

        // 4. Empty sample set returns NaN (never 0.0).
        assert!(nearest_rank_ms(&[], 0, 99).is_nan());
    }

    #[test]
    fn parse_positive_finite_f64_rejects_inf_nan_zero_and_negative() {
        assert_eq!(parse_positive_finite_f64("--x", "200").unwrap(), 200.0);
        assert_eq!(parse_positive_finite_f64("--x", "0.5").unwrap(), 0.5);
        for bad in [
            "inf", "+inf", "-inf", "Infinity", "NaN", "nan", "0", "-0.0", "-1", "abc",
        ] {
            assert!(
                parse_positive_finite_f64("--x", bad).is_err(),
                "must reject {bad}"
            );
        }
    }

    #[test]
    fn evaluate_mixed_thresholds_gates_degradation_zero_baseline_coverage_and_samples() {
        let views = sample_views_stats(1_000, 50.0);
        let base = sample_mixed_stats(2_000, 100.0);
        let conc_ok = sample_mixed_stats(2_000, 110.0);
        let ok = evaluate_mixed_thresholds(&views, &base, &conc_ok, true, true, 200.0, 500.0, 10.0);
        assert!(ok.thresholds_met);
        assert_eq!(ok.degradation_status, "within_limit");
        assert_eq!(ok.degradation_pct, Some(10.0));

        // 1. Degradation > 10% MUST fail even when prepare_p95 <= 500ms.
        let conc_slow = sample_mixed_stats(2_000, 110.5);
        let deg =
            evaluate_mixed_thresholds(&views, &base, &conc_slow, true, true, 200.0, 500.0, 10.0);
        assert!(!deg.thresholds_met);
        assert_eq!(deg.degradation_status, "exceeded");
        assert!(deg.failure_reasons.contains(&"degradation_exceeded"));

        // 2. Baseline 0.0 / NaN / Inf / 0 samples -> degradation not measured, NEVER 0%, NEVER met.
        for bad_base in [
            sample_mixed_stats(2_000, 0.0),
            sample_mixed_stats(2_000, f64::NAN),
            sample_mixed_stats(2_000, f64::INFINITY),
            MixedPassStats {
                prepare_samples: 0,
                ..sample_mixed_stats(2_000, 100.0)
            },
        ] {
            let res = evaluate_mixed_thresholds(
                &views, &bad_base, &conc_ok, true, true, 200.0, 500.0, 10.0,
            );
            assert!(!res.thresholds_met);
            assert_eq!(res.degradation_pct, None);
            assert_eq!(res.degradation_status, "not_measured");
            assert!(res.failure_reasons.contains(&"degradation_not_measured"));
        }

        // 3. Views did not cover mixed pass -> fails and degradation not measured.
        let uncovered =
            evaluate_mixed_thresholds(&views, &base, &conc_ok, true, false, 200.0, 500.0, 10.0);
        assert!(!uncovered.thresholds_met);
        assert_eq!(uncovered.degradation_pct, None);
        assert_eq!(uncovered.degradation_status, "not_measured");
        assert!(
            uncovered
                .failure_reasons
                .contains(&"views_did_not_cover_mixed")
        );

        // 4. Shared endpoint (not isolated) -> fails and degradation not measured.
        let shared =
            evaluate_mixed_thresholds(&views, &base, &conc_ok, false, true, 200.0, 500.0, 10.0);
        assert!(!shared.thresholds_met);
        assert_eq!(shared.degradation_pct, None);
        assert!(shared.failure_reasons.contains(&"baseline_not_isolated"));

        // 5. Insufficient samples -> fails and marks insufficient_samples.
        let small_views = sample_views_stats(999, 50.0);
        let small = evaluate_mixed_thresholds(
            &small_views,
            &base,
            &conc_ok,
            true,
            true,
            200.0,
            500.0,
            10.0,
        );
        assert!(!small.thresholds_met);
        assert!(small.insufficient_samples);
        assert_eq!(small.degradation_pct, None);
        assert!(small.failure_reasons.contains(&"insufficient_samples"));
    }

    #[test]
    fn validate_view_response_shape_checks_all_ten_views_and_rejects_malformed_payloads() {
        let paged_empty = br#"{"as_of_ms":1700000000000,"items":[],"next_cursor":null}"#;
        for name in [
            "view.candidates.list",
            "view.candidates.pending",
            "view.reports.list",
            "view.skills.list",
            "view.skills.search",
            "view.jobs.list",
        ] {
            assert!(
                validate_view_response_shape(name, paged_empty).is_ok(),
                "{name}"
            );
        }
        assert!(validate_view_response_shape(
            "view.candidate.diff",
            br#"{"as_of_ms":1,"candidate_id":"c1","bundle_digest":null,"parent_digest":null,"edit_manifest_digest":null,"items":[],"next_cursor":null,"truncated":false}"#
        )
        .is_ok());
        assert!(validate_view_response_shape(
            "view.releases.chain",
            br#"{"as_of_ms":1,"items":[],"next_cursor":null,"pointer":{"active_release_id":null,"epoch":null},"truncated":false}"#
        )
        .is_ok());
        assert!(
            validate_view_response_shape(
                "view.budget.summary",
                br#"{"as_of_ms":1,"items":[],"next_cursor":null,"routing_binding":null}"#
            )
            .is_ok()
        );
        assert!(
            validate_view_response_shape(
                "view.findings.list",
                br#"{"as_of_ms":1,"items":[],"next_cursor":null,"truncated_kinds":[]}"#
            )
            .is_ok()
        );

        // Reject malformed JSON, missing view-specific fields, and wrong item types.
        assert!(validate_view_response_shape("view.jobs.list", b"{not-json").is_err());
        assert!(validate_view_response_shape("view.findings.list", paged_empty).is_err());
        assert!(validate_view_response_shape("view.budget.summary", paged_empty).is_err());
        assert!(validate_view_response_shape("view.candidate.diff", paged_empty).is_err());
        assert!(validate_view_response_shape("view.releases.chain", paged_empty).is_err());
        assert!(
            validate_view_response_shape(
                "view.jobs.list",
                br#"{"as_of_ms":1,"items":[{"wrong_key":1}],"next_cursor":null}"#
            )
            .is_err()
        );
    }

    #[test]
    fn parse_loopback_endpoint_allows_v4_v6_and_rejects_non_loopback() {
        let v4 = parse_loopback_endpoint("http://127.0.0.1:7788").unwrap();
        assert_eq!(v4.host_header, "127.0.0.1:7788");
        let v6 = parse_loopback_endpoint("http://[::1]:7788/").unwrap();
        assert_eq!(v6.host_header, "[::1]:7788");

        for bad in [
            "https://127.0.0.1:7788",
            "http://localhost:7788",
            "http://192.168.1.2:7788",
            "http://127.0.0.1:0",
            "http://127.0.0.1:7788/v1",
        ] {
            assert!(parse_loopback_endpoint(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn json_escape_handles_quotes_backslashes_and_controls() {
        assert_eq!(
            json_escape("a\"b\\c\n\t\x01"),
            "\"a\\\"b\\\\c\\n\\t\\u0001\""
        );
    }

    #[test]
    fn parse_prepare_response_extracts_run_and_snapshot_ids() {
        let sample = br#"{"run":{"id":"run-abc123","snapshot_id":"snap-def456","goal":"g"}}"#;
        assert_eq!(
            parse_prepare_response(sample).unwrap(),
            ("run-abc123".to_owned(), "snap-def456".to_owned())
        );
        assert!(parse_prepare_response(br#"{"run_id":"only-flat"}"#).is_err());
        assert!(parse_prepare_response(b"not-json").is_err());
    }
}
