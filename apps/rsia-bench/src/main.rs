//! Benchmark runner for RSIAgent workloads (`plan2:A1-20`, `plan2:D-45`,
//! `plan2:H1-07`, `plan2:H3-03`, `plan2:MT-02`).
//!
//! `views` and `mixed` communicate strictly over loopback HTTP against a
//! running `rsia serve` instance and never open a SQLite data directory
//! (`plan2:AM-43`). They report raw measurements and whether configured
//! measurement thresholds were satisfied (`thresholds_met`), while always
//! marking `"contract_verdict": "not_evaluated"` because authoritative contract
//! verdicts belong to the full `plan2:D-45` benchmark suite. `capacity`
//! benchmarks exact capacity counts on ephemeral temporary stores.

#![forbid(unsafe_code)]

mod capacity;
mod mixed;

use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

pub(crate) const RESPONSE_MAX_BYTES: usize = 448 * 1024;
const RESPONSE_READ_CAP: usize = 512 * 1024;
const DEFAULT_PAGE_SIZE: usize = 25;
const MIN_VIEW_REQUESTS: usize = 1_000;
const DEFAULT_VIEW_REQUESTS: usize = MIN_VIEW_REQUESTS;
const DEFAULT_P99_LIMIT_MS: f64 = 200.0;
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
pub(crate) struct LoopbackEndpoint {
    addr: SocketAddr,
    host_header: String,
}

pub(crate) fn parse_loopback_endpoint(raw: &str) -> Result<LoopbackEndpoint, String> {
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

pub(crate) fn parse_positive_finite_f64(flag: &str, raw: &str) -> Result<f64, String> {
    let val = raw
        .parse::<f64>()
        .map_err(|_| format!("invalid {flag}: {raw}"))?;
    if !val.is_finite() || val <= 0.0 {
        return Err(format!("{flag} must be a positive finite number"));
    }
    Ok(val)
}

pub(crate) fn read_token_file(path: &Path) -> Result<String, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read token file {}: {e}", path.display()))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(format!("invalid bearer token in {}", path.display()));
    }
    Ok(trimmed.to_owned())
}

pub(crate) fn json_escape(value: &str) -> String {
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

pub(crate) struct HttpClient {
    endpoint: LoopbackEndpoint,
    bearer_token: String,
    stream: Option<TcpStream>,
}

pub(crate) struct HttpResponse {
    pub(crate) status: u16,
    pub(crate) body_bytes: usize,
    pub(crate) exceeded_read_cap: bool,
    pub(crate) body: Vec<u8>,
}

impl HttpClient {
    pub(crate) fn new(endpoint: LoopbackEndpoint, bearer_token: String) -> Self {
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

    /// Execute one JSON GET, returning `(response, retries_used)` or `(error, retries_used)`.
    pub(crate) fn get_json(
        &mut self,
        path: &str,
    ) -> Result<(HttpResponse, usize), (String, usize)> {
        self.request_with_retry("GET", path, None)
    }

    /// Execute one JSON POST, returning `(response, retries_used)` or `(error, retries_used)`.
    ///
    /// Only an idle keep-alive disconnect on a reused connection before any
    /// response byte is retried once; retries are always accounted for and
    /// caller-measured latency spans the full duration including the retry.
    pub(crate) fn post_json(
        &mut self,
        path: &str,
        body: &str,
    ) -> Result<(HttpResponse, usize), (String, usize)> {
        self.request_with_retry("POST", path, Some(body))
    }

    fn request_with_retry(
        &mut self,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> Result<(HttpResponse, usize), (String, usize)> {
        let mut retries = 0usize;
        for attempt in 0..2 {
            let reused = self.stream.is_some();
            if !reused && let Err(err) = self.connect() {
                return Err((err, retries));
            }
            match self.request_once(method, path, body, reused) {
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

    fn request_once(
        &mut self,
        method: &str,
        path: &str,
        body: Option<&str>,
        reused: bool,
    ) -> Result<HttpResponse, PostOnceError> {
        let stream = self
            .stream
            .as_mut()
            .ok_or_else(|| PostOnceError::Hard("no stream".to_owned()))?;
        let req = match body {
            Some(payload) => format!(
                "{method} {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{payload}",
                self.endpoint.host_header,
                self.bearer_token,
                payload.len()
            ),
            None => format!(
                "{method} {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nConnection: keep-alive\r\n\r\n",
                self.endpoint.host_header, self.bearer_token
            ),
        };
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
/// target view's envelope and item shape (`plan2:H1-04`, `plan2:H3-01`),
/// returning the number of items present in `items`.
fn validate_view_response_shape(view_name: &str, raw_body: &[u8]) -> Result<usize, &'static str> {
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
    Ok(items.len())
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
pub(crate) fn nearest_rank_ms(latencies_ms: &[f64], failures: usize, pct: usize) -> f64 {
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

pub(crate) fn finite_json_ms(val: f64) -> Value {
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
    empty_views: Vec<&'static str>,
    empty_view_responses: usize,
    retries: usize,
    page_size_mix_balanced: bool,
    max_response_bytes: usize,
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    max_ms: f64,
}

fn run_views_workload(args: &ViewsArgs) -> ViewsStats {
    let views: &[ViewSpec] = match args.stage {
        Stage::H1 => &H1_VIEWS,
        Stage::H3 => &H3_VIEWS,
    };
    let mut client = HttpClient::new(args.endpoint.clone(), args.observer_token.clone());
    let mut latencies_ms = Vec::with_capacity(args.requests);
    let mut failures = 0usize;
    let mut shape_violations = 0usize;
    let mut response_size_violations = 0usize;
    let mut empty_views: BTreeSet<&'static str> = BTreeSet::new();
    let mut empty_view_responses = 0usize;
    let mut retries = 0usize;
    let mut max_response_bytes = 0usize;
    let mut page_counts: Vec<(usize, usize)> = vec![(0, 0); views.len()];

    for i in 0..args.requests {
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
                } else {
                    match validate_view_response_shape(spec.name, &resp.body) {
                        Ok(item_count) => {
                            if item_count == 0 {
                                empty_views.insert(spec.name);
                                empty_view_responses += 1;
                            }
                            latencies_ms.push(elapsed_ms);
                        }
                        Err(_) => {
                            shape_violations += 1;
                            failures += 1;
                        }
                    }
                }
            }
            Err((_, req_retries)) => {
                retries = retries.saturating_add(req_retries);
                failures += 1;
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
        requests: args.requests,
        successes: latencies_ms.len(),
        failures,
        shape_violations,
        response_size_violations,
        empty_views: empty_views.into_iter().collect(),
        empty_view_responses,
        retries,
        page_size_mix_balanced,
        max_response_bytes,
        p50_ms,
        p95_ms,
        p99_ms,
        max_ms,
    }
}

#[derive(Debug, PartialEq)]
struct ViewsEvaluation {
    insufficient_samples: bool,
    thresholds_met: bool,
    failure_reasons: Vec<String>,
}

fn evaluate_views_thresholds(stats: &ViewsStats, p99_limit_ms: f64) -> ViewsEvaluation {
    let insufficient_samples = stats.requests < MIN_VIEW_REQUESTS;
    let mut reasons = Vec::new();
    if insufficient_samples {
        reasons.push("insufficient_samples".to_owned());
    }
    if !stats.page_size_mix_balanced {
        reasons.push("page_size_mix_unbalanced".to_owned());
    }
    if stats.failures > 0 {
        reasons.push("view_failures".to_owned());
    }
    if stats.shape_violations > 0 {
        reasons.push("shape_violations".to_owned());
    }
    if stats.response_size_violations > 0 || stats.max_response_bytes > RESPONSE_MAX_BYTES {
        reasons.push("response_size_violations".to_owned());
    }
    for view_name in &stats.empty_views {
        reasons.push(format!("empty_view:{view_name}"));
    }
    if !stats.p99_ms.is_finite() || stats.p99_ms > p99_limit_ms {
        reasons.push("p99_exceeded".to_owned());
    }
    ViewsEvaluation {
        insufficient_samples,
        thresholds_met: reasons.is_empty(),
        failure_reasons: reasons,
    }
}

pub(crate) fn next_flag_value(
    args: &[String],
    idx: &mut usize,
    flag: &str,
) -> Result<String, String> {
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
    let stats = run_views_workload(&parsed);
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
        "empty_views": stats.empty_views,
        "empty_view_responses": stats.empty_view_responses,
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

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if matches!(args.first().map(String::as_str), Some("capacity")) {
        return capacity::run().await;
    }
    if matches!(args.first().map(String::as_str), Some("cas")) {
        return rsia_bench::cas::run(&args[1..]).await;
    }
    let result = match args.first().map(String::as_str) {
        Some("views") => run_views_cmd(&args[1..]),
        Some("mixed") => mixed::run_mixed_cmd(&args[1..]),
        _ => Err("usage: rsia-bench <capacity|views|mixed|cas> [flags]".to_owned()),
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
            empty_views: Vec::new(),
            empty_view_responses: 0,
            retries: 0,
            page_size_mix_balanced: true,
            max_response_bytes: 512,
            p50_ms: p99_ms * 0.5,
            p95_ms: p99_ms * 0.9,
            p99_ms,
            max_ms: p99_ms,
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
    fn evaluate_views_thresholds_rejects_empty_views_samples_p99_and_size_violations() {
        let ok = evaluate_views_thresholds(&sample_views_stats(1_000, 50.0), 200.0);
        assert!(ok.thresholds_met);
        assert!(ok.failure_reasons.is_empty());

        // Any empty view MUST fail thresholds_met and name each empty view in failure_reasons.
        let with_empty = ViewsStats {
            empty_views: vec!["view.findings.list", "view.jobs.list"],
            empty_view_responses: 4,
            ..sample_views_stats(1_000, 50.0)
        };
        let empty_eval = evaluate_views_thresholds(&with_empty, 200.0);
        assert!(!empty_eval.thresholds_met);
        assert_eq!(
            empty_eval.failure_reasons,
            vec![
                "empty_view:view.findings.list".to_owned(),
                "empty_view:view.jobs.list".to_owned(),
            ]
        );

        let small = evaluate_views_thresholds(&sample_views_stats(999, 50.0), 200.0);
        assert!(!small.thresholds_met);
        assert!(small.insufficient_samples);
        assert!(
            small
                .failure_reasons
                .iter()
                .any(|r| r == "insufficient_samples")
        );

        let slow = evaluate_views_thresholds(&sample_views_stats(1_000, 200.1), 200.0);
        assert!(!slow.thresholds_met);
        assert!(slow.failure_reasons.iter().any(|r| r == "p99_exceeded"));

        let big = evaluate_views_thresholds(
            &ViewsStats {
                max_response_bytes: RESPONSE_MAX_BYTES + 1,
                ..sample_views_stats(1_000, 50.0)
            },
            200.0,
        );
        assert!(!big.thresholds_met);
        assert!(
            big.failure_reasons
                .iter()
                .any(|r| r == "response_size_violations")
        );
    }

    #[test]
    fn validate_view_response_shape_checks_all_ten_views_and_returns_item_counts() {
        let paged_empty = br#"{"as_of_ms":1700000000000,"items":[],"next_cursor":null}"#;
        for name in [
            "view.candidates.list",
            "view.candidates.pending",
            "view.reports.list",
            "view.skills.list",
            "view.skills.search",
            "view.jobs.list",
        ] {
            assert_eq!(
                validate_view_response_shape(name, paged_empty),
                Ok(0),
                "{name}"
            );
        }
        assert_eq!(
            validate_view_response_shape(
                "view.candidate.diff",
                br#"{"as_of_ms":1,"candidate_id":"c1","bundle_digest":null,"parent_digest":null,"edit_manifest_digest":null,"items":[],"next_cursor":null,"truncated":false}"#
            ),
            Ok(0)
        );
        assert_eq!(
            validate_view_response_shape(
                "view.releases.chain",
                br#"{"as_of_ms":1,"items":[],"next_cursor":null,"pointer":{"active_release_id":null,"epoch":null},"truncated":false}"#
            ),
            Ok(0)
        );
        assert_eq!(
            validate_view_response_shape(
                "view.budget.summary",
                br#"{"as_of_ms":1,"items":[],"next_cursor":null,"routing_binding":null}"#
            ),
            Ok(0)
        );
        assert_eq!(
            validate_view_response_shape(
                "view.findings.list",
                br#"{"as_of_ms":1,"items":[],"next_cursor":null,"truncated_kinds":[]}"#
            ),
            Ok(0)
        );
        assert_eq!(
            validate_view_response_shape(
                "view.jobs.list",
                br#"{"as_of_ms":1,"items":[{"job_id":"j1","operation":"cleanup.continue","state":"succeeded"}],"next_cursor":null}"#
            ),
            Ok(1)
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
}
