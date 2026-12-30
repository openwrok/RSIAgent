//! Benchmark runner for RSIAgent workloads (`plan2:A1-20`, `plan2:D-45`,
//! `plan2:H1-07`, `plan2:H3-03`).
//!
//! `views` and `mixed` communicate strictly over loopback HTTP against a
//! running `rsia serve` instance and never open a SQLite data directory
//! (`plan2:AM-43`). `capacity` benchmarks exact capacity counts on ephemeral
//! temporary stores.

#![forbid(unsafe_code)]

mod capacity;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

const RESPONSE_MAX_BYTES: usize = 448 * 1024;
const RESPONSE_READ_CAP: usize = 512 * 1024;
const DEFAULT_PAGE_SIZE: usize = 25;
const DEFAULT_VIEW_REQUESTS: usize = 1_000;
const DEFAULT_MIXED_REQUESTS: usize = 2_000;
const DEFAULT_P99_LIMIT_MS: f64 = 200.0;
const DEFAULT_PREPARE_P95_LIMIT_MS: f64 = 500.0;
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

struct HttpClient {
    endpoint: LoopbackEndpoint,
    bearer_token: String,
    stream: Option<TcpStream>,
}

const BODY_PREVIEW_CAP: usize = 4096;

struct HttpResponse {
    status: u16,
    body_bytes: usize,
    exceeded_read_cap: bool,
    body_preview: Vec<u8>,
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

    fn post_json(&mut self, path: &str, body: &str) -> Result<HttpResponse, String> {
        for attempt in 0..2 {
            if self.stream.is_none() {
                self.connect()?;
            }
            match self.post_once(path, body) {
                Ok(resp) => return Ok(resp),
                Err(_) if attempt == 0 => {
                    self.stream = None;
                }
                Err(err) => {
                    self.stream = None;
                    return Err(err);
                }
            }
        }
        Err("unreachable".to_owned())
    }

    fn post_once(&mut self, path: &str, body: &str) -> Result<HttpResponse, String> {
        let stream = self.stream.as_mut().ok_or_else(|| "no stream".to_owned())?;
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
            self.endpoint.host_header,
            self.bearer_token,
            body.len()
        );
        stream
            .write_all(req.as_bytes())
            .map_err(|e| format!("write failed: {e}"))?;
        stream.flush().map_err(|e| format!("flush failed: {e}"))?;

        let cloned = stream
            .try_clone()
            .map_err(|e| format!("clone failed: {e}"))?;
        let mut reader = BufReader::new(cloned);

        let mut status_line = String::new();
        let n = reader
            .read_line(&mut status_line)
            .map_err(|e| format!("status read failed: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF reading status line".to_owned());
        }
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("malformed status line: {}", status_line.trim()))?;

        let mut content_length: Option<usize> = None;
        let mut chunked = false;
        let mut close_after = false;
        loop {
            let mut line = String::new();
            let read = reader
                .read_line(&mut line)
                .map_err(|e| format!("header read failed: {e}"))?;
            if read == 0 {
                return Err("unexpected EOF in headers".to_owned());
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

        let (body_bytes, exceeded_read_cap, body_preview) = if chunked {
            read_chunked_bounded(&mut reader, RESPONSE_READ_CAP)?
        } else if let Some(len) = content_length {
            if len > RESPONSE_READ_CAP {
                self.stream = None;
                return Ok(HttpResponse {
                    status,
                    body_bytes: len,
                    exceeded_read_cap: true,
                    body_preview: Vec::new(),
                });
            }
            let mut buf = vec![0u8; len];
            reader
                .read_exact(&mut buf)
                .map_err(|e| format!("body read failed: {e}"))?;
            let preview_len = len.min(BODY_PREVIEW_CAP);
            (len, false, buf[..preview_len].to_vec())
        } else {
            close_after = true;
            let mut total = 0usize;
            let mut buf = [0u8; 8192];
            let mut exceeded = false;
            let mut preview = Vec::new();
            loop {
                let got = reader
                    .read(&mut buf)
                    .map_err(|e| format!("eof body read failed: {e}"))?;
                if got == 0 {
                    break;
                }
                if preview.len() < BODY_PREVIEW_CAP {
                    let take = got.min(BODY_PREVIEW_CAP - preview.len());
                    preview.extend_from_slice(&buf[..take]);
                }
                total = total.saturating_add(got);
                if total > RESPONSE_READ_CAP {
                    exceeded = true;
                    break;
                }
            }
            (total, exceeded, preview)
        };

        if close_after || exceeded_read_cap {
            self.stream = None;
        }
        Ok(HttpResponse {
            status,
            body_bytes,
            exceeded_read_cap,
            body_preview,
        })
    }
}

fn read_chunked_bounded<R: BufRead>(
    reader: &mut R,
    cap: usize,
) -> Result<(usize, bool, Vec<u8>), String> {
    let mut total = 0usize;
    let mut preview = Vec::new();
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
            return Ok((total, false, preview));
        }
        total = total.saturating_add(chunk_len);
        if total > cap {
            return Ok((total, true, preview));
        }
        let mut buf = vec![0u8; chunk_len];
        reader
            .read_exact(&mut buf)
            .map_err(|e| format!("chunk body read failed: {e}"))?;
        if preview.len() < BODY_PREVIEW_CAP {
            let take = chunk_len.min(BODY_PREVIEW_CAP - preview.len());
            preview.extend_from_slice(&buf[..take]);
        }
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|e| format!("chunk crlf read failed: {e}"))?;
    }
}

/// Extract a simple ASCII JSON string field `"<key>":"<value>"` from a response preview.
fn extract_json_string_field(body: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let start = body.find(&needle)? + needle.len();
    let rest = body[start..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => out.push(chars.next()?),
            other => out.push(other),
        }
    }
    None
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
fn nearest_rank_ms(latencies_ms: &[f64], failures: usize, pct: f64) -> f64 {
    let total = latencies_ms.len() + failures;
    if total == 0 {
        return 0.0;
    }
    let rank = ((pct / 100.0) * (total as f64)).ceil() as usize;
    let idx = rank.saturating_sub(1);
    if idx >= latencies_ms.len() {
        return f64::INFINITY;
    }
    let mut sorted = latencies_ms.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    sorted[idx]
}

fn format_ms(val: f64) -> String {
    if val.is_finite() {
        format!("{val:.3}")
    } else {
        "null".to_owned()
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

struct ViewsStats {
    stage: Stage,
    views_count: usize,
    requests: usize,
    failures: usize,
    response_size_violations: usize,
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
    let mut response_size_violations = 0usize;
    let mut max_response_bytes = 0usize;

    for i in 0..args.requests {
        let view_idx = i % views.len();
        let round = i / views.len();
        let spec = views[view_idx];
        let page_size = spec.max_page.map(|max_ps| {
            if round.is_multiple_of(2) {
                DEFAULT_PAGE_SIZE
            } else {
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
            Ok(resp) => {
                let elapsed_ms = start.elapsed().as_secs_f64() * 1_000.0;
                max_response_bytes = max_response_bytes.max(resp.body_bytes);
                let size_bad = resp.exceeded_read_cap || resp.body_bytes > RESPONSE_MAX_BYTES;
                if size_bad {
                    response_size_violations += 1;
                }
                if resp.status != 200 || size_bad {
                    failures += 1;
                } else {
                    latencies_ms.push(elapsed_ms);
                }
            }
            Err(_) => {
                failures += 1;
            }
        }
    }

    let p50_ms = nearest_rank_ms(&latencies_ms, failures, 50.0);
    let p95_ms = nearest_rank_ms(&latencies_ms, failures, 95.0);
    let p99_ms = nearest_rank_ms(&latencies_ms, failures, 99.0);
    let max_ms = if failures > 0 {
        f64::INFINITY
    } else {
        latencies_ms.iter().copied().fold(0.0_f64, |a, b| a.max(b))
    };

    ViewsStats {
        stage: args.stage,
        views_count: views.len(),
        requests: args.requests,
        failures,
        response_size_violations,
        max_response_bytes,
        p50_ms,
        p95_ms,
        p99_ms,
        max_ms,
    }
}

struct MixedPassStats {
    requests: usize,
    failures: usize,
    prepare_p95_ms: f64,
}

fn run_mixed_pass(
    endpoint: &LoopbackEndpoint,
    agent_token: &str,
    requests: usize,
) -> MixedPassStats {
    let mut client = HttpClient::new(endpoint.clone(), agent_token.to_owned());
    let mut prepare_latencies = Vec::new();
    let mut prepare_failures = 0usize;
    let mut total_failures = 0usize;
    let mut last_run_id = "bench-m-0-0".to_owned();
    let mut last_snapshot_id = "none".to_owned();

    // Phase-1 mixed workload ratio prepare:feedback:propose:inspect = 4:2:1:1 (`plan2:D-45`).
    for i in 0..requests {
        let slot = i % 8;
        let key_idx = i % 300;
        let req_key = format!("bench-m-0-{key_idx}");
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
                    json_escape(&format!("fb-{i}")),
                    json_escape(&last_run_id)
                ),
                false,
            ),
            6 => (
                "/v1/tools/propose",
                format!(
                    r#"{{"request_key":{},"run_id":{},"kind":"skill","parent_snapshot":{},"hypothesis":"bench","applicability":"bench","counterexample":"none","content":"bench"}}"#,
                    json_escape(&format!("pr-{i}")),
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
            Ok(resp) if (200..300).contains(&resp.status) => {
                if is_prepare {
                    prepare_latencies.push(start.elapsed().as_secs_f64() * 1_000.0);
                    if let Ok(preview) = std::str::from_utf8(&resp.body_preview) {
                        if let Some(id) = extract_json_string_field(preview, "id") {
                            last_run_id = id;
                        }
                        if let Some(snap) = extract_json_string_field(preview, "snapshot_id") {
                            last_snapshot_id = snap;
                        }
                    }
                }
            }
            _ => {
                total_failures += 1;
                if is_prepare {
                    prepare_failures += 1;
                }
            }
        }
    }

    let prepare_p95_ms = nearest_rank_ms(&prepare_latencies, prepare_failures, 95.0);
    MixedPassStats {
        requests,
        failures: total_failures,
        prepare_p95_ms,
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
                p99_limit_ms = raw
                    .parse::<f64>()
                    .map_err(|_| format!("invalid --p99-limit-ms: {raw}"))?;
                if !p99_limit_ms.is_finite() || p99_limit_ms <= 0.0 {
                    return Err("--p99-limit-ms must be positive finite".to_owned());
                }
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
    let passed = stats.failures == 0
        && stats.response_size_violations == 0
        && stats.max_response_bytes <= RESPONSE_MAX_BYTES
        && stats.p99_ms.is_finite()
        && stats.p99_ms <= parsed.p99_limit_ms;

    println!(
        "{{\"report_kind\":\"views_benchmark\",\"stage\":\"{}\",\"views_count\":{},\"requests\":{},\"failures\":{},\"response_size_violations\":{},\"max_response_bytes\":{},\"response_max_bytes_limit\":{},\"p50_ms\":{},\"p95_ms\":{},\"p99_ms\":{},\"max_ms\":{},\"p99_limit_ms\":{},\"passed\":{}}}",
        stats.stage.as_str(),
        stats.views_count,
        stats.requests,
        stats.failures,
        stats.response_size_violations,
        stats.max_response_bytes,
        RESPONSE_MAX_BYTES,
        format_ms(stats.p50_ms),
        format_ms(stats.p95_ms),
        format_ms(stats.p99_ms),
        format_ms(stats.max_ms),
        format_ms(parsed.p99_limit_ms),
        passed
    );

    Ok(if passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn run_mixed_cmd(args: &[String]) -> Result<ExitCode, String> {
    let mut endpoint_raw: Option<String> = None;
    let mut obs_file: Option<PathBuf> = None;
    let mut agent_file: Option<PathBuf> = None;
    let mut stage = Stage::H3;
    let mut view_requests = DEFAULT_VIEW_REQUESTS;
    let mut mixed_requests = DEFAULT_MIXED_REQUESTS;
    let mut profile_id = "default".to_owned();
    let mut candidate_id = "cand-1".to_owned();
    let mut query = "skill".to_owned();
    let mut p99_limit_ms = DEFAULT_P99_LIMIT_MS;
    let mut prepare_p95_limit_ms = DEFAULT_PREPARE_P95_LIMIT_MS;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--endpoint" => endpoint_raw = Some(next_flag_value(args, &mut i, "--endpoint")?),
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
                p99_limit_ms = raw
                    .parse::<f64>()
                    .map_err(|_| format!("invalid --p99-limit-ms: {raw}"))?;
            }
            "--prepare-p95-limit-ms" => {
                let raw = next_flag_value(args, &mut i, "--prepare-p95-limit-ms")?;
                prepare_p95_limit_ms = raw
                    .parse::<f64>()
                    .map_err(|_| format!("invalid --prepare-p95-limit-ms: {raw}"))?;
            }
            other => return Err(format!("unknown flag: {other}")),
        }
        i += 1;
    }

    let endpoint =
        parse_loopback_endpoint(&endpoint_raw.ok_or_else(|| "missing --endpoint".to_owned())?)?;
    let observer_token =
        read_token_file(&obs_file.ok_or_else(|| "missing --observer-token-file".to_owned())?)?;
    let agent_token =
        read_token_file(&agent_file.ok_or_else(|| "missing --agent-token-file".to_owned())?)?;

    // 1. Baseline mixed workload without concurrent views.
    let baseline = run_mixed_pass(&endpoint, &agent_token, mixed_requests);

    // 2. Concurrent mixed workload + Observer views workload.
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
    let view_handle = thread::spawn(move || run_views_workload(&views_args));
    let concurrent = run_mixed_pass(&endpoint, &agent_token, mixed_requests);
    let view_stats = view_handle
        .join()
        .map_err(|_| "views worker thread panicked".to_owned())?;

    let degradation_pct = if baseline.prepare_p95_ms > 0.0
        && baseline.prepare_p95_ms.is_finite()
        && concurrent.prepare_p95_ms.is_finite()
    {
        ((concurrent.prepare_p95_ms - baseline.prepare_p95_ms) / baseline.prepare_p95_ms) * 100.0
    } else {
        0.0
    };
    let mixed_failures = baseline.failures + concurrent.failures;
    let passed = view_stats.failures == 0
        && view_stats.response_size_violations == 0
        && mixed_failures == 0
        && view_stats.p99_ms.is_finite()
        && view_stats.p99_ms <= p99_limit_ms
        && concurrent.prepare_p95_ms.is_finite()
        && concurrent.prepare_p95_ms <= prepare_p95_limit_ms;

    println!(
        "{{\"report_kind\":\"mixed_benchmark\",\"stage\":\"{}\",\"views_count\":{},\"view_requests\":{},\"mixed_requests\":{},\"view_failures\":{},\"mixed_failures\":{},\"response_size_violations\":{},\"max_view_response_bytes\":{},\"views_p99_ms\":{},\"baseline_prepare_p95_ms\":{},\"concurrent_prepare_p95_ms\":{},\"degradation_pct\":{},\"passed\":{}}}",
        view_stats.stage.as_str(),
        view_stats.views_count,
        view_stats.requests,
        concurrent.requests,
        view_stats.failures,
        mixed_failures,
        view_stats.response_size_violations,
        view_stats.max_response_bytes,
        format_ms(view_stats.p99_ms),
        format_ms(baseline.prepare_p95_ms),
        format_ms(concurrent.prepare_p95_ms),
        format_ms(degradation_pct),
        passed
    );

    Ok(if passed {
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

    #[test]
    fn nearest_rank_p99_treats_failures_as_infinity() {
        let mut samples = Vec::new();
        for i in 1..=100 {
            samples.push(i as f64);
        }
        assert_eq!(nearest_rank_ms(&samples, 0, 50.0), 50.0);
        assert_eq!(nearest_rank_ms(&samples, 0, 95.0), 95.0);
        assert_eq!(nearest_rank_ms(&samples, 0, 99.0), 99.0);
        // 98 successes + 2 failures => 100 total, 99th rank falls into failures (+inf).
        assert!(nearest_rank_ms(&samples[..98], 2, 99.0).is_infinite());
        // 99 successes + 1 failure => 99th rank is still 99.0; 100th would be +inf.
        assert_eq!(nearest_rank_ms(&samples[..99], 1, 99.0), 99.0);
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
    fn extract_json_string_field_parses_prepared_run_fields() {
        let sample = r#"{"run":{"id":"run-abc123","snapshot_id":"snap-def456","goal":"g"}}"#;
        assert_eq!(
            extract_json_string_field(sample, "id").as_deref(),
            Some("run-abc123")
        );
        assert_eq!(
            extract_json_string_field(sample, "snapshot_id").as_deref(),
            Some("snap-def456")
        );
        assert_eq!(extract_json_string_field(sample, "missing"), None);
    }
}
