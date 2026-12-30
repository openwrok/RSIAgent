//! MCP stdio server that forwards the four bounded RSIA model tools to
//! `rsia serve` over loopback HTTP with cancellation propagation and strict
//! duplicate-key frame validation (plan2:MT-05, plan2:MT-07, plan2:MT-09,
//! plan2:AM-54, plan2:D-106, plan2:RV-88).

use crate::bridge::startup::{
    BridgeConfig, BridgeError, ExpectedHealthIdentity, SelectedBank, VerifiedStartup,
    refresh_active_bank_epoch, reject_duplicate_json_keys, startup_check,
};
use crate::scope;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, Implementation, ListToolsResult,
    PaginatedRequestParams, ServerCapabilities, ServerConfig,
};
use rmcp::service::RequestContext;
use rmcp::{RoleServer, ServerHandler, ServiceExt};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

/// Maximum newline-delimited JSON-RPC frame accepted on bridge stdin (64 KiB),
/// matching `evo-mcp`.
pub const MCP_MAX_FRAME_BYTES: usize = 64 * 1024;

/// Maximum HTTP tool response body size accepted from `rsia serve` (1 MiB).
const MAX_TOOL_RESPONSE_BYTES: usize = 1024 * 1024;

/// Connect timeout for forwarded loopback HTTP tool calls.
const TOOL_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// Callback invoked for structured bridge stderr diagnostics.
pub type StderrSink = Arc<dyn Fn(&str) + Send + Sync>;

/// Loopback MCP stdio server backed by a running `rsia serve` instance.
#[derive(Clone)]
pub struct BridgeServer {
    startup: VerifiedStartup,
    client: reqwest::Client,
    cwd: Option<PathBuf>,
    active_bank: Arc<Mutex<Option<SelectedBank>>>,
    stderr_sink: StderrSink,
}

impl BridgeServer {
    /// Constructs a [`BridgeServer`] from a verified startup state using an
    /// HTTP/1.1 loopback client with proxies and redirects disabled so
    /// cancellation immediately closes the underlying TCP connection
    /// (plan2:MT-09).
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::ServeUnreachable`] if the HTTP client cannot be
    /// initialized.
    pub fn new(startup: VerifiedStartup) -> Result<Self, BridgeError> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .http1_only()
            .pool_max_idle_per_host(0)
            .connect_timeout(TOOL_CONNECT_TIMEOUT)
            .build()
            .map_err(|_| BridgeError::ServeUnreachable)?;
        let initial_bank = startup
            .selected_bank
            .clone()
            .or_else(|| startup.discovered_bank.clone());
        let cwd = std::env::current_dir().ok();
        Ok(Self {
            startup,
            client,
            cwd,
            active_bank: Arc::new(Mutex::new(initial_bank)),
            stderr_sink: Arc::new(|line| eprintln!("{line}")),
        })
    }

    /// Overrides the working directory used when deriving a fallback `proj:`
    /// scope for v2 `evo_prepare` requests when `--scope` is omitted.
    #[must_use]
    pub fn with_cwd(mut self, cwd: PathBuf) -> Self {
        self.cwd = Some(cwd);
        self
    }

    /// Overrides the stderr diagnostic sink (used in tests to capture
    /// `prepare_defaults` lines without mutating process stderr).
    #[must_use]
    pub fn with_stderr_sink(mut self, sink: StderrSink) -> Self {
        self.stderr_sink = sink;
        self
    }

    fn current_active_bank(&self) -> Option<SelectedBank> {
        self.active_bank
            .lock()
            .expect("bridge active_bank lock poisoned")
            .clone()
    }

    fn update_active_bank(&self, bank: SelectedBank) {
        *self
            .active_bank
            .lock()
            .expect("bridge active_bank lock poisoned") = Some(bank);
    }

    fn resolve_v2_scope_chain(&self) -> Option<Vec<String>> {
        if !self.startup.scopes.is_empty() {
            return Some(
                self.startup
                    .scopes
                    .iter()
                    .map(|s| s.as_str().to_owned())
                    .collect(),
            );
        }
        let cwd = self.cwd.as_deref()?;
        let derived = scope::derive_project_scope_from_cwd(cwd).ok()?;
        Some(vec![derived.as_str().to_owned()])
    }

    /// Applies v2 `evo_prepare` default filling without ever rewriting v1
    /// requests or overwriting fields already supplied by the caller
    /// (plan2:D-106, plan2:RV-88).
    ///
    /// Returns `(final_arguments, auto_filled_bank_id)` where
    /// `auto_filled_bank_id` is `Some(bank_id)` iff this bridge inserted
    /// `memory.bank_epoch_id` (enabling the single `409 epoch_mismatch` retry).
    fn prepare_arguments_for_forward(
        &self,
        tool_name: &str,
        mut arguments: Map<String, Value>,
    ) -> (Map<String, Value>, Option<String>) {
        let is_v2_prepare = tool_name == "evo_prepare"
            && arguments.get("protocol_version") == Some(&Value::from(2));
        if !is_v2_prepare {
            return (arguments, None);
        }

        let before_bytes = serde_json::to_vec(&Value::Object(arguments.clone()))
            .expect("serializing JSON object is infallible");
        let before_sha256 = sha256_hex(&before_bytes);

        let mut filled: Vec<&'static str> = Vec::new();
        let mut auto_filled_bank_id: Option<String> = None;

        if !arguments.contains_key("session_id") {
            arguments.insert(
                "session_id".into(),
                Value::String(self.startup.session.session_id().as_str().to_owned()),
            );
            filled.push("session_id");
        }

        if !arguments.contains_key("memory")
            && let Some(bank) = self.current_active_bank()
            && let Some(scope_chain) = self.resolve_v2_scope_chain()
        {
            arguments.insert(
                "memory".into(),
                json!({
                    "bank_id": bank.bank_id,
                    "bank_epoch_id": bank.bank_epoch_id,
                    "scope_chain": scope_chain,
                }),
            );
            filled.push("memory");
            auto_filled_bank_id = Some(bank.bank_id);
        }

        let after_bytes = serde_json::to_vec(&Value::Object(arguments.clone()))
            .expect("serializing JSON object is infallible");
        let after_sha256 = sha256_hex(&after_bytes);
        let diagnostic = json!({
            "event": "prepare_defaults",
            "before": before_sha256,
            "after": after_sha256,
            "filled": filled,
        })
        .to_string();
        (self.stderr_sink)(&diagnostic);

        (arguments, auto_filled_bank_id)
    }

    async fn forward_tool_call(
        &self,
        route: &'static str,
        strip_notices: bool,
        mut arguments: Map<String, Value>,
        auto_filled_bank_id: Option<String>,
    ) -> CallToolResult {
        let first = self
            .send_single_post(route, &arguments, strip_notices)
            .await;

        let Some(bank_id) = auto_filled_bank_id else {
            return first.into_tool_result();
        };

        if !matches!(first, ForwardOutcome::EpochMismatch(_)) {
            return first.into_tool_result();
        }

        let refreshed = match refresh_active_bank_epoch(&self.client, &self.startup, &bank_id).await
        {
            Ok(bank) => bank,
            Err(BridgeError::ServeUnreachable) => {
                return structured_error("serve_unreachable", None);
            }
            Err(err) => {
                let diagnostic = json!({
                    "event": "epoch_refresh_failed",
                    "reason": err.code(),
                })
                .to_string();
                (self.stderr_sink)(&diagnostic);
                return first.into_tool_result();
            }
        };

        self.update_active_bank(refreshed.clone());
        if let Some(memory) = arguments.get_mut("memory").and_then(Value::as_object_mut) {
            memory.insert(
                "bank_epoch_id".into(),
                Value::String(refreshed.bank_epoch_id),
            );
        }
        self.send_single_post(route, &arguments, strip_notices)
            .await
            .into_tool_result()
    }

    async fn send_single_post(
        &self,
        route: &'static str,
        arguments: &Map<String, Value>,
        strip_notices: bool,
    ) -> ForwardOutcome {
        let Ok(body_bytes) = serde_json::to_vec(&Value::Object(arguments.clone())) else {
            return ForwardOutcome::Result(structured_error("internal_error", None));
        };
        let url = format!("{}{route}", self.startup.endpoint);
        let Ok(mut response) = self
            .client
            .post(&url)
            .bearer_auth(self.startup.token.as_str())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body_bytes)
            .send()
            .await
        else {
            return ForwardOutcome::Result(structured_error("serve_unreachable", None));
        };

        let status = response.status();
        let mut raw = Vec::new();
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    if raw.len().saturating_add(chunk.len()) > MAX_TOOL_RESPONSE_BYTES {
                        return ForwardOutcome::Result(structured_error("internal_error", None));
                    }
                    raw.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(_) => {
                    return ForwardOutcome::Result(structured_error("serve_unreachable", None));
                }
            }
        }

        if status == reqwest::StatusCode::OK {
            let Ok(mut value) = serde_json::from_slice::<Value>(&raw) else {
                return ForwardOutcome::Result(structured_error("internal_error", None));
            };
            if strip_notices && let Some(obj) = value.as_object_mut() {
                obj.remove("notices");
            }
            return ForwardOutcome::Result(CallToolResult::structured(value));
        }

        if let Ok(parsed) = serde_json::from_slice::<Value>(&raw)
            && let Some(err_obj) = parsed.get("error").and_then(Value::as_object)
            && let Some(code) = err_obj.get("code").and_then(Value::as_str)
        {
            let details = err_obj.get("details").cloned();
            let result = structured_error(code, details);
            if status == reqwest::StatusCode::CONFLICT && code == "epoch_mismatch" {
                return ForwardOutcome::EpochMismatch(result);
            }
            return ForwardOutcome::Result(result);
        }

        if status == reqwest::StatusCode::SERVICE_UNAVAILABLE {
            return ForwardOutcome::Result(structured_error("serve_unreachable", None));
        }
        ForwardOutcome::Result(structured_error("internal_error", None))
    }
}

enum ForwardOutcome {
    Result(CallToolResult),
    EpochMismatch(CallToolResult),
}

impl ForwardOutcome {
    fn into_tool_result(self) -> CallToolResult {
        match self {
            Self::Result(r) | Self::EpochMismatch(r) => r,
        }
    }
}

fn tool_route(name: &str) -> Option<&'static str> {
    match name {
        "evo_prepare" => Some("/v1/tools/prepare"),
        "evo_feedback" => Some("/v1/tools/feedback"),
        "evo_propose" => Some("/v1/tools/propose"),
        "evo_inspect" => Some("/v1/tools/inspect"),
        _ => None,
    }
}

fn structured_error(code: &str, details: Option<Value>) -> CallToolResult {
    let mut body = json!({"error": {"code": code}});
    if let Some(details) = details {
        body["error"]["details"] = details;
    }
    CallToolResult::structured_error(body)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

impl ServerHandler for BridgeServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("rsia", "0.2.0"))
            .with_instructions(
                "Four bounded RSIA model tools. Identity is fixed by trusted startup configuration.",
            )
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, rmcp::ErrorData> {
        let Some(route) = tool_route(request.name.as_ref()) else {
            return Err(rmcp::ErrorData::invalid_params("tool not found", None));
        };
        let strip_notices = request.name == "evo_prepare";
        let raw_args = request.arguments.unwrap_or_default();
        let (arguments, auto_filled_bank_id) =
            self.prepare_arguments_for_forward(request.name.as_ref(), raw_args);

        let result = tokio::select! {
            biased;
            () = context.ct.cancelled() => structured_error("cancelled", None),
            res = self.forward_tool_call(route, strip_notices, arguments, auto_filled_bank_id) => res,
        };
        Ok(CallToolResponse::from(result))
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, rmcp::ErrorData> {
        Ok(ListToolsResult {
            tools: evo_mcp_schema::v1_model_tools(),
            ..Default::default()
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PumpOutcome {
    EmptyEof,
    ClosedAfterFrames,
}

/// Serves a [`BridgeServer`] over arbitrary async streams through a bounded
/// duplicate-key-rejecting line pump that rejects duplicate in-flight JSON-RPC
/// request IDs before forwarding to the MCP service (plan2:MT-07, plan2:MT-09).
///
/// # Errors
///
/// Returns an error if an input frame exceeds 64 KiB, contains duplicate JSON
/// keys, is malformed/unterminated, or the MCP service fails unexpectedly.
pub async fn serve_bridge_strict<R, W>(
    server: BridgeServer,
    reader: R,
    mut writer: W,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    R: AsyncRead + Send + Unpin + 'static,
    W: AsyncWrite + Send + Unpin + 'static,
{
    let in_flight_ids: Arc<Mutex<HashSet<Value>>> = Arc::new(Mutex::new(HashSet::new()));
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let writer_task = tokio::spawn(async move {
        while let Some(frame) = out_rx.recv().await {
            writer.write_all(&frame).await?;
            writer.flush().await?;
        }
        writer.shutdown().await?;
        Ok::<(), std::io::Error>(())
    });

    let (rmcp_read, rmcp_write) = tokio::io::duplex(MAX_TOOL_RESPONSE_BYTES + 64 * 1024);
    let resp_in_flight = in_flight_ids.clone();
    let resp_out_tx = out_tx.clone();
    let response_pump = tokio::spawn(async move {
        pump_outgoing_responses(rmcp_read, resp_in_flight, resp_out_tx).await
    });

    let (validated_reader, validated_writer) = tokio::io::duplex(MCP_MAX_FRAME_BYTES + 1);
    let pump = tokio::spawn(pump_strict_frames(
        reader,
        validated_writer,
        in_flight_ids,
        out_tx,
    ));
    let service = match server.serve((validated_reader, rmcp_write)).await {
        Ok(service) => service,
        Err(error) => {
            let pump_outcome = pump.await??;
            let _ = response_pump.await;
            let _ = writer_task.await;
            if pump_outcome == PumpOutcome::EmptyEof {
                return Ok(());
            }
            return Err(Box::new(error));
        }
    };
    let (pump_result, service_result) = tokio::join!(pump, service.waiting());
    let _ = pump_result??;
    service_result?;
    response_pump.await??;
    writer_task.await??;
    Ok(())
}

/// Runs `rsia mcp-bridge` end to end over process stdio: validates arguments,
/// token file, and `GET /v2/health`, emits `session_id_source=random` when
/// applicable, and serves the four forwarded MCP tools until stdin EOF
/// (plan2:MT-05, plan2:MT-06, plan2:MT-07, plan2:MT-09, plan2:MT-16).
///
/// # Errors
///
/// Returns a [`BridgeError`] on startup failure (exit codes 2..=7), or
/// `BridgeError::ServeUnreachable` / transport error via the returned enum.
pub async fn run_bridge_stdio(
    config: &BridgeConfig,
    expected: &ExpectedHealthIdentity,
) -> Result<(), BridgeRunError> {
    let started = startup_check(config, expected)
        .await
        .map_err(BridgeRunError::Startup)?;
    if let Some(diagnostic) = started.session.stderr_diagnostic() {
        eprintln!("{diagnostic}");
    }
    if started.scopes.is_empty() {
        match std::env::current_dir()
            .ok()
            .and_then(|cwd| scope::derive_project_scope_from_cwd(&cwd).ok())
        {
            Some(proj) => eprintln!("{}", scope::project_scope_stderr_diagnostic(&proj)),
            None => eprintln!("{}", scope::PROJECT_SCOPE_UNAVAILABLE),
        }
    }
    let server = BridgeServer::new(started).map_err(BridgeRunError::Startup)?;
    serve_bridge_strict(server, tokio::io::stdin(), tokio::io::stdout())
        .await
        .map_err(|err| BridgeRunError::Transport(err.to_string()))
}

/// Error returned by [`run_bridge_stdio`].
#[derive(Debug)]
pub enum BridgeRunError {
    Startup(BridgeError),
    Transport(String),
}

impl BridgeRunError {
    /// Process exit code: 2..=7 for startup contract failures, 1 for runtime
    /// stdio framing/transport failures.
    #[must_use]
    pub const fn exit_code(&self) -> i32 {
        match self {
            Self::Startup(err) => err.exit_code(),
            Self::Transport(_) => 1,
        }
    }

    /// Safe stderr diagnostic without token bytes.
    #[must_use]
    pub fn diagnostic(&self) -> &str {
        match self {
            Self::Startup(err) => err.code(),
            Self::Transport(msg) => msg.as_str(),
        }
    }
}

async fn pump_strict_frames<R, W>(
    reader: R,
    mut writer: W,
    in_flight_ids: Arc<Mutex<HashSet<Value>>>,
    out_tx: mpsc::UnboundedSender<Vec<u8>>,
) -> std::io::Result<PumpOutcome>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut reader = BufReader::new(reader);
    let mut frame = Vec::with_capacity(8 * 1024);
    let mut saw_frame = false;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if frame.is_empty() {
                writer.shutdown().await?;
                return Ok(if saw_frame {
                    PumpOutcome::ClosedAfterFrames
                } else {
                    PumpOutcome::EmptyEof
                });
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "unterminated MCP JSON frame",
            ));
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        let take = newline.map_or(available.len(), |index| index + 1);
        if frame.len().saturating_add(take) > MCP_MAX_FRAME_BYTES + 1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "MCP JSON frame exceeds 65536 bytes",
            ));
        }
        frame.extend_from_slice(&available[..take]);
        reader.consume(take);
        if newline.is_none() {
            continue;
        }
        let line = frame.strip_suffix(b"\n").unwrap_or(&frame);
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            frame.clear();
            continue;
        }
        reject_duplicate_json_keys(line)
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
        let parsed: Value = serde_json::from_slice(line)
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
        saw_frame = true;

        if let Some(obj) = parsed.as_object() {
            if obj.get("method").and_then(Value::as_str) == Some("notifications/cancelled")
                && let Some(req_id) = obj.get("params").and_then(|p| p.get("requestId"))
            {
                in_flight_ids
                    .lock()
                    .expect("bridge in_flight_ids lock poisoned")
                    .remove(req_id);
            } else if obj.contains_key("method")
                && let Some(req_id) = obj.get("id")
                && !req_id.is_null()
            {
                let inserted = in_flight_ids
                    .lock()
                    .expect("bridge in_flight_ids lock poisoned")
                    .insert(req_id.clone());
                if !inserted {
                    let mut err_bytes = serde_json::to_vec(&json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32600,
                            "message": "duplicate in-flight request id"
                        }
                    }))
                    .map_err(std::io::Error::other)?;
                    err_bytes.push(b'\n');
                    let _ = out_tx.send(err_bytes);
                    frame.clear();
                    continue;
                }
            }
        }

        writer.write_all(line).await?;
        writer.write_all(b"\n").await?;
        writer.flush().await?;
        frame.clear();
    }
}

async fn pump_outgoing_responses<R>(
    reader: R,
    in_flight_ids: Arc<Mutex<HashSet<Value>>>,
    out_tx: mpsc::UnboundedSender<Vec<u8>>,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
{
    let mut reader = BufReader::new(reader);
    let mut line = Vec::with_capacity(8 * 1024);
    loop {
        line.clear();
        let n = reader.read_until(b'\n', &mut line).await?;
        if n == 0 {
            return Ok(());
        }
        let trimmed = line.strip_suffix(b"\n").unwrap_or(&line);
        let trimmed = trimmed.strip_suffix(b"\r").unwrap_or(trimmed);
        if let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(trimmed)
            && (obj.contains_key("result") || obj.contains_key("error"))
            && let Some(req_id) = obj.get("id")
        {
            in_flight_ids
                .lock()
                .expect("bridge in_flight_ids lock poisoned")
                .remove(req_id);
        }
        if out_tx.send(line.clone()).is_err() {
            return Ok(());
        }
    }
}
