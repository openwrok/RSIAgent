//! Configuration snippet rendering for `rsia mcp-config` (plan2:MT-18,
//! plan2:D-106, plan2:D-115, plan2:RV-73).
//!
//! Renders host MCP server entries and hook command snippets purely as strings
//! in memory without reading token files, touching the filesystem, or opening
//! network connections.

use crate::quote;
use serde::Serialize;
use std::fmt;
use std::str::FromStr;

const HOOK_INPUT_SCHEMA_JSON: &str = include_str!(
    "../../../conformance-vectors/host-adapter/schemas/rsia.hook_input.v1.schema.json"
);
const HOOK_EVENT_SCHEMA_JSON: &str = include_str!(
    "../../../conformance-vectors/host-adapter/schemas/rsia.hook_event.v1.schema.json"
);

/// Compile-time gate keeping `--part hooks` disabled on the public CLI entry
/// point until v2 hook subcommands are delivered (plan2:D-106, plan2:MT-18).
pub const HOOKS_AVAILABLE: bool = false;

/// Maximum number of `--scope` values accepted by `rsia mcp-config`
/// (plan2:D-106, plan2:D-115).
pub const MAX_SCOPES: usize = 8;

/// Machine error code returned for `--part hooks` while [`HOOKS_AVAILABLE`] is
/// false (plan2:D-106, plan2:MT-18).
pub const HOOKS_NOT_AVAILABLE_CODE: &str = "hooks_not_available_before_v2";

/// Machine error code returned when a listed tool's MCP configuration format
/// has not yet been implemented in this library.
pub const MCP_FORMAT_NOT_AVAILABLE_CODE: &str = "mcp_format_not_available";

/// Machine error code returned when a listed tool's hook configuration format
/// has not yet been implemented in this library.
pub const HOOKS_FORMAT_NOT_AVAILABLE_CODE: &str = "hooks_format_not_available";

/// Supported `--tool` values recognized by bridge client subcommands
/// (plan2:D-115, plan2:RV-78).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Tool {
    ClaudeCode,
    Codex,
    GeminiCli,
    OpenCode,
    Antigravity,
    Cursor,
    Pi,
    Generic,
}

impl Tool {
    /// All eight listed `--tool` values in canonical order.
    pub const ALL: [Tool; 8] = [
        Tool::ClaudeCode,
        Tool::Codex,
        Tool::GeminiCli,
        Tool::OpenCode,
        Tool::Antigravity,
        Tool::Cursor,
        Tool::Pi,
        Tool::Generic,
    ];

    /// Canonical CLI string for this tool.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Tool::ClaudeCode => "claude-code",
            Tool::Codex => "codex",
            Tool::GeminiCli => "gemini-cli",
            Tool::OpenCode => "opencode",
            Tool::Antigravity => "antigravity",
            Tool::Cursor => "cursor",
            Tool::Pi => "pi",
            Tool::Generic => "generic",
        }
    }
}

impl fmt::Display for Tool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned when a `--tool` string is not one of the eight listed values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnknownToolError;

impl fmt::Display for UnknownToolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unknown --tool value")
    }
}

impl std::error::Error for UnknownToolError {}

impl FromStr for Tool {
    type Err = UnknownToolError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "claude-code" => Ok(Tool::ClaudeCode),
            "codex" => Ok(Tool::Codex),
            "gemini-cli" => Ok(Tool::GeminiCli),
            "opencode" => Ok(Tool::OpenCode),
            "antigravity" => Ok(Tool::Antigravity),
            "cursor" => Ok(Tool::Cursor),
            "pi" => Ok(Tool::Pi),
            "generic" => Ok(Tool::Generic),
            _ => Err(UnknownToolError),
        }
    }
}

/// Configuration fragment kind requested via `--part`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Part {
    Mcp,
    Hooks,
}

impl Part {
    /// Canonical CLI string for this part.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Part::Mcp => "mcp",
            Part::Hooks => "hooks",
        }
    }
}

impl fmt::Display for Part {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Part {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "mcp" => Ok(Part::Mcp),
            "hooks" => Ok(Part::Hooks),
            _ => Err(Error::InvalidPart),
        }
    }
}

/// OpenCode plugin generation selected via `--opencode-generation`
/// (plan2:D-115).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum OpenCodeGeneration {
    #[default]
    V1,
    V2,
}

impl OpenCodeGeneration {
    /// Canonical CLI string for this generation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            OpenCodeGeneration::V1 => "v1",
            OpenCodeGeneration::V2 => "v2",
        }
    }
}

impl fmt::Display for OpenCodeGeneration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for OpenCodeGeneration {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "v1" => Ok(OpenCodeGeneration::V1),
            "v2" => Ok(OpenCodeGeneration::V2),
            _ => Err(Error::InvalidOpencodeGeneration),
        }
    }
}

/// Inputs to `rsia mcp-config` (plan2:MT-18, plan2:D-115).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub tool: Tool,
    pub part: Part,
    pub endpoint: String,
    pub token_file: String,
    pub host_token_file: Option<String>,
    pub state_dir: Option<String>,
    pub opencode_generation: Option<OpenCodeGeneration>,
    pub bank_id: Option<String>,
    pub scopes: Vec<String>,
}

/// Errors produced while validating or rendering `rsia mcp-config` requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    UnknownTool,
    InvalidPart,
    InvalidOpencodeGeneration,
    OpencodeGenerationNotApplicable(Tool),
    InvalidEndpoint,
    MissingStateDir,
    EmptyArgument(&'static str),
    InvalidBankId,
    ReservedScopePrefix,
    InvalidScope,
    TooManyScopes { count: usize, max: usize },
    MultipleScopesWithWriteHooks { count: usize },
    HooksNotAvailableBeforeV2,
    McpFormatNotAvailable(Tool),
    HooksFormatNotAvailable(Tool),
}

impl Error {
    /// Stable machine-readable error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Error::UnknownTool => "unknown_tool",
            Error::InvalidPart => "invalid_part",
            Error::InvalidOpencodeGeneration => "invalid_opencode_generation",
            Error::OpencodeGenerationNotApplicable(_) => "opencode_generation_not_applicable",
            Error::InvalidEndpoint => "invalid_endpoint",
            Error::MissingStateDir => "missing_state_dir",
            Error::EmptyArgument(_) => "invalid_argument",
            Error::InvalidBankId => "invalid_bank_id",
            Error::ReservedScopePrefix => crate::scope::RESERVED_SCOPE_PREFIX_CODE,
            Error::InvalidScope => "invalid_scope_id",
            Error::TooManyScopes { .. } => "too_many_scopes",
            Error::MultipleScopesWithWriteHooks { .. } => {
                "multiple_scopes_not_supported_for_write_hooks"
            }
            Error::HooksNotAvailableBeforeV2 => HOOKS_NOT_AVAILABLE_CODE,
            Error::McpFormatNotAvailable(_) => MCP_FORMAT_NOT_AVAILABLE_CODE,
            Error::HooksFormatNotAvailable(_) => HOOKS_FORMAT_NOT_AVAILABLE_CODE,
        }
    }

    /// CLI exit code for `rsia mcp-config` (plan2:MT-18, plan2:D-106).
    ///
    /// Returns `2` for invalid flags, disallowed endpoints, or rejected
    /// argument combinations, and `1` for valid arguments whose requested
    /// output is unavailable in this version (empty stdout).
    #[must_use]
    pub const fn cli_exit_code(&self) -> i32 {
        match self {
            Error::UnknownTool
            | Error::InvalidPart
            | Error::InvalidOpencodeGeneration
            | Error::OpencodeGenerationNotApplicable(_)
            | Error::InvalidEndpoint
            | Error::MissingStateDir
            | Error::EmptyArgument(_)
            | Error::InvalidBankId
            | Error::ReservedScopePrefix
            | Error::InvalidScope
            | Error::TooManyScopes { .. }
            | Error::MultipleScopesWithWriteHooks { .. } => 2,
            Error::HooksNotAvailableBeforeV2
            | Error::McpFormatNotAvailable(_)
            | Error::HooksFormatNotAvailable(_) => 1,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::UnknownTool => f.write_str("unknown --tool value"),
            Error::InvalidPart => f.write_str("invalid --part value; expected mcp or hooks"),
            Error::InvalidOpencodeGeneration => {
                f.write_str("invalid --opencode-generation value; expected v1 or v2")
            }
            Error::OpencodeGenerationNotApplicable(tool) => {
                write!(
                    f,
                    "--opencode-generation is only valid for --tool opencode (got {tool})"
                )
            }
            Error::InvalidEndpoint => {
                f.write_str("endpoint must be http://127.0.0.1:<port> or http://[::1]:<port>")
            }
            Error::MissingStateDir => f.write_str("--state-dir is required for --part hooks"),
            Error::EmptyArgument(flag) => write!(f, "{flag} must not be empty"),
            Error::InvalidBankId => f.write_str("invalid --bank-id identifier"),
            Error::ReservedScopePrefix => f.write_str(crate::scope::RESERVED_SCOPE_PREFIX_CODE),
            Error::InvalidScope => f.write_str("invalid --scope value"),
            Error::TooManyScopes { count, max } => {
                write!(f, "at most {max} --scope values are allowed (got {count})")
            }
            Error::MultipleScopesWithWriteHooks { count } => {
                write!(
                    f,
                    "write hooks support at most one --scope value (got {count})"
                )
            }
            Error::HooksNotAvailableBeforeV2 => f.write_str(HOOKS_NOT_AVAILABLE_CODE),
            Error::McpFormatNotAvailable(tool) => {
                write!(f, "{MCP_FORMAT_NOT_AVAILABLE_CODE}: {tool}")
            }
            Error::HooksFormatNotAvailable(tool) => {
                write!(f, "{HOOKS_FORMAT_NOT_AVAILABLE_CODE}: {tool}")
            }
        }
    }
}

impl std::error::Error for Error {}

impl From<UnknownToolError> for Error {
    fn from(_: UnknownToolError) -> Self {
        Error::UnknownTool
    }
}

/// Validates that `endpoint` is strictly `http://127.0.0.1:<port>` or
/// `http://[::1]:<port>` with a canonical port in `1..=65535` (plan2:MT-18,
/// plan2:D-121).
///
/// # Errors
///
/// Returns [`Error::InvalidEndpoint`] for `localhost`, `https://`, non-loopback
/// addresses, missing/zero/non-canonical ports, paths, queries, fragments, or
/// userinfo.
pub fn validate_loopback_endpoint(endpoint: &str) -> Result<(), Error> {
    let port_str = endpoint
        .strip_prefix("http://127.0.0.1:")
        .or_else(|| endpoint.strip_prefix("http://[::1]:"))
        .ok_or(Error::InvalidEndpoint)?;
    if port_str.is_empty()
        || port_str.starts_with('0')
        || !port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(Error::InvalidEndpoint);
    }
    let port: u16 = port_str.parse().map_err(|_| Error::InvalidEndpoint)?;
    if port == 0 {
        return Err(Error::InvalidEndpoint);
    }
    Ok(())
}

/// Renders an `rsia mcp-config` fragment according to [`HOOKS_AVAILABLE`].
///
/// # Errors
///
/// Returns a structured [`Error`] on invalid flags, disallowed endpoints,
/// multi-scope write-hook requests, disabled hooks (`hooks_not_available_before_v2`),
/// or listed tools whose MCP format is not yet available
/// (`mcp_format_not_available`).
pub fn render(request: &Request) -> Result<String, Error> {
    validate_common(request)?;
    match request.part {
        Part::Mcp => render_mcp_inner(request),
        Part::Hooks => {
            let state_dir = validate_hooks(request)?;
            if HOOKS_AVAILABLE {
                render_hooks_inner(request, state_dir)
            } else {
                Err(Error::HooksNotAvailableBeforeV2)
            }
        }
    }
}

/// Renders a hook configuration fragment directly without the A-0c
/// [`HOOKS_AVAILABLE`] gate, for unit verification and future v2 activation
/// (plan2:RV-73, plan2:D-115).
///
/// # Errors
///
/// Returns [`Error`] when the request is not [`Part::Hooks`], fails argument or
/// endpoint validation, specifies multiple `--scope` values together with
/// `--host-token-file`, or targets a tool whose hook format is not yet
/// available.
pub fn render_hooks(request: &Request) -> Result<String, Error> {
    if request.part != Part::Hooks {
        return Err(Error::InvalidPart);
    }
    validate_common(request)?;
    let state_dir = validate_hooks(request)?;
    render_hooks_inner(request, state_dir)
}

fn validate_common(request: &Request) -> Result<(), Error> {
    validate_loopback_endpoint(&request.endpoint)?;
    if request.opencode_generation.is_some() && request.tool != Tool::OpenCode {
        return Err(Error::OpencodeGenerationNotApplicable(request.tool));
    }
    if request.token_file.is_empty() {
        return Err(Error::EmptyArgument("--token-file"));
    }
    if request.host_token_file.as_deref() == Some("") {
        return Err(Error::EmptyArgument("--host-token-file"));
    }
    if let Some(bank_id) = request.bank_id.as_deref() {
        if bank_id.is_empty() {
            return Err(Error::EmptyArgument("--bank-id"));
        }
        evo_core::identifier(bank_id).map_err(|_| Error::InvalidBankId)?;
    }
    if request.scopes.len() > MAX_SCOPES {
        return Err(Error::TooManyScopes {
            count: request.scopes.len(),
            max: MAX_SCOPES,
        });
    }
    for scope in &request.scopes {
        if scope.is_empty() {
            return Err(Error::EmptyArgument("--scope"));
        }
        crate::scope::validate_user_scope_id(scope).map_err(|err| match err {
            crate::scope::Error::ReservedScopePrefix => Error::ReservedScopePrefix,
            _ => Error::InvalidScope,
        })?;
    }
    Ok(())
}

fn validate_hooks(request: &Request) -> Result<&str, Error> {
    let state_dir = request
        .state_dir
        .as_deref()
        .filter(|dir| !dir.is_empty())
        .ok_or(Error::MissingStateDir)?;
    if request.host_token_file.is_some() && request.scopes.len() > 1 {
        return Err(Error::MultipleScopesWithWriteHooks {
            count: request.scopes.len(),
        });
    }
    Ok(state_dir)
}

fn bridge_args(request: &Request) -> Vec<String> {
    let scope_refs: Vec<&str> = request.scopes.iter().map(String::as_str).collect();
    let mut args = vec![
        "mcp-bridge".to_owned(),
        "--tool".to_owned(),
        request.tool.as_str().to_owned(),
        "--endpoint".to_owned(),
        request.endpoint.clone(),
        "--token-file".to_owned(),
        request.token_file.clone(),
    ];
    args.extend(quote::bank_and_scope_arguments(
        request.bank_id.as_deref(),
        &scope_refs,
    ));
    args
}

fn recall_argv(request: &Request, state_dir: &str) -> Vec<String> {
    let scope_refs: Vec<&str> = request.scopes.iter().map(String::as_str).collect();
    let mut argv = vec![
        "rsia".to_owned(),
        "recall".to_owned(),
        "--tool".to_owned(),
        request.tool.as_str().to_owned(),
        "--part".to_owned(),
        "all".to_owned(),
        "--endpoint".to_owned(),
        request.endpoint.clone(),
        "--token-file".to_owned(),
        request.token_file.clone(),
        "--state-dir".to_owned(),
        state_dir.to_owned(),
    ];
    argv.extend(quote::bank_and_scope_arguments(
        request.bank_id.as_deref(),
        &scope_refs,
    ));
    argv
}

fn capture_argv(
    request: &Request,
    host_token_file: &str,
    state_dir: &str,
    phase: Option<&str>,
) -> Vec<String> {
    let scope_refs: Vec<&str> = request.scopes.iter().map(String::as_str).collect();
    let mut argv = vec![
        "rsia".to_owned(),
        "capture".to_owned(),
        "--tool".to_owned(),
        request.tool.as_str().to_owned(),
    ];
    if let Some(phase_name) = phase {
        argv.push("--phase".to_owned());
        argv.push(phase_name.to_owned());
    }
    argv.extend([
        "--endpoint".to_owned(),
        request.endpoint.clone(),
        "--host-token-file".to_owned(),
        host_token_file.to_owned(),
        "--state-dir".to_owned(),
        state_dir.to_owned(),
    ]);
    argv.extend(quote::bank_and_scope_arguments(
        request.bank_id.as_deref(),
        &scope_refs,
    ));
    argv
}

#[derive(Serialize)]
struct ClaudeCodeMcpFile {
    #[serde(rename = "mcpServers")]
    mcp_servers: ClaudeCodeMcpServers,
}

#[derive(Serialize)]
struct ClaudeCodeMcpServers {
    rsiagent: ClaudeCodeMcpServer,
}

#[derive(Serialize)]
struct ClaudeCodeMcpServer {
    command: &'static str,
    args: Vec<String>,
    #[serde(rename = "alwaysLoad")]
    always_load: bool,
}

#[derive(Serialize)]
struct ClaudeCodeHooksFile {
    hooks: ClaudeCodeHooks,
}

#[derive(Serialize)]
struct ClaudeCodeHooks {
    #[serde(rename = "UserPromptSubmit")]
    user_prompt_submit: Vec<HookMatcherEntry>,
    #[serde(rename = "SessionStart")]
    session_start: Vec<HookMatcherEntry>,
    #[serde(rename = "PostToolUse", skip_serializing_if = "Option::is_none")]
    post_tool_use: Option<Vec<HookMatcherEntry>>,
    #[serde(rename = "PostToolUseFailure", skip_serializing_if = "Option::is_none")]
    post_tool_use_failure: Option<Vec<HookMatcherEntry>>,
    #[serde(rename = "Stop", skip_serializing_if = "Option::is_none")]
    stop: Option<Vec<HookMatcherEntry>>,
    #[serde(rename = "SessionEnd", skip_serializing_if = "Option::is_none")]
    session_end: Option<Vec<HookMatcherEntry>>,
}

#[derive(Serialize)]
struct HookMatcherEntry {
    #[serde(skip_serializing_if = "Option::is_none")]
    matcher: Option<&'static str>,
    hooks: Vec<HookCommand>,
}

#[derive(Serialize)]
struct HookCommand {
    #[serde(rename = "type")]
    kind: &'static str,
    command: String,
    timeout: u32,
}

#[derive(Serialize)]
struct GenericHooksOutput {
    recall_command: Vec<String>,
    capture_command: Option<Vec<String>>,
    input_schemas: GenericInputSchemas,
}

#[derive(Serialize)]
struct GenericInputSchemas {
    #[serde(rename = "rsia.hook_input.v1")]
    hook_input_v1: serde_json::Value,
    #[serde(rename = "rsia.hook_event.v1")]
    hook_event_v1: serde_json::Value,
}

fn hook_entry(matcher: Option<&'static str>, command: String, timeout: u32) -> HookMatcherEntry {
    HookMatcherEntry {
        matcher,
        hooks: vec![HookCommand {
            kind: "command",
            command,
            timeout,
        }],
    }
}

fn render_mcp_inner(request: &Request) -> Result<String, Error> {
    match request.tool {
        Tool::ClaudeCode => {
            let file = ClaudeCodeMcpFile {
                mcp_servers: ClaudeCodeMcpServers {
                    rsiagent: ClaudeCodeMcpServer {
                        command: "rsia",
                        args: bridge_args(request),
                        always_load: true,
                    },
                },
            };
            let mut out = serde_json::to_string_pretty(&file)
                .expect("serializing claude-code MCP fragment is infallible");
            out.push('\n');
            Ok(out)
        }
        Tool::Generic => {
            let mut argv = vec!["rsia".to_owned()];
            argv.extend(bridge_args(request));
            let mut out =
                serde_json::to_string(&argv).expect("serializing generic MCP argv is infallible");
            out.push('\n');
            Ok(out)
        }
        other => Err(Error::McpFormatNotAvailable(other)),
    }
}

fn render_hooks_inner(request: &Request, state_dir: &str) -> Result<String, Error> {
    match request.tool {
        Tool::ClaudeCode => {
            let recall_cmd = quote::command_line(&recall_argv(request, state_dir));
            let mut session_start = vec![hook_entry(Some("compact"), recall_cmd.clone(), 5)];
            let (post_tool_use, post_tool_use_failure, stop, session_end) =
                if let Some(host_token_file) = request.host_token_file.as_deref() {
                    let start_cmd = quote::command_line(&capture_argv(
                        request,
                        host_token_file,
                        state_dir,
                        Some("start"),
                    ));
                    let event_cmd = quote::command_line(&capture_argv(
                        request,
                        host_token_file,
                        state_dir,
                        Some("event"),
                    ));
                    let flush_cmd = quote::command_line(&capture_argv(
                        request,
                        host_token_file,
                        state_dir,
                        Some("flush"),
                    ));
                    let end_cmd = quote::command_line(&capture_argv(
                        request,
                        host_token_file,
                        state_dir,
                        Some("end"),
                    ));
                    session_start.push(hook_entry(Some("startup|clear|fork"), start_cmd, 10));
                    (
                        Some(vec![hook_entry(Some("*"), event_cmd.clone(), 5)]),
                        Some(vec![hook_entry(Some("*"), event_cmd, 5)]),
                        Some(vec![hook_entry(None, flush_cmd, 10)]),
                        Some(vec![hook_entry(None, end_cmd, 10)]),
                    )
                } else {
                    (None, None, None, None)
                };

            let file = ClaudeCodeHooksFile {
                hooks: ClaudeCodeHooks {
                    user_prompt_submit: vec![hook_entry(None, recall_cmd, 5)],
                    session_start,
                    post_tool_use,
                    post_tool_use_failure,
                    stop,
                    session_end,
                },
            };
            let mut out = serde_json::to_string_pretty(&file)
                .expect("serializing claude-code hooks fragment is infallible");
            out.push('\n');
            Ok(out)
        }
        Tool::Generic => {
            let recall_command = recall_argv(request, state_dir);
            let capture_command = request
                .host_token_file
                .as_deref()
                .map(|htf| capture_argv(request, htf, state_dir, None));
            let input_schemas = GenericInputSchemas {
                hook_input_v1: serde_json::from_str(HOOK_INPUT_SCHEMA_JSON)
                    .expect("embedded rsia.hook_input.v1 schema is valid JSON"),
                hook_event_v1: serde_json::from_str(HOOK_EVENT_SCHEMA_JSON)
                    .expect("embedded rsia.hook_event.v1 schema is valid JSON"),
            };
            let output = GenericHooksOutput {
                recall_command,
                capture_command,
                input_schemas,
            };
            let mut out = serde_json::to_string(&output)
                .expect("serializing generic hooks fragment is infallible");
            out.push('\n');
            Ok(out)
        }
        other => Err(Error::HooksFormatNotAvailable(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::path::Path;

    const ARGS_VECTOR: &str = include_str!("../../../conformance-vectors/mcp-config/args.json");
    const GENERIC_VECTORS: &str = include_str!(
        "../../../docs/phase2/norms/n8-client-local-formats/vectors/mcp-config-generic.json"
    );
    const HOOK_INPUT_SCHEMA: &str = include_str!(
        "../../../conformance-vectors/host-adapter/schemas/rsia.hook_input.v1.schema.json"
    );
    const HOOK_EVENT_SCHEMA: &str = include_str!(
        "../../../conformance-vectors/host-adapter/schemas/rsia.hook_event.v1.schema.json"
    );

    fn mcp_config_vector_dir() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../conformance-vectors/mcp-config")
    }

    fn load_conformance_vector(part: &str, with_host_token: bool) -> String {
        let parsed: serde_json::Value = serde_json::from_str(ARGS_VECTOR).expect("valid args.json");
        let entry = parsed["vectors"]
            .as_array()
            .expect("vectors array")
            .iter()
            .find(|v| {
                let flags = v["flags"].as_array().expect("flags array");
                let has_host = flags.iter().any(|f| f.as_str() == Some("host-token-file"));
                v["part"].as_str() == Some(part) && has_host == with_host_token
            })
            .expect("matching vector entry in args.json");
        let filename = entry["file"].as_str().expect("vector file name");
        fs::read_to_string(mcp_config_vector_dir().join(filename))
            .expect("read conformance vector file")
    }

    fn args_values() -> serde_json::Value {
        let parsed: serde_json::Value = serde_json::from_str(ARGS_VECTOR).expect("valid args.json");
        parsed["values"].clone()
    }

    fn base_request(tool: Tool, part: Part) -> Request {
        let values = args_values();
        Request {
            tool,
            part,
            endpoint: values["endpoint"].as_str().unwrap().to_owned(),
            token_file: values["token-file"].as_str().unwrap().to_owned(),
            host_token_file: None,
            state_dir: None,
            opencode_generation: None,
            bank_id: None,
            scopes: Vec::new(),
        }
    }

    fn tree_hash(root: &Path) -> String {
        fn walk(dir: &Path, base: &Path, entries: &mut Vec<(String, Option<Vec<u8>>)>) {
            let mut read: Vec<_> = fs::read_dir(dir)
                .expect("read_dir")
                .map(|e| e.expect("dir entry"))
                .collect();
            read.sort_by_key(|e| e.file_name());
            for entry in read {
                let path = entry.path();
                let rel = path
                    .strip_prefix(base)
                    .expect("strip_prefix")
                    .to_string_lossy()
                    .into_owned();
                if path.is_dir() {
                    entries.push((rel, None));
                    walk(&path, base, entries);
                } else {
                    entries.push((rel, Some(fs::read(&path).expect("read file"))));
                }
            }
        }
        let mut entries = Vec::new();
        walk(root, root, &mut entries);
        let mut hasher = Sha256::new();
        for (rel, bytes) in entries {
            hasher.update(rel.as_bytes());
            hasher.update([0]);
            if let Some(data) = bytes {
                hasher.update([1]);
                hasher.update(data);
            } else {
                hasher.update([0]);
            }
            hasher.update([0xff]);
        }
        format!("{:x}", hasher.finalize())
    }

    fn is_valid_generic_mcp_stdout(stdout: &str) -> bool {
        let Some(line) = stdout.strip_suffix('\n') else {
            return false;
        };
        if line.contains('\n') || line.contains('\r') {
            return false;
        }
        let Ok(serde_json::Value::Array(items)) = serde_json::from_str::<serde_json::Value>(line)
        else {
            return false;
        };
        !items.is_empty() && items.iter().all(|item| item.is_string())
    }

    #[test]
    fn tool_part_and_generation_parsing_covers_listed_and_unlisted_values() {
        for tool in Tool::ALL {
            assert_eq!(tool.as_str().parse::<Tool>(), Ok(tool));
            assert_eq!(tool.to_string(), tool.as_str());
        }
        for bad in ["", "unknown", "Claude-Code", "claude_code", "codex "] {
            assert_eq!(bad.parse::<Tool>(), Err(UnknownToolError), "input {bad:?}");
        }
        assert_eq!("mcp".parse::<Part>(), Ok(Part::Mcp));
        assert_eq!("hooks".parse::<Part>(), Ok(Part::Hooks));
        assert_eq!("all".parse::<Part>(), Err(Error::InvalidPart));

        assert_eq!(
            "v1".parse::<OpenCodeGeneration>(),
            Ok(OpenCodeGeneration::V1)
        );
        assert_eq!(
            "v2".parse::<OpenCodeGeneration>(),
            Ok(OpenCodeGeneration::V2)
        );
        assert_eq!(
            "v3".parse::<OpenCodeGeneration>(),
            Err(Error::InvalidOpencodeGeneration)
        );
    }

    #[test]
    fn claude_code_mcp_matches_conformance_vector_byte_for_byte() {
        let expected = load_conformance_vector("mcp", false);
        let req = base_request(Tool::ClaudeCode, Part::Mcp);
        let rendered = render(&req).expect("claude-code mcp should render");
        assert_eq!(rendered, expected);
        assert!(rendered.ends_with('\n'));
        assert!(!rendered.ends_with("\n\n"));
    }

    #[test]
    fn claude_code_mcp_appends_bank_and_scopes_without_shell_quoting() {
        let mut req = base_request(Tool::ClaudeCode, Part::Mcp);
        req.endpoint = "http://[::1]:7788".to_owned();
        req.token_file = "/tmp/fake dir/it's token.txt".to_owned();
        req.bank_id = Some("bank_vec".to_owned());
        req.scopes = vec![
            "proj:00000000000000000000000000000000".to_owned(),
            "proj:11111111111111111111111111111111".to_owned(),
        ];

        let rendered = render(&req).expect("claude-code mcp should render");
        let parsed: serde_json::Value = serde_json::from_str(&rendered).expect("valid JSON output");
        let entry = &parsed["mcpServers"]["rsiagent"];
        assert_eq!(entry["command"], "rsia");
        assert_eq!(entry["alwaysLoad"], true);
        assert_eq!(
            entry["args"],
            serde_json::json!([
                "mcp-bridge",
                "--tool",
                "claude-code",
                "--endpoint",
                "http://[::1]:7788",
                "--token-file",
                "/tmp/fake dir/it's token.txt",
                "--bank-id",
                "bank_vec",
                "--scope",
                "proj:00000000000000000000000000000000",
                "--scope",
                "proj:11111111111111111111111111111111",
            ])
        );
    }

    #[test]
    fn generic_mcp_matches_all_norm_vectors_and_reject_samples_fail_format_check() {
        let vectors: serde_json::Value =
            serde_json::from_str(GENERIC_VECTORS).expect("valid mcp-config-generic.json");
        for case in vectors["cases"].as_array().expect("cases array") {
            let name = case["name"].as_str().unwrap();
            let inputs = &case["inputs"];
            let req = Request {
                tool: Tool::Generic,
                part: Part::Mcp,
                endpoint: inputs["endpoint"].as_str().unwrap().to_owned(),
                token_file: inputs["token_file"].as_str().unwrap().to_owned(),
                host_token_file: None,
                state_dir: None,
                opencode_generation: None,
                bank_id: inputs["bank_id"].as_str().map(str::to_owned),
                scopes: inputs["scope"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_owned())
                    .collect(),
            };
            let rendered = render(&req).unwrap_or_else(|e| panic!("case {name} failed: {e}"));
            assert!(
                is_valid_generic_mcp_stdout(&rendered),
                "case {name}: invalid generic stdout format"
            );
            assert_eq!(rendered, case["stdout"].as_str().unwrap(), "case {name}");
            let parsed_argv: Vec<String> =
                serde_json::from_str(rendered.trim_end_matches('\n')).expect("valid argv json");
            let expected_argv: Vec<String> =
                serde_json::from_value(case["argv"].clone()).expect("expected argv");
            assert_eq!(parsed_argv, expected_argv, "case {name}");
        }

        for reject in vectors["reject_cases"].as_array().expect("reject_cases") {
            let name = reject["name"].as_str().unwrap();
            let bad_stdout = reject["stdout"].as_str().unwrap();
            assert!(
                !is_valid_generic_mcp_stdout(bad_stdout),
                "reject case {name} should fail format validation"
            );
        }
    }

    #[test]
    fn claude_code_hooks_matches_full_and_read_only_vectors_byte_for_byte() {
        let values = args_values();
        let expected_full = load_conformance_vector("hooks", true);
        let expected_read_only = load_conformance_vector("hooks", false);

        let mut full_req = base_request(Tool::ClaudeCode, Part::Hooks);
        full_req.host_token_file = Some(values["host-token-file"].as_str().unwrap().to_owned());
        full_req.state_dir = Some(values["state-dir"].as_str().unwrap().to_owned());
        let full = render_hooks(&full_req).expect("full claude-code hooks should render");
        assert_eq!(full, expected_full);

        let mut ro_req = base_request(Tool::ClaudeCode, Part::Hooks);
        ro_req.state_dir = Some(values["state-dir"].as_str().unwrap().to_owned());
        let read_only = render_hooks(&ro_req).expect("read-only claude-code hooks should render");
        assert_eq!(read_only, expected_read_only);
    }

    #[test]
    fn claude_code_hooks_single_scope_with_write_and_multi_scope_read_only_succeed() {
        let values = args_values();
        let mut single_write = base_request(Tool::ClaudeCode, Part::Hooks);
        single_write.endpoint = "http://[::1]:7788".to_owned();
        single_write.host_token_file = Some(values["host-token-file"].as_str().unwrap().to_owned());
        single_write.state_dir = Some(values["state-dir"].as_str().unwrap().to_owned());
        single_write.bank_id = Some("bank_vec".to_owned());
        single_write.scopes = vec!["proj:00000000000000000000000000000000".to_owned()];
        let out = render_hooks(&single_write).expect("single scope write hooks must succeed");
        assert!(out.contains("'http://[::1]:7788'"));
        assert!(out.contains("--bank-id bank_vec --scope proj:00000000000000000000000000000000"));

        let mut multi_ro = base_request(Tool::ClaudeCode, Part::Hooks);
        multi_ro.state_dir = Some(values["state-dir"].as_str().unwrap().to_owned());
        multi_ro.scopes = vec![
            "proj:00000000000000000000000000000000".to_owned(),
            "proj:11111111111111111111111111111111".to_owned(),
        ];
        let ro_out = render_hooks(&multi_ro).expect("multi-scope read-only hooks must succeed");
        assert!(ro_out.contains(
            "--scope proj:00000000000000000000000000000000 --scope proj:11111111111111111111111111111111"
        ));
        assert!(!ro_out.contains("SessionEnd"));
    }

    #[test]
    fn generic_hooks_matches_all_norm_vectors_and_embeds_exact_schemas() {
        let vectors: serde_json::Value =
            serde_json::from_str(GENERIC_VECTORS).expect("valid mcp-config-generic.json");
        let expected_input_schema: serde_json::Value =
            serde_json::from_str(HOOK_INPUT_SCHEMA).expect("valid hook_input schema");
        let expected_event_schema: serde_json::Value =
            serde_json::from_str(HOOK_EVENT_SCHEMA).expect("valid hook_event schema");

        for case in vectors["hooks"]["cases"].as_array().expect("hooks cases") {
            let name = case["name"].as_str().unwrap();
            let inputs = &case["inputs"];
            let req = Request {
                tool: Tool::Generic,
                part: Part::Hooks,
                endpoint: inputs["endpoint"].as_str().unwrap().to_owned(),
                token_file: inputs["token_file"].as_str().unwrap().to_owned(),
                host_token_file: inputs["host_token_file"].as_str().map(str::to_owned),
                state_dir: inputs["state_dir"].as_str().map(str::to_owned),
                opencode_generation: None,
                bank_id: inputs["bank_id"].as_str().map(str::to_owned),
                scopes: inputs["scope"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_owned())
                    .collect(),
            };
            let rendered =
                render_hooks(&req).unwrap_or_else(|e| panic!("hooks case {name} failed: {e}"));
            let line = rendered
                .strip_suffix('\n')
                .expect("generic hooks must end with single LF");
            assert!(
                !line.contains('\n'),
                "hooks case {name}: must be single line"
            );
            let parsed: serde_json::Value = serde_json::from_str(line).expect("valid JSON");
            let obj = parsed.as_object().expect("top-level JSON object");
            assert_eq!(obj.len(), 3, "hooks case {name}: exactly 3 keys");
            assert_eq!(obj["recall_command"], case["recall_command"], "case {name}");
            assert_eq!(
                obj["capture_command"], case["capture_command"],
                "case {name}"
            );
            let schemas = obj["input_schemas"]
                .as_object()
                .expect("input_schemas object");
            assert_eq!(schemas.len(), 2, "hooks case {name}: exactly 2 schemas");
            assert_eq!(
                schemas["rsia.hook_input.v1"], expected_input_schema,
                "case {name}"
            );
            assert_eq!(
                schemas["rsia.hook_event.v1"], expected_event_schema,
                "case {name}"
            );
        }
    }

    #[test]
    fn public_render_rejects_hooks_before_v2_with_exact_error_and_exit_code() {
        let values = args_values();
        for tool in [Tool::ClaudeCode, Tool::Generic, Tool::Codex] {
            let mut req = base_request(tool, Part::Hooks);
            req.state_dir = Some(values["state-dir"].as_str().unwrap().to_owned());
            let err = render(&req).expect_err("hooks must be rejected before v2");
            assert_eq!(err, Error::HooksNotAvailableBeforeV2);
            assert_eq!(err.code(), "hooks_not_available_before_v2");
            assert_eq!(err.to_string(), "hooks_not_available_before_v2");
            assert_eq!(err.cli_exit_code(), 1);
        }
    }

    #[test]
    fn six_listed_tools_return_mcp_format_not_available_distinct_from_unknown_tool() {
        let unavailable = [
            Tool::Codex,
            Tool::GeminiCli,
            Tool::OpenCode,
            Tool::Antigravity,
            Tool::Cursor,
            Tool::Pi,
        ];
        for tool in unavailable {
            let req = base_request(tool, Part::Mcp);
            let err = render(&req).expect_err("format should not be available yet");
            assert_eq!(err, Error::McpFormatNotAvailable(tool));
            assert_eq!(err.code(), "mcp_format_not_available");
            assert_ne!(err, Error::UnknownTool);
            assert_eq!(err.cli_exit_code(), 1);

            let mut hooks_req = base_request(tool, Part::Hooks);
            hooks_req.state_dir = Some("/tmp/fake dir/state".to_owned());
            let hooks_err = render_hooks(&hooks_req).expect_err("hooks format not available yet");
            assert_eq!(hooks_err, Error::HooksFormatNotAvailable(tool));
            assert_eq!(hooks_err.code(), "hooks_format_not_available");
            assert_eq!(hooks_err.cli_exit_code(), 1);
        }
        assert_eq!(Error::UnknownTool.cli_exit_code(), 2);
    }

    #[test]
    fn multiple_scopes_with_write_hooks_are_rejected_without_partial_output() {
        let values = args_values();
        for tool in [Tool::ClaudeCode, Tool::Generic] {
            let mut req = base_request(tool, Part::Hooks);
            req.host_token_file = Some(values["host-token-file"].as_str().unwrap().to_owned());
            req.state_dir = Some(values["state-dir"].as_str().unwrap().to_owned());
            req.scopes = vec![
                "proj:00000000000000000000000000000000".to_owned(),
                "proj:11111111111111111111111111111111".to_owned(),
            ];

            let err_hooks =
                render_hooks(&req).expect_err("multiple scopes with write hooks must be rejected");
            assert_eq!(err_hooks, Error::MultipleScopesWithWriteHooks { count: 2 });
            assert_eq!(err_hooks.cli_exit_code(), 2);
            assert!(
                err_hooks.to_string().contains("at most one --scope"),
                "unexpected error text: {err_hooks}"
            );

            let err_public = render(&req)
                .expect_err("public render must also reject multiple scopes with write hooks");
            assert_eq!(err_public, Error::MultipleScopesWithWriteHooks { count: 2 });
        }
    }

    #[test]
    fn hooks_missing_state_dir_is_rejected_with_exit_2() {
        let req = base_request(Tool::ClaudeCode, Part::Hooks);
        let err_public = render(&req).expect_err("missing --state-dir must be rejected");
        assert_eq!(err_public, Error::MissingStateDir);
        assert_eq!(err_public.cli_exit_code(), 2);

        let err_hooks = render_hooks(&req).expect_err("missing --state-dir must be rejected");
        assert_eq!(err_hooks, Error::MissingStateDir);

        let mut empty_state = base_request(Tool::Generic, Part::Hooks);
        empty_state.state_dir = Some(String::new());
        assert_eq!(render_hooks(&empty_state), Err(Error::MissingStateDir));
    }

    #[test]
    fn opencode_generation_is_rejected_for_non_opencode_tools_and_allowed_for_opencode() {
        let mut req = base_request(Tool::ClaudeCode, Part::Mcp);
        req.opencode_generation = Some(OpenCodeGeneration::V2);
        let err = render(&req).expect_err("--opencode-generation on claude-code must fail");
        assert_eq!(
            err,
            Error::OpencodeGenerationNotApplicable(Tool::ClaudeCode)
        );
        assert_eq!(err.cli_exit_code(), 2);

        let mut opencode_req = base_request(Tool::OpenCode, Part::Mcp);
        opencode_req.opencode_generation = Some(OpenCodeGeneration::V2);
        assert_eq!(
            render(&opencode_req),
            Err(Error::McpFormatNotAvailable(Tool::OpenCode))
        );
    }

    #[test]
    fn non_loopback_and_malformed_endpoints_are_rejected() {
        for ok in [
            "http://127.0.0.1:1",
            "http://127.0.0.1:7788",
            "http://127.0.0.1:65535",
            "http://[::1]:1",
            "http://[::1]:7788",
            "http://[::1]:65535",
        ] {
            assert_eq!(validate_loopback_endpoint(ok), Ok(()), "valid {ok:?}");
        }

        for bad in [
            "",
            "http://localhost:7788",
            "https://127.0.0.1:7788",
            "https://[::1]:7788",
            "HTTP://127.0.0.1:7788",
            "http://127.0.0.2:7788",
            "http://0.0.0.0:7788",
            "http://192.168.1.1:7788",
            "http://[::]:7788",
            "http://127.0.0.1",
            "http://[::1]",
            "http://127.0.0.1:0",
            "http://[::1]:0",
            "http://127.0.0.1:65536",
            "http://127.0.0.1:07788",
            "http://127.0.0.1:+7788",
            "http://127.0.0.1:7788/",
            "http://127.0.0.1:7788/v1/health",
            "http://127.0.0.1:7788?foo=bar",
            "http://127.0.0.1:7788#frag",
            "http://user@127.0.0.1:7788",
            "http://user:pass@127.0.0.1:7788",
            " http://127.0.0.1:7788",
            "http://127.0.0.1:7788 ",
        ] {
            let err = validate_loopback_endpoint(bad).expect_err(&format!("must reject {bad:?}"));
            assert_eq!(err, Error::InvalidEndpoint, "input {bad:?}");
            assert_eq!(err.cli_exit_code(), 2);

            let mut req = base_request(Tool::ClaudeCode, Part::Mcp);
            req.endpoint = bad.to_owned();
            assert_eq!(render(&req), Err(Error::InvalidEndpoint), "render {bad:?}");
        }
    }

    #[test]
    fn empty_string_arguments_and_wrong_part_for_render_hooks_are_rejected() {
        let mut empty_token = base_request(Tool::ClaudeCode, Part::Mcp);
        empty_token.token_file = String::new();
        assert_eq!(
            render(&empty_token),
            Err(Error::EmptyArgument("--token-file"))
        );

        let mut empty_host_token = base_request(Tool::ClaudeCode, Part::Hooks);
        empty_host_token.state_dir = Some("/tmp/state".to_owned());
        empty_host_token.host_token_file = Some(String::new());
        assert_eq!(
            render_hooks(&empty_host_token),
            Err(Error::EmptyArgument("--host-token-file"))
        );

        let mut empty_bank = base_request(Tool::Generic, Part::Mcp);
        empty_bank.bank_id = Some(String::new());
        assert_eq!(render(&empty_bank), Err(Error::EmptyArgument("--bank-id")));

        let mut empty_scope = base_request(Tool::Generic, Part::Mcp);
        empty_scope.scopes = vec![String::new()];
        assert_eq!(render(&empty_scope), Err(Error::EmptyArgument("--scope")));

        let mcp_req = base_request(Tool::ClaudeCode, Part::Mcp);
        assert_eq!(render_hooks(&mcp_req), Err(Error::InvalidPart));
    }

    #[test]
    fn rendering_does_not_create_or_modify_any_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::write(dir.path().join("sentinel.txt"), b"unchanged").expect("write sentinel");
        let before = tree_hash(dir.path());

        let token = dir.path().join("nonexistent-agent.tok");
        let host_token = dir.path().join("nonexistent-host.tok");
        let state = dir.path().join("nonexistent-state");

        for tool in [Tool::ClaudeCode, Tool::Generic] {
            let mcp_req = Request {
                tool,
                part: Part::Mcp,
                endpoint: "http://127.0.0.1:7788".to_owned(),
                token_file: token.display().to_string(),
                host_token_file: None,
                state_dir: None,
                opencode_generation: None,
                bank_id: Some("bank_vec".to_owned()),
                scopes: vec!["proj:00000000000000000000000000000000".to_owned()],
            };
            render(&mcp_req).expect("mcp render");

            let hooks_req = Request {
                tool,
                part: Part::Hooks,
                endpoint: "http://127.0.0.1:7788".to_owned(),
                token_file: token.display().to_string(),
                host_token_file: Some(host_token.display().to_string()),
                state_dir: Some(state.display().to_string()),
                opencode_generation: None,
                bank_id: Some("bank_vec".to_owned()),
                scopes: vec!["proj:00000000000000000000000000000000".to_owned()],
            };
            render_hooks(&hooks_req).expect("hooks render");
        }

        let after = tree_hash(dir.path());
        assert_eq!(before, after, "mcp_config must never write to disk");
    }

    #[test]
    fn non_ascii_paths_and_generic_multi_scope_read_only_preserve_literal_utf8_and_slashes() {
        let mut claude_req = base_request(Tool::ClaudeCode, Part::Mcp);
        claude_req.token_file = "/tmp/路径/token.txt".to_owned();
        let claude_out = render(&claude_req).expect("claude-code non-ascii mcp");
        assert!(claude_out.contains("\"/tmp/路径/token.txt\""));
        assert!(!claude_out.contains("\\/"));

        let mut generic_ro = base_request(Tool::Generic, Part::Hooks);
        generic_ro.endpoint = "http://[::1]:7788".to_owned();
        generic_ro.token_file = "/tmp/路径/it's token.txt".to_owned();
        generic_ro.state_dir = Some("/tmp/路径/state".to_owned());
        generic_ro.scopes = vec![
            "proj:00000000000000000000000000000000".to_owned(),
            "proj:11111111111111111111111111111111".to_owned(),
        ];
        let generic_out = render_hooks(&generic_ro).expect("generic multi-scope read-only hooks");
        let parsed: serde_json::Value =
            serde_json::from_str(generic_out.trim_end_matches('\n')).expect("valid JSON");
        assert!(parsed["capture_command"].is_null());
        let recall: Vec<String> =
            serde_json::from_value(parsed["recall_command"].clone()).expect("recall_command");
        assert!(recall.contains(&"/tmp/路径/it's token.txt".to_owned()));
        assert!(recall.contains(&"http://[::1]:7788".to_owned()));
        assert_eq!(
            &recall[recall.len() - 4..],
            &[
                "--scope",
                "proj:00000000000000000000000000000000",
                "--scope",
                "proj:11111111111111111111111111111111",
            ]
        );
    }

    #[test]
    fn invalid_scopes_reserved_prefixes_excess_scopes_and_invalid_bank_ids_are_rejected() {
        for reserved in ["sess:e3", "sess:", "@session"] {
            let mut req = base_request(Tool::ClaudeCode, Part::Mcp);
            req.scopes = vec![reserved.to_owned()];
            let err = render(&req).expect_err(&format!("reserved scope {reserved:?} must fail"));
            assert_eq!(err, Error::ReservedScopePrefix, "scope {reserved:?}");
            assert_eq!(err.code(), "reserved_scope_prefix");
            assert_eq!(err.cli_exit_code(), 2);

            let mut hooks_req = base_request(Tool::ClaudeCode, Part::Hooks);
            hooks_req.state_dir = Some("/tmp/fake dir/state".to_owned());
            hooks_req.scopes = vec![reserved.to_owned()];
            assert_eq!(render_hooks(&hooks_req), Err(Error::ReservedScopePrefix));
        }

        let long_scope = "a".repeat(500);
        for bad_scope in ["proj:bad\nline", "proj:bad\0nul", long_scope.as_str()] {
            let mut req = base_request(Tool::Generic, Part::Mcp);
            req.scopes = vec![bad_scope.to_owned()];
            let err = render(&req).expect_err("invalid scope must fail");
            assert_eq!(err, Error::InvalidScope);
            assert_eq!(err.cli_exit_code(), 2);
        }

        // 8 scopes are allowed on MCP and read-only hooks; 9 scopes are rejected.
        let eight_scopes: Vec<String> = (0..8).map(|i| format!("proj:{i:032x}")).collect();
        let mut ok_eight = base_request(Tool::Generic, Part::Mcp);
        ok_eight.scopes = eight_scopes.clone();
        assert!(render(&ok_eight).is_ok(), "8 scopes must be accepted");

        let mut nine_scopes = eight_scopes;
        nine_scopes.push(format!("proj:{:032x}", 8));
        let mut too_many = base_request(Tool::Generic, Part::Mcp);
        too_many.scopes = nine_scopes;
        let err = render(&too_many).expect_err("9 scopes must be rejected");
        assert_eq!(err, Error::TooManyScopes { count: 9, max: 8 });
        assert_eq!(err.cli_exit_code(), 2);

        let long_bank = "b".repeat(129);
        for bad_bank in [
            "bank with space",
            "bank\nnewline",
            "bank/slash",
            "bank;semi",
            long_bank.as_str(),
        ] {
            let mut req = base_request(Tool::ClaudeCode, Part::Mcp);
            req.bank_id = Some(bad_bank.to_owned());
            let err = render(&req).expect_err(&format!("invalid bank_id {bad_bank:?} must fail"));
            assert_eq!(err, Error::InvalidBankId, "bank_id {bad_bank:?}");
            assert_eq!(err.cli_exit_code(), 2);
        }

        let mut ok_bank = base_request(Tool::ClaudeCode, Part::Mcp);
        ok_bank.bank_id = Some("bank_vec.1:a-b".to_owned());
        assert!(render(&ok_bank).is_ok());
    }
}
