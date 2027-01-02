//! CLI adapter for `rsia mcp-config` (plan2:MT-16, plan2:MT-18, plan2:D-106,
//! plan2:D-115, plan2:D-121, plan2:RV-73).
//!
//! Renders host configuration snippets purely in memory via
//! `evo_bridge::mcp_config::render`. Never opens the data directory, never
//! reads token files, never writes files, and never performs network I/O.

use clap::{ArgAction, Args};
use evo_bridge::mcp_config::{self, Error, OpenCodeGeneration, Part, Request, Tool};
use std::io::{self, Write};
use std::str::FromStr;

#[derive(Debug, Args)]
pub(crate) struct McpConfigArgs {
    /// Target host tool (`claude-code`, `codex`, `gemini-cli`, `opencode`, `antigravity`, `cursor`, `pi`, `generic`).
    #[arg(long)]
    pub tool: String,
    /// Configuration fragment to render (`mcp` or `hooks`).
    #[arg(long)]
    pub part: String,
    /// Loopback HTTP origin of `rsia serve` (`http://127.0.0.1:<port>` or `http://[::1]:<port>`).
    #[arg(long)]
    pub endpoint: String,
    /// Path string to embed for the Agent token file (never opened or read).
    #[arg(long)]
    pub token_file: String,
    /// Optional path string to embed for the Host token file (never opened or read).
    #[arg(long)]
    pub host_token_file: Option<String>,
    /// State directory path required for `--part hooks` (never created or read).
    #[arg(long)]
    pub state_dir: Option<String>,
    /// OpenCode plugin generation (`v1` or `v2`, valid only with `--tool opencode`).
    #[arg(long)]
    pub opencode_generation: Option<String>,
    /// Optional memory bank identifier forwarded to bridge and hook commands.
    #[arg(long)]
    pub bank_id: Option<String>,
    /// Repeatable scope identifier forwarded to bridge and hook commands.
    #[arg(long = "scope", action = ArgAction::Append)]
    pub scopes: Vec<String>,
}

pub(crate) fn run(args: McpConfigArgs) -> i32 {
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let code = run_with_io(args, &mut stdout, &mut stderr);
    let _ = stdout.flush();
    let _ = stderr.flush();
    code
}

pub(crate) fn run_with_io(
    args: McpConfigArgs,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    match render_args(args) {
        Ok((request, rendered)) => {
            if stdout.write_all(rendered.as_bytes()).is_err() || stdout.flush().is_err() {
                let _ = writeln!(
                    stderr,
                    "stdout_write_failed: unable to write mcp-config output"
                );
                return 2;
            }
            write_stderr_notices(&request, stderr);
            0
        }
        Err(error) => {
            let _ = writeln!(stderr, "{error}");
            error.cli_exit_code()
        }
    }
}

fn write_stderr_notices(request: &Request, stderr: &mut dyn Write) {
    for notice in mcp_config::hooks_stderr_notices(request) {
        let _ = writeln!(stderr, "{notice}");
    }
}

fn render_args(args: McpConfigArgs) -> Result<(Request, String), Error> {
    let tool = Tool::from_str(&args.tool).map_err(|_| Error::UnknownTool)?;
    let part = Part::from_str(&args.part)?;
    let opencode_generation = args
        .opencode_generation
        .as_deref()
        .map(OpenCodeGeneration::from_str)
        .transpose()?;

    let request = Request {
        tool,
        part,
        endpoint: args.endpoint,
        token_file: args.token_file,
        host_token_file: args.host_token_file,
        state_dir: args.state_dir,
        opencode_generation,
        bank_id: args.bank_id,
        scopes: args.scopes,
    };
    let rendered = mcp_config::render(&request)?;
    Ok((request, rendered))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_stderr_notices_emits_multi_scope_capture_notice_once() {
        let req = Request {
            tool: Tool::Codex,
            part: Part::Hooks,
            endpoint: "http://127.0.0.1:7788".to_owned(),
            token_file: "/tmp/agent.tok".to_owned(),
            host_token_file: Some("/tmp/host.tok".to_owned()),
            state_dir: Some("/tmp/state".to_owned()),
            opencode_generation: None,
            bank_id: None,
            scopes: vec!["team:a".to_owned(), "team:b".to_owned()],
        };
        let mut stderr = Vec::new();
        write_stderr_notices(&req, &mut stderr);
        let text = String::from_utf8(stderr).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("codex hooks must be trusted"));
        assert_eq!(lines[1], mcp_config::MULTI_SCOPE_CAPTURE_STDERR_NOTICE);
    }
}
