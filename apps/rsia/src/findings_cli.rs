//! CLI adapter for `rsia findings` (plan2:AM-54, plan2:AM-56, plan2:D-95,
//! plan2:D-111, plan2:H3-05).
//!
//! Runs completely outside `mount_gate`, `bootstrap`, and `Store::open` by
//! forwarding validated flags straight into `evo_bridge::findings`.

use clap::{Args, ValueEnum};
use evo_bridge::findings::{self, EXIT_ERROR, FindingsOptions, SeverityFilter};
use std::io::{self, Write};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "snake_case")]
pub(crate) enum FindingsSeverityArgument {
    Warn,
    Critical,
}

impl From<FindingsSeverityArgument> for SeverityFilter {
    fn from(value: FindingsSeverityArgument) -> Self {
        match value {
            FindingsSeverityArgument::Warn => SeverityFilter::Warn,
            FindingsSeverityArgument::Critical => SeverityFilter::Critical,
        }
    }
}

#[derive(Debug, Args)]
#[command(after_help = findings::HELP_TEXT)]
pub(crate) struct FindingsArgs {
    /// Loopback HTTP origin of `rsia serve` (`http://127.0.0.1:<port>` or `http://[::1]:<port>`).
    #[arg(long)]
    pub endpoint: String,
    /// Mode-0600 regular file owned by the current user holding the Observer token.
    #[arg(long)]
    pub observer_token_file: PathBuf,
    /// Minimum severity for exit code 1 and `--on-new` (`warn` or `critical`).
    #[arg(long, value_enum)]
    pub severity: Option<FindingsSeverityArgument>,
    /// Mode-0600 JSON state file recording already-reported `finding_key` values.
    #[arg(long)]
    pub state_file: Option<PathBuf>,
    /// User-supplied command run once when unseen matching unacknowledged findings exist.
    #[arg(long)]
    pub on_new: Option<String>,
}

pub(crate) fn run(args: FindingsArgs) -> i32 {
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let code = run_with_io(args, &mut stdout, &mut stderr);
    let _ = stdout.flush();
    let _ = stderr.flush();
    code
}

pub(crate) fn run_with_io(
    args: FindingsArgs,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    if args.endpoint.is_empty() {
        let _ = writeln!(stderr, "invalid_arguments: empty --endpoint");
        return EXIT_ERROR;
    }
    if args.observer_token_file.as_os_str().is_empty() {
        let _ = writeln!(stderr, "invalid_arguments: empty --observer-token-file");
        return EXIT_ERROR;
    }
    if args
        .state_file
        .as_ref()
        .is_some_and(|path| path.as_os_str().is_empty())
    {
        let _ = writeln!(stderr, "invalid_arguments: empty --state-file");
        return EXIT_ERROR;
    }
    if args
        .on_new
        .as_ref()
        .is_some_and(|command| command.trim().is_empty())
    {
        let _ = writeln!(stderr, "invalid_arguments: empty --on-new");
        return EXIT_ERROR;
    }

    let options = FindingsOptions {
        endpoint: args.endpoint,
        observer_token_file: args.observer_token_file,
        severity: args.severity.map(Into::into),
        state_file: args.state_file,
        on_new: args.on_new,
    };
    findings::run_findings(&options, stdout, stderr)
}
