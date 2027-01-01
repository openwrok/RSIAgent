//! CLI adapter for `rsia init` (plan2:A2-30). Only `init files` exists so far;
//! `init instance` needs `memory.policy.enable`, which is not wired yet.

use clap::{Parser, Subcommand};
use evo_bridge::init;
use std::io::Write;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(name = "rsia init", about = "Prepare a local rsia installation")]
struct InitCli {
    #[command(subcommand)]
    command: InitCommand,
}

#[derive(Debug, Subcommand)]
enum InitCommand {
    /// Write the identities file and token files into a new or empty directory.
    Files {
        #[arg(long)]
        dir: PathBuf,
        /// Comma separated tool names; defaults to the required tool set.
        #[arg(long)]
        tools: Option<String>,
    },
}

/// `args` starts at the `init` word.
pub(crate) fn run(args: &[String]) -> i32 {
    let cli = match InitCli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(error) if error.exit_code() == 0 => {
            let _ = error.print();
            return 0;
        }
        Err(_) => {
            eprintln!("error: unexpected argument or invalid command line; use --help for usage");
            return 2;
        }
    };
    let InitCommand::Files { dir, tools } = cli.command;
    let result =
        init::parse_tools(tools.as_deref()).and_then(|tools| init::init_files(&dir, &tools));
    match result {
        Ok(report) => {
            let mut stdout = std::io::stdout().lock();
            let written = stdout
                .write_all(report.next_steps().as_bytes())
                .and_then(|()| stdout.flush());
            i32::from(written.is_err())
        }
        Err(error) => {
            eprintln!("{error}");
            error.exit_code()
        }
    }
}
