//! CLI adapter for `rsia init` (plan2:A2-30). Only `init files` exists so far;
//! `init instance` needs `memory.policy.enable`, which is not wired yet.

use clap::{Args, Subcommand};
use evo_bridge::init;
use std::io::Write;
use std::path::PathBuf;

#[derive(Debug, Args)]
pub(crate) struct InitArgs {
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

pub(crate) fn run(args: InitArgs) -> i32 {
    let InitCommand::Files { dir, tools } = args.command;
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
