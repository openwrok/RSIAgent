//! Every place in the management dispatcher that can write a terminal job state.
//! A new one, or one removed, has to be judged against the ledger closing of an
//! optimization step (plan2:D-122) before this table is changed.
//!
//! The scan reads source text. It does not see a write made by another crate, one
//! made through JSON, or one inside a macro. Nor does it see a terminal state
//! returned by a closure, one copied in with `clone_from`, one assigned after
//! destructuring the job, or a write made in another module of this crate.

use std::collections::BTreeMap;

/// How a site keeps an optimization step from ending past its ledger rows.
#[derive(Debug, Clone, Copy)]
#[allow(dead_code)] // the reasons are read by whoever edits the table
enum Kind {
    /// The closing itself.
    Closing,
    /// Looks up the job's dispatch group in the transaction that writes.
    ChecksGroup,
    /// Takes effect only after the ledger closing has run.
    AfterClosing(&'static str),
    /// Cannot write the end of an optimization step.
    Unrelated(&'static str),
}
use Kind::{AfterClosing, ChecksGroup, Closing, Unrelated};

const SITES: &[(&str, &str, usize, Kind)] = &[
    (
        "dispatch.rs",
        "run_job",
        1,
        AfterClosing(
            "the private-input fault of a claimed step is an outcome; finish_observed_worker applies it",
        ),
    ),
    ("dispatch.rs", "claim_or_close", 4, ChecksGroup),
    ("dispatch.rs", "record_background_error", 1, ChecksGroup),
    (
        "dispatch.rs",
        "persist_management_with_approval_presence",
        1,
        Unrelated("creates the job Queued"),
    ),
    (
        "dispatch.rs",
        "admit_optimization_step_v2",
        1,
        Unrelated("creates the job Queued"),
    ),
    (
        "dispatch.rs",
        "original_end_code",
        1,
        Unrelated("applies the outcome to a copy that is never written"),
    ),
    (
        "dispatch.rs",
        "execute_request_with_smoke_and_approval",
        2,
        AfterClosing("worker outcome, persisted only by finish_observed_worker"),
    ),
    (
        "dispatch.rs",
        "run_optimization_management",
        6,
        AfterClosing(
            "worker outcome, persisted only by finish_observed_worker; a route that cannot be \
             built ends here",
        ),
    ),
    (
        "dispatch.rs",
        "execution_outcome",
        1,
        AfterClosing("worker outcome, persisted only by finish_observed_worker"),
    ),
    (
        "dispatch.rs",
        "run_experiment_register",
        1,
        Unrelated("experiment.register only"),
    ),
    (
        "dispatch.rs",
        "run_experiment_register_current",
        1,
        Unrelated("experiment.register only"),
    ),
    (
        "dispatch.rs",
        "run_evaluation_start",
        1,
        Unrelated("evaluation.start only"),
    ),
    (
        "dispatch.rs",
        "run_evaluation_status",
        1,
        Unrelated("evaluation.status only"),
    ),
    (
        "dispatch.rs",
        "run_trace_export_prepare",
        1,
        Unrelated("trace.export only"),
    ),
    (
        "dispatch.rs",
        "trace_export_prepare_in_session",
        1,
        Unrelated("trace.export only"),
    ),
    (
        "dispatch.rs",
        "run_trace_export_publish",
        1,
        Unrelated("trace.export only"),
    ),
    (
        "dispatch.rs",
        "trace_export_abort_in_session",
        1,
        Unrelated("trace.export only"),
    ),
    (
        "dispatch.rs",
        "run_budget_root_authorize",
        2,
        Unrelated("budget.root.authorize only"),
    ),
    (
        "dispatch.rs",
        "run_budget_stage_plan_bind",
        2,
        Unrelated("budget.stage_plan.bind only"),
    ),
    (
        "dispatch.rs",
        "run_budget_calls_list_open",
        2,
        Unrelated("budget.calls.list_open only"),
    ),
    (
        "dispatch.rs",
        "run_budget_call_reconcile",
        4,
        Unrelated("budget.call.reconcile only"),
    ),
    (
        "dispatch.rs",
        "run_import_register",
        2,
        Unrelated("import.register only"),
    ),
    (
        "dispatch.rs",
        "run_import_execute",
        2,
        Unrelated("import.execute only"),
    ),
    (
        "dispatch.rs",
        "export_completed_outcome",
        1,
        Unrelated("export.complete only"),
    ),
    (
        "dispatch.rs",
        "run_asset_stage",
        3,
        Unrelated("asset.stage only"),
    ),
    (
        "dispatch.rs",
        "run_asset_abort",
        3,
        Unrelated("asset.abort only"),
    ),
    (
        "dispatch.rs",
        "run_asset_handoff",
        3,
        Unrelated("asset.handoff only"),
    ),
    (
        "dispatch.rs",
        "run_export_prepare",
        3,
        Unrelated("export.prepare only"),
    ),
    (
        "dispatch.rs",
        "run_export_complete",
        4,
        Unrelated("export.complete only"),
    ),
    (
        "dispatch.rs",
        "run_export_abort",
        3,
        Unrelated("export.abort only"),
    ),
    (
        "dispatch.rs",
        "run_monitoring_drift_record",
        3,
        Unrelated("monitoring.drift.record only"),
    ),
    (
        "dispatch.rs",
        "run_consolidation_trigger",
        3,
        Unrelated("consolidation.trigger only"),
    ),
    (
        "dispatch.rs",
        "run_probe_compose_enable",
        3,
        Unrelated("development.probe_compose.enable only"),
    ),
    (
        "dispatch.rs",
        "run_probe_compose_disable",
        3,
        Unrelated("development.probe_compose.disable only"),
    ),
    (
        "dispatch.rs",
        "run_development_control_register",
        3,
        Unrelated("development.control.register only"),
    ),
    (
        "dispatch.rs",
        "run_source_revoke",
        3,
        Unrelated("source.revoke only"),
    ),
    (
        "dispatch.rs",
        "run_service_register",
        5,
        Unrelated("service.register only"),
    ),
    (
        "dispatch.rs",
        "finish_service_register",
        3,
        Unrelated("service.register only"),
    ),
    (
        "dispatch.rs",
        "service_register_failed_outcome",
        1,
        Unrelated("service.register only"),
    ),
    (
        "dispatch.rs",
        "run_host_surface_register",
        4,
        Unrelated("host_surface.register only"),
    ),
    (
        "dispatch.rs",
        "run_cleanup_continue",
        4,
        Unrelated("cleanup.continue only"),
    ),
    (
        "dispatch.rs",
        "run_seed_install",
        3,
        Unrelated("seed.install only"),
    ),
    (
        "dispatch.rs",
        "run_seed_reset_stage",
        3,
        Unrelated("seed.reset_stage only"),
    ),
    ("dispatch.rs", "run_replay", 1, Unrelated("replay.run only")),
    (
        "dispatch.rs",
        "run_curriculum_step",
        1,
        Unrelated("curriculum.step only"),
    ),
    (
        "dispatch.rs",
        "run_exploration_start",
        1,
        Unrelated("exploration.start only"),
    ),
    (
        "dispatch.rs",
        "optimization_terminal_outcome_with_compiled",
        3,
        AfterClosing(
            "builds an outcome for finish_observed_worker; a service retired during a step fails \
             it, and that failure is closed on the ledger like any other outcome",
        ),
    ),
    (
        "dispatch.rs",
        "optimization_partial_outcome",
        1,
        AfterClosing("builds an outcome for finish_observed_worker"),
    ),
    (
        "dispatch.rs",
        "optimization_accounting_progress",
        1,
        AfterClosing("builds an outcome for finish_observed_worker"),
    ),
    (
        "dispatch.rs",
        "consumer_progress",
        15,
        AfterClosing("rebuilds outcomes that only finish_observed_worker applies"),
    ),
    (
        "dispatch.rs",
        "restored_terminal",
        4,
        AfterClosing("maps a pending end; its callers are listed here"),
    ),
    (
        "dispatch.rs",
        "apply_completed_outcome",
        3,
        AfterClosing("applies an outcome; every caller is listed here"),
    ),
    (
        "dispatch.rs",
        "finish_claim",
        1,
        AfterClosing("only called by finish_observed_worker, for other operations"),
    ),
    (
        "dispatch.rs",
        "finish_export_complete",
        2,
        Unrelated("export.complete only"),
    ),
    (
        "dispatch.rs",
        "export_tree_unverified",
        1,
        Unrelated("export.complete only"),
    ),
    (
        "dispatch.rs",
        "recover_export_complete",
        2,
        Unrelated("export.complete only"),
    ),
    (
        "dispatch.rs",
        "route_of_another_build",
        1,
        AfterClosing(
            "the outcome of a restarted step, handed to finish_observed_worker ahead of the closing",
        ),
    ),
    (
        "dispatch.rs",
        "finish_observed_worker",
        13,
        AfterClosing("an optimization step goes through the ledger closing first"),
    ),
    ("dispatch.rs", "close_unbalanced_optimization", 2, Closing),
    ("dispatch.rs", "cancel_job_atomic", 2, ChecksGroup),
    (
        "dispatch.rs",
        "is_terminal",
        1,
        Unrelated("a predicate, no write"),
    ),
    (
        "dispatch/backup.rs",
        "outcome",
        2,
        Unrelated("backup.create only"),
    ),
    (
        "dispatch/backup.rs",
        "before_publication",
        1,
        Unrelated("backup.create only"),
    ),
    (
        "dispatch/backup.rs",
        "execute",
        1,
        Unrelated("backup.create only"),
    ),
    (
        "dispatch/backup.rs",
        "finish_observed",
        5,
        Unrelated("backup.create only"),
    ),
    (
        "dispatch/memory_cleanup.rs",
        "failure_exit",
        2,
        Unrelated("memory.cleanup.run only"),
    ),
    (
        "dispatch/memory_cleanup.rs",
        "execute",
        2,
        Unrelated("memory.cleanup.run only"),
    ),
    (
        "dispatch/memory_records_archive.rs",
        "failure_exit",
        3,
        Unrelated("memory.records.archive only"),
    ),
    (
        "dispatch/memory_records_archive.rs",
        "execute",
        2,
        Unrelated("memory.records.archive only"),
    ),
    (
        "dispatch/memory_taint.rs",
        "failed",
        2,
        Unrelated("memory.taint.trace only"),
    ),
    (
        "dispatch/memory_taint.rs",
        "execute",
        2,
        Unrelated("memory.taint.trace only"),
    ),
];

const TERMINAL: [&str; 4] = ["Failed", "Blocked", "Cancelled", "Succeeded"];
/// Helpers that write, or yield, a terminal state without naming one.
const HELPERS: [&str; 4] = [
    "apply_completed_outcome(",
    "finish_claim(",
    "commit_management_outcome(",
    "restored_terminal(",
];

fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn declared_function(line: &str) -> Option<&str> {
    let mut rest = line.trim_start();
    for prefix in ["pub(crate) ", "pub(super) ", "pub ", "async "] {
        rest = rest.strip_prefix(prefix).unwrap_or(rest);
    }
    let name = rest.strip_prefix("fn ")?;
    name.split(|c| !is_word(c)).next()
}

fn hits(code: &str) -> usize {
    let mut hits = 0;
    // An assignment of anything but a literal unfinished state, including one
    // whose value is on the next line.
    let mut assigns = false;
    for (i, found) in code.match_indices(".state =") {
        let rest = &code[i + found.len()..];
        if rest.starts_with('=') {
            continue;
        }
        assigns = true;
        let unfinished = ["Queued;", "Running;", "Draining;"]
            .iter()
            .any(|state| rest.trim_start() == format!("ManagementJobState::{state}"));
        hits += usize::from(!unfinished);
    }
    // A terminal variant used as a value: struct literals, tuples, returns.
    if !assigns {
        for (i, found) in code.match_indices("ManagementJobState::") {
            let rest = &code[i + found.len()..];
            let Some(state) = TERMINAL.iter().find(|state| rest.starts_with(**state)) else {
                continue;
            };
            let before = code[..i].trim_end();
            let after = rest[state.len()..].trim_start();
            let read = ["==", "!=", "|", "matches!("]
                .iter()
                .any(|end| before.ends_with(end))
                || after.starts_with("=>")
                || after.starts_with('|');
            hits += usize::from(!read);
        }
    }
    for (i, found) in code.match_indices("&mut ") {
        let rest = &code[i + found.len()..];
        let path = rest
            .split(|c| !(is_word(c) || c == '.'))
            .next()
            .unwrap_or("");
        hits += usize::from(path.ends_with(".state"));
    }
    if declared_function(code).is_none() {
        for helper in HELPERS {
            hits += code
                .match_indices(helper)
                .filter(|(i, _)| !code[..*i].ends_with(is_word))
                .count();
        }
    }
    let literal = code.ends_with("ManagementJobV2 {")
        && !["struct", "impl", "->"]
            .iter()
            .any(|word| code.contains(word));
    hits + usize::from(literal)
}

/// The source above its test module.
fn production(source: &str) -> Vec<&str> {
    let lines: Vec<&str> = source.lines().collect();
    let tests = (0..lines.len()).find(|&i| {
        lines[i] == "#[cfg(test)]"
            && lines[i + 1..]
                .iter()
                .find(|line| !line.starts_with("#["))
                .is_some_and(|line| line.starts_with("mod ") && line.ends_with('{'))
    });
    lines[..tests.unwrap_or(lines.len())].to_vec()
}

#[test]
fn every_terminal_write_is_listed() {
    let mut files = vec!["dispatch.rs".to_owned()];
    let mut directories = vec!["dispatch".to_owned()];
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(format!("src/{directory}")).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            let path = format!("{directory}/{name}");
            if entry.file_type().unwrap().is_dir() {
                directories.push(path);
            } else {
                files.push(path);
            }
        }
    }
    let mut found = BTreeMap::new();
    for file in files {
        let source = std::fs::read_to_string(format!("src/{file}")).unwrap();
        let mut function = "-".to_owned();
        for line in production(&source) {
            if let Some(name) = declared_function(line) {
                function = name.to_owned();
            }
            let count = hits(line.split("//").next().unwrap_or(""));
            if count > 0 {
                *found.entry((file.clone(), function.clone())).or_insert(0) += count;
            }
        }
    }
    let listed: BTreeMap<_, _> = SITES
        .iter()
        .map(|(file, function, count, _)| (((*file).to_owned(), (*function).to_owned()), *count))
        .collect();
    assert_eq!(listed.len(), SITES.len(), "a function is listed twice");
    assert_eq!(found, listed);
}
