//! Which prepared events may be a source of memory (plan2:AM-11, plan2:D-64):
//! results of commands and edits, never what a model or a person said.
use super::prepare::{EventKind, ToolClass, TraceEvent};
use std::cell::OnceCell;
use std::collections::BTreeMap;

/// Their output is the text of a file or a page (an initial list).
const READ_ONLY: [&str; 10] = [
    "cat", "less", "head", "tail", "curl", "wget", "grep", "rg", "find", "ls",
];
const READ_ONLY_GIT: [&str; 3] = ["log", "show", "diff"];
/// How deep `sh -c` may nest before the command is refused.
const SHELL_DEPTH: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gated {
    /// `event_index` of each event that passed, ascending.
    pub passed_event_indexes: Vec<u64>,
    pub gap_reasons: Vec<String>,
}

pub fn gate(events: &[TraceEvent]) -> Gated {
    let mut ordered: Vec<&TraceEvent> = events.iter().collect();
    ordered.sort_by_key(|event| event.event_index);
    // The latest call of each id seen so far, and whether its command reads
    // verbatim: judged once, however many results it has.
    let mut calls: BTreeMap<&str, (&TraceEvent, OnceCell<bool>)> = BTreeMap::new();
    let mut out = Gated {
        passed_event_indexes: Vec::new(),
        gap_reasons: Vec::new(),
    };
    for event in ordered {
        let edit_or_exec = matches!(event.tool_class, Some(ToolClass::Exec | ToolClass::Edit));
        let passes = match event.kind {
            EventKind::Message => false,
            EventKind::ToolCall => {
                if let Some(id) = event.call_id.as_deref() {
                    calls.insert(id, (event, OnceCell::new()));
                }
                false
            }
            EventKind::FileChange => edit_or_exec,
            EventKind::ToolResult => {
                let call = event
                    .call_id
                    .as_deref()
                    .and_then(|id| calls.get(id))
                    .filter(|(call, _)| call.event_index < event.event_index);
                match call {
                    None => {
                        out.gap_reasons
                            .push(format!("orphan_tool_result:{}", event.event_index));
                        false
                    }
                    Some((call, verbatim)) => edit_or_exec && result_passes(event, call, verbatim),
                }
            }
        };
        if passes {
            out.passed_event_indexes.push(event.event_index);
        }
    }
    out
}

fn result_passes(result: &TraceEvent, call: &TraceEvent, verbatim: &OnceCell<bool>) -> bool {
    let exec = |event: &TraceEvent| event.tool_class == Some(ToolClass::Exec);
    if !exec(result) && !exec(call) {
        return true;
    }
    // An exec whose program is unknown cannot be shown to be outside the list.
    let of_call = |command| *verbatim.get_or_init(|| reads_verbatim(command, 0));
    (call.command.is_some() || result.command.is_some())
        && !call.command.as_deref().is_some_and(of_call)
        && !(result.command.as_deref()).is_some_and(|command| reads_verbatim(command, 0))
        && result.outcome.is_some()
        && !only_questions(result.content.as_deref().unwrap_or(""))
}

fn only_questions(content: &str) -> bool {
    let mut lines = content.lines().map(str::trim).filter(|l| !l.is_empty());
    let asks = |line: &str| line.ends_with(['?', '？']);
    lines.next().is_some_and(asks) && lines.all(asks)
}

/// Whether a command line runs a read-only program, so that its output is refused
/// whole. Each command between `;`, `&`, `&&`, `||`, newlines and parentheses is
/// judged by the first stage of its pipeline; `sudo`, `env`, `time`, `nohup` and
/// `sh -c` are looked through. An unclosed quote or no command at all counts as
/// read-only.
fn reads_verbatim(command: &str, depth: usize) -> bool {
    let Some(commands) = first_stages(command) else {
        return true;
    };
    if commands.is_empty() {
        return true;
    }
    commands.iter().any(|words| {
        let mut words = words.iter().map(String::as_str);
        let mut wrapper = "";
        while let Some(word) = words.next() {
            // A redirection and, when it stands alone, its target.
            let redirect = word.trim_start_matches(|c: char| c.is_ascii_digit() || c == '&');
            if redirect.starts_with(['<', '>']) {
                if redirect
                    .trim_start_matches(['<', '>', '&', '|', '-'])
                    .is_empty()
                {
                    words.next();
                }
                continue;
            }
            if matches!(
                word,
                "!" | "{" | "}" | "if" | "then" | "else" | "elif" | "do"
            ) || matches!(word, "while" | "until")
                || is_assignment(word)
            {
                continue;
            }
            if word.starts_with('-') {
                let takes_value = match wrapper {
                    "sudo" => ["-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U"].as_slice(),
                    "env" => &["-u", "-C", "-S"],
                    "time" => &["-o", "-f"],
                    _ => &[],
                };
                if takes_value.contains(&word) {
                    words.next();
                }
                continue;
            }
            let program = word.rsplit('/').next().unwrap_or(word);
            match program {
                "sudo" | "env" | "time" | "nohup" => wrapper = program,
                "sh" | "bash" | "zsh" | "dash" => {
                    let inline = words
                        .by_ref()
                        .any(|w| w.starts_with('-') && !w.starts_with("--") && w.contains('c'));
                    return match words.next() {
                        Some(script) if inline => {
                            depth >= SHELL_DEPTH || reads_verbatim(script, depth + 1)
                        }
                        _ => false,
                    };
                }
                "git" => {
                    while let Some(word) = words.next() {
                        if ["-C", "-c", "--git-dir", "--work-tree", "--namespace"].contains(&word)
                            || word == "--config-env"
                        {
                            words.next();
                        } else if !word.starts_with('-') {
                            return READ_ONLY_GIT.contains(&word);
                        }
                    }
                    return false;
                }
                _ => return READ_ONLY.contains(&program),
            }
        }
        false
    })
}

fn is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    })
}

/// The words of the first pipeline stage of each command, unquoted. `None` when
/// a quote is left open.
fn first_stages(command: &str) -> Option<Vec<Vec<String>>> {
    let mut commands = Vec::new();
    let mut words: Vec<String> = Vec::new();
    let mut word: Option<String> = None;
    let mut piped = false;
    let mut chars = command.chars().peekable();
    loop {
        let c = chars.next();
        match c {
            Some('\'') => {
                let word = word.get_or_insert_default();
                loop {
                    match chars.next()? {
                        '\'' => break,
                        c => word.push(c),
                    }
                }
                continue;
            }
            Some('"') => {
                let word = word.get_or_insert_default();
                loop {
                    match chars.next()? {
                        '"' => break,
                        '\\' => match chars.next()? {
                            '\n' => {}
                            c @ ('"' | '\\' | '$' | '`') => word.push(c),
                            c => word.extend(['\\', c]),
                        },
                        c => word.push(c),
                    }
                }
                continue;
            }
            Some('\\') => {
                if let Some(c) = chars.next()
                    && c != '\n'
                {
                    word.get_or_insert_default().push(c);
                }
                continue;
            }
            Some('#') if word.is_none() => {
                while chars.next_if(|&c| c != '\n').is_some() {}
                continue;
            }
            // Part of a redirection such as `2>&1` or `&>log`.
            Some('&')
                if word.as_deref().is_some_and(|w| w.ends_with(['<', '>']))
                    || chars.peek() == Some(&'>') =>
            {
                word.get_or_insert_default().push('&');
                continue;
            }
            Some(c) if !matches!(c, ' ' | '\t' | '\r' | '\n' | ';' | '&' | '|' | '(' | ')') => {
                word.get_or_insert_default().push(c);
                continue;
            }
            _ => {}
        }
        if let Some(word) = word.take()
            && !piped
        {
            words.push(word);
        }
        match c {
            Some(' ' | '\t' | '\r') => {}
            // `||` ends the command; `|` and `|&` start a later stage.
            Some('|') if chars.next_if_eq(&'|').is_none() => {
                chars.next_if_eq(&'&');
                piped = true;
            }
            _ => {
                if !words.is_empty() {
                    commands.push(std::mem::take(&mut words));
                }
                piped = false;
                if c.is_none() {
                    return Some(commands);
                }
            }
        }
    }
}
