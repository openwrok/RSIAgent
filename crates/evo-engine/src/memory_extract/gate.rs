//! Which prepared events may be a source of memory (plan2:AM-11, plan2:D-64):
//! results of commands and edits, never what a model or a person said.
use super::prepare::{EventKind, ToolClass, TraceEvent};
use std::cell::OnceCell;
use std::collections::{BTreeMap, VecDeque};

/// Their output is the text of a file or a page (an initial list).
const READ_ONLY: [&str; 10] = [
    "cat", "less", "head", "tail", "curl", "wget", "grep", "rg", "find", "ls",
];
const READ_ONLY_GIT: [&str; 3] = ["log", "show", "diff"];
/// How deep `sh -c` and `env -S` may nest before the command is refused.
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
/// whole. Each command between `;`, `&`, `&&`, `||`, newlines, backticks and
/// parentheses is judged by the first stage of its pipeline; `sudo`, `env`,
/// `time`, `nohup` and `sh -c` are looked through. An unclosed quote or no
/// command at all counts as read-only.
fn reads_verbatim(command: &str, depth: usize) -> bool {
    let Some(commands) = first_stages(command) else {
        return true;
    };
    commands.is_empty() || commands.iter().any(|words| runs_read_only(words, depth))
}

/// The verdict on one simple command, given as its words.
fn runs_read_only(words: &[String], mut depth: usize) -> bool {
    let mut words: VecDeque<String> = words.iter().cloned().collect();
    let mut wrapper = "";
    while let Some(word) = words.pop_front() {
        let word = word.as_str();
        if matches!(
            word,
            "!" | "{" | "}" | "if" | "then" | "else" | "elif" | "do"
        ) || matches!(word, "while" | "until")
            || is_assignment(word)
        {
            continue;
        }
        if word.starts_with('-') {
            let Some((option, joined)) = value_option(wrapper, word) else {
                continue;
            };
            let value = joined.map(str::to_owned).or_else(|| words.pop_front());
            if wrapper == "env" && matches!(option, "S" | "split-string") {
                // The value is a command line, and env also reads its words as
                // further arguments of its own. Its escapes and variables are
                // not followed.
                let Some(line) = value else {
                    return true;
                };
                if line.contains(['\\', '$'])
                    || depth >= SHELL_DEPTH
                    || reads_verbatim(&line, depth + 1)
                {
                    return true;
                }
                depth += 1;
                let split = first_stages(&line).unwrap_or_default();
                for word in split.into_iter().flatten().rev() {
                    words.push_front(word);
                }
            }
            continue;
        }
        let program = word.rsplit('/').next().unwrap_or(word);
        match program {
            "sudo" => wrapper = "sudo",
            "env" => wrapper = "env",
            "time" => wrapper = "time",
            "nohup" => wrapper = "nohup",
            "sh" | "bash" | "zsh" | "dash" => {
                return shell_script(words).is_some_and(|script| {
                    depth >= SHELL_DEPTH || reads_verbatim(&script, depth + 1)
                });
            }
            "git" => {
                while let Some(word) = words.pop_front() {
                    if ["-C", "-c", "--git-dir", "--work-tree", "--namespace"]
                        .contains(&word.as_str())
                        || word == "--config-env"
                    {
                        words.pop_front();
                    } else if !word.starts_with('-') {
                        return READ_ONLY_GIT.contains(&word.as_str());
                    }
                }
                return false;
            }
            _ => return READ_ONLY.contains(&program),
        }
    }
    false
}

/// The option of a wrapper in `word` that takes a value, and the value when it
/// is joined to it. Long names may be shortened; short options may be joined.
fn value_option<'a>(wrapper: &str, word: &'a str) -> Option<(&'a str, Option<&'a str>)> {
    let (short, long): (&str, &[&str]) = match wrapper {
        "sudo" => (
            "aCcDghpRrTtUu",
            &[
                "auth-type",
                "chdir",
                "chroot",
                "close-from",
                "command-timeout",
                "group",
                "host",
                "login-class",
                "other-user",
                "prompt",
                "role",
                "type",
                "user",
            ],
        ),
        "env" => ("aCPSu", &["argv0", "chdir", "split-string", "unset"]),
        "time" => ("fo", &["format", "output"]),
        _ => return None,
    };
    if let Some(name) = word.strip_prefix("--") {
        let (name, value) = match name.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (name, None),
        };
        let full = long.iter().find(|full| full.starts_with(name))?;
        // `--` alone ends the options.
        return (!name.is_empty()).then_some((
            if *full == "split-string" {
                "split-string"
            } else {
                name
            },
            value,
        ));
    }
    let at = word.find(|c| short.contains(c))?;
    let value = &word[at + 1..];
    Some((&word[at..at + 1], (!value.is_empty()).then_some(value)))
}

/// The command line a shell takes from `-c`, given the shell's arguments.
fn shell_script(words: VecDeque<String>) -> Option<String> {
    let mut words = words.into_iter().peekable();
    let mut inline = false;
    while let Some(word) = words.next() {
        match word.as_str() {
            "--rcfile" | "--init-file" => {
                words.next();
            }
            long if long.starts_with("--") => {}
            flags if flags.starts_with(['-', '+']) => {
                inline |= flags.starts_with('-') && flags.contains('c');
                for _ in flags.matches(['o', 'O']) {
                    words.next_if(|name| !name.starts_with(['-', '+']));
                }
            }
            _ => return inline.then_some(word),
        }
    }
    None
}

fn is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    })
}

/// The words of the first pipeline stage of each command, unquoted and without
/// its redirections. `None` when a quote is left open.
fn first_stages(command: &str) -> Option<Vec<Vec<String>>> {
    let mut commands = Vec::new();
    let mut words: Vec<String> = Vec::new();
    let mut word: Option<String> = None;
    // Whether the word was quoted or escaped in part.
    let mut quoted = false;
    // Whether the next word is the target of a redirection, and whether this
    // command has had one.
    let (mut target, mut redirected) = (false, false);
    let mut piped = false;
    // The unquoted `$` characters just read, for `$'…'`.
    let mut dollars = 0usize;
    let mut backtick = false;
    let mut chars = command.chars().peekable();
    loop {
        let c = chars.next();
        let ansi = dollars % 2 == 1;
        dollars = if c == Some('$') { dollars + 1 } else { 0 };
        match c {
            Some('\'') => {
                let word = word.get_or_insert_default();
                quoted = true;
                loop {
                    match chars.next()? {
                        '\'' => break,
                        '\\' if ansi => word.extend(['\\', chars.next()?]),
                        c => word.push(c),
                    }
                }
                continue;
            }
            Some('"') => {
                let word = word.get_or_insert_default();
                quoted = true;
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
                    quoted = true;
                }
                continue;
            }
            Some('#') if word.is_none() => {
                // A comment inside backticks ends where they do.
                while chars
                    .next_if(|&c| c != '\n' && !(backtick && c == '`'))
                    .is_some()
                {}
                continue;
            }
            Some(c)
                if !matches!(
                    c,
                    ' ' | '\t' | '\r' | '\n' | ';' | '&' | '|' | '(' | ')' | '<' | '>' | '`'
                ) =>
            {
                word.get_or_insert_default().push(c);
                continue;
            }
            _ => {}
        }
        let redirect = matches!(c, Some('<' | '>')) || c == Some('&') && chars.peek() == Some(&'>');
        // Digits that touch the operator name its descriptor.
        if redirect
            && !quoted
            && word
                .as_deref()
                .is_some_and(|w| w.bytes().all(|b| b.is_ascii_digit()))
        {
            word = None;
        }
        if let Some(word) = word.take()
            && !std::mem::take(&mut target)
            && !piped
        {
            words.push(word);
        }
        quoted = false;
        if redirect {
            while chars
                .next_if(|&c| matches!(c, '<' | '>' | '&' | '|' | '-'))
                .is_some()
            {}
            (target, redirected) = (true, true);
            continue;
        }
        match c {
            Some(' ' | '\t' | '\r') => {}
            // `||` ends the command; `|` and `|&` start a later stage.
            Some('|') if chars.next_if_eq(&'|').is_none() => {
                chars.next_if_eq(&'&');
                (target, piped) = (false, true);
            }
            _ => {
                backtick ^= c == Some('`');
                if !words.is_empty() || redirected && !piped {
                    commands.push(std::mem::take(&mut words));
                }
                (target, redirected, piped) = (false, false, false);
                if c.is_none() {
                    return Some(commands);
                }
            }
        }
    }
}
