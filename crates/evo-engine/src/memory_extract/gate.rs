//! Which prepared events may be a source of memory (plan2:AM-11, plan2:D-64):
//! results of commands and edits, never what a model or a person said.
use super::prepare::{EventKind, ToolClass, TraceEvent};
use std::cell::OnceCell;
use std::collections::{BTreeMap, VecDeque};
use std::iter::Peekable;
use std::str::Chars;

/// Their output is the text of a file or a page (an initial list).
const READ_ONLY: [&str; 10] = [
    "cat", "less", "head", "tail", "curl", "wget", "grep", "rg", "find", "ls",
];
const READ_ONLY_GIT: [&str; 3] = ["log", "show", "diff"];
/// Programs that may run what they read (an initial list).
const INTERPRETERS: [&str; 30] = [
    "sh", "bash", "zsh", "dash", "ash", "ksh", "fish", "csh", "tcsh", "su", "ssh", "xargs", "eval",
    "source", "python", "pypy", "ipython", "node", "nodejs", "deno", "bun", "perl", "ruby", "irb",
    "php", "lua", "julia", "R", "Rscript", "awk",
];
/// How deep `sh -c` and `env -S` may nest before the command is refused.
const SHELL_DEPTH: usize = 8;
/// What may be read to judge one command: this many times its length, plus the
/// spare, shared by every nested command line and both readings.
const BUDGET_FACTOR: usize = 4;
const BUDGET_SPARE: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gated {
    /// `event_index` of each event that passed, ascending.
    pub passed_event_indexes: Vec<u64>,
    pub gap_reasons: Vec<String>,
    /// Results refused because judging the command met the depth or the budget.
    pub limited_event_indexes: Vec<u64>,
    /// Bytes of command lines read, nested ones included.
    pub bytes_read: u64,
}

struct Budget {
    left: usize,
    read: u64,
    exceeded: bool,
}

#[derive(Clone, Copy)]
struct Reading {
    verbatim: bool,
    limited: bool,
}

pub fn gate(events: &[TraceEvent]) -> Gated {
    let mut ordered: Vec<&TraceEvent> = events.iter().collect();
    ordered.sort_by_key(|event| event.event_index);
    // The latest call of each id seen so far, and whether its command reads
    // verbatim: judged once, however many results it has.
    let mut calls: BTreeMap<&str, (&TraceEvent, OnceCell<Reading>)> = BTreeMap::new();
    let mut out = Gated {
        passed_event_indexes: Vec::new(),
        gap_reasons: Vec::new(),
        limited_event_indexes: Vec::new(),
        bytes_read: 0,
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
                    Some((call, verbatim)) => {
                        edit_or_exec && result_passes(event, call, verbatim, &mut out)
                    }
                }
            }
        };
        if passes {
            out.passed_event_indexes.push(event.event_index);
        }
    }
    out
}

fn result_passes(
    result: &TraceEvent,
    call: &TraceEvent,
    of_call: &OnceCell<Reading>,
    out: &mut Gated,
) -> bool {
    let exec = |event: &TraceEvent| event.tool_class == Some(ToolClass::Exec);
    if !exec(result) && !exec(call) {
        return true;
    }
    // An exec whose program is unknown cannot be shown to be outside the list.
    if call.command.is_none() && result.command.is_none() {
        return false;
    }
    let mut read = |command: &str| {
        let mut budget = Budget {
            left: BUDGET_FACTOR * command.len() + BUDGET_SPARE,
            read: 0,
            exceeded: false,
        };
        let verbatim = unread(command, 0, &mut budget).is_none();
        out.bytes_read += budget.read;
        Reading {
            verbatim,
            limited: budget.exceeded,
        }
    };
    let call = (call.command.as_deref()).map(|command| *of_call.get_or_init(|| read(command)));
    let refused = call.filter(|reading| reading.verbatim).or_else(|| {
        (result.command.as_deref())
            .map(read)
            .filter(|reading| reading.verbatim)
    });
    if let Some(reading) = refused {
        if reading.limited {
            out.limited_event_indexes.push(result.event_index);
        }
        return false;
    }
    result.outcome.is_some() && !only_questions(result.content.as_deref().unwrap_or(""))
}

fn only_questions(content: &str) -> bool {
    let mut lines = content.lines().map(str::trim).filter(|l| !l.is_empty());
    let asks = |line: &str| line.ends_with(['?', '？']);
    lines.next().is_some_and(asks) && lines.all(asks)
}

/// The commands of a command line that runs no read-only program. `None` when
/// it runs one, so that its output is refused whole. Each command between `;`,
/// `&`, `&&`, `||`, newlines, backticks and parentheses is judged by the first
/// stage of its pipeline; `sudo`, `env`, `time`, `nohup` and `sh -c` are looked
/// through. A read-only program other than `curl` and `wget` does not count when
/// its command has no pipe and sends stdout to an ordinary file by `>`, `>>` or
/// `1>`, and nowhere else. An unclosed quote, no command at all, a here-string,
/// a here-document that is unquoted, given to an interpreter or of doubtful end,
/// or a limit that is met counts as read-only.
fn unread(command: &str, depth: usize, budget: &mut Budget) -> Option<Vec<Command>> {
    let mut reading =
        |line: &str| parse(line, depth, budget).filter(|commands| !commands.is_empty());
    let commands = reading(command)?;
    // A POSIX shell takes `a &> f` for `a &` and then `> f`. Which shell runs the
    // line is not known, so both readings must pass.
    if command.contains("&>") {
        reading(&command.replace("&>", "& >"))?;
    }
    Some(commands)
}

#[derive(Default)]
struct Command {
    /// The words of the first pipeline stage, unquoted and without redirections.
    words: Vec<String>,
    stdout: Stdout,
    redirected: bool,
}

#[derive(Default, Clone, Copy, PartialEq)]
enum Stdout {
    #[default]
    Kept,
    /// All of it goes to an ordinary file, spelled in a way that is accepted.
    File,
    /// To a pipe, a descriptor or a special file, by another spelling, or it
    /// cannot be told.
    Elsewhere,
}

#[derive(PartialEq)]
enum Verdict {
    ReadOnly,
    /// A read-only program whose output goes to an ordinary file.
    ToFile,
    Other,
}

/// A path under `dev` or `proc` can lead back to the output; `/dev/null` cannot.
fn is_device(path: &str) -> bool {
    !path.ends_with("/dev/null") && path.split('/').any(|part| matches!(part, "dev" | "proc"))
}

fn is_ordinary_file(target: &str) -> bool {
    !target.is_empty()
        && !target.contains(['$', '`', '*', '?', '[', '{', '~'])
        && (target == "/dev/null"
            || !(target.split('/')).any(|part| matches!(part, "dev" | "proc" | "sys")))
}

/// The verdict on one command.
fn judge(command: &Command, mut depth: usize, budget: &mut Budget) -> Verdict {
    let listed = || {
        // An argument such as `-o /dev/stderr` writes past the redirection.
        let past = (command.words.iter()).any(|w| w.contains('/') && is_device(w));
        if command.stdout == Stdout::File && !past {
            Verdict::ToFile
        } else {
            Verdict::ReadOnly
        }
    };
    let mut words: VecDeque<String> = command.words.iter().cloned().collect();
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
                    return Verdict::ReadOnly;
                };
                if line.contains(['\\', '$']) {
                    return Verdict::ReadOnly;
                }
                if depth >= SHELL_DEPTH {
                    budget.exceeded = true;
                    return Verdict::ReadOnly;
                }
                depth += 1;
                let Some(split) = unread(&line, depth, budget) else {
                    return Verdict::ReadOnly;
                };
                for word in split.into_iter().flat_map(|c| c.words).rev() {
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
                // A redirection of the shell's own does not cover what its
                // command line sends elsewhere, so it is never `ToFile`.
                let reads = shell_script(words).is_some_and(|script| {
                    budget.exceeded |= depth >= SHELL_DEPTH;
                    depth >= SHELL_DEPTH || unread(&script, depth + 1, budget).is_none()
                });
                return if reads {
                    Verdict::ReadOnly
                } else {
                    Verdict::Other
                };
            }
            "git" => {
                while let Some(word) = words.pop_front() {
                    if ["-C", "-c", "--git-dir", "--work-tree", "--namespace"]
                        .contains(&word.as_str())
                        || word == "--config-env"
                    {
                        words.pop_front();
                    } else if !word.starts_with('-') {
                        return if READ_ONLY_GIT.contains(&word.as_str()) {
                            listed()
                        } else {
                            Verdict::Other
                        };
                    }
                }
                return Verdict::Other;
            }
            // What these fetch is refused wherever it goes.
            "curl" | "wget" => return Verdict::ReadOnly,
            _ if READ_ONLY.contains(&program) => return listed(),
            _ => return Verdict::Other,
        }
    }
    Verdict::Other
}

/// Whether a stage in a pipeline with a here-document may run its body. A stage
/// with no program of its own, such as a closing `}` or `done`, may pass it on
/// to any.
fn may_run_its_input(words: &[String]) -> bool {
    let name = |word: &str| {
        let base = word.rsplit('/').next().unwrap_or(word);
        base.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.')
            .to_owned()
    };
    let program = words.iter().find(|word| {
        !(is_assignment(word) || word.starts_with('-'))
            && !matches!(
                word.as_str(),
                "!" | "{"
                    | "}"
                    | "if"
                    | "then"
                    | "else"
                    | "elif"
                    | "fi"
                    | "do"
                    | "done"
                    | "while"
                    | "until"
                    | "esac"
                    | "sudo"
                    | "env"
                    | "time"
                    | "nohup"
            )
    });
    let has = |program: &str| words.iter().any(|word| name(word) == program);
    let option = |letters: &[char]| {
        (words.iter()).any(|w| w.starts_with('-') && !w.starts_with("--") && w.contains(letters))
    };
    program.is_none_or(|program| program == "." || program.contains('$'))
        || (words.iter()).any(|word| INTERPRETERS.contains(&name(word).as_str()))
        // A shell of `sudo`, and the string `env` splits.
        || has("sudo") && option(&['s', 'i'])
        || has("env") && (option(&['S']) || words.iter().any(|w| w.starts_with("--s")))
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

#[derive(Clone, Copy)]
enum Operator {
    /// `>`, `>>`.
    Write,
    /// `>|`, `>&`, `&>`, `&>>`.
    OtherWrite,
    /// `<`, `<>`, `<&`, `<<<`.
    Read,
    HereDocument {
        strip_tabs: bool,
    },
}

/// A redirection waiting for its target.
struct Redirect {
    operator: Operator,
    /// Whether a descriptor was named, and whether it is 1.
    names_stdout: Option<bool>,
    /// Named with zeros or in braces rather than as `1`.
    padded: bool,
}

struct HereDocument {
    end: String,
    strip_tabs: bool,
    /// Its command is a read-only program writing to an ordinary file.
    accepted: bool,
}

#[derive(Default)]
struct Parser {
    depth: usize,
    commands: Vec<Command>,
    command: Command,
    word: Option<String>,
    /// Whether the word was quoted or escaped in part.
    quoted: bool,
    redirect: Option<Redirect>,
    piped: bool,
    /// The words of the current stage after a pipe.
    later: Vec<String>,
    /// Something was met whose text may be run or sent back: an unquoted
    /// here-document, a here-string or one given to an interpreter.
    refused: bool,
    /// The here-documents opened on this line, and where those of the current
    /// command start.
    opened: Vec<HereDocument>,
    own: usize,
    parens: usize,
    backtick: bool,
    /// The lines of an earlier here-document were read as commands.
    read_as_commands: bool,
    /// Something was met that hides where a here-document starts or ends.
    doubt: bool,
}

impl Parser {
    fn end_word(&mut self) {
        let quoted = std::mem::take(&mut self.quoted);
        let Some(word) = self.word.take() else {
            return;
        };
        match self.redirect.take() {
            Some(redirect) => self.apply(redirect, Some(word), quoted),
            None if !self.piped => self.command.words.push(word),
            None => self.later.push(word),
        }
    }

    fn apply(&mut self, redirect: Redirect, target: Option<String>, quoted: bool) {
        let writes_stdout = match redirect.operator {
            Operator::Write | Operator::OtherWrite => redirect.names_stdout != Some(false),
            Operator::Read | Operator::HereDocument { .. } => redirect.names_stdout == Some(true),
        };
        if writes_stdout && !self.piped {
            let to_file = matches!(redirect.operator, Operator::Write)
                && !redirect.padded
                && target.as_deref().is_some_and(is_ordinary_file);
            if !to_file {
                self.command.stdout = Stdout::Elsewhere;
            } else if self.command.stdout == Stdout::Kept && !self.command.words.is_empty() {
                // One that stands before the program does not count.
                self.command.stdout = Stdout::File;
            }
        }
        if let Operator::HereDocument { strip_tabs } = redirect.operator {
            // Within a substitution its body may not be the lines that follow.
            self.doubt |= self.parens > 0 || self.backtick;
            // The body of an unquoted one is expanded.
            self.refused |= !quoted;
            self.opened.push(HereDocument {
                end: target.unwrap_or_default(),
                strip_tabs,
                accepted: false,
            });
        }
    }

    /// Ends the word and a redirection left without a target.
    fn end_stage(&mut self) {
        self.end_word();
        if let Some(redirect) = self.redirect.take() {
            self.apply(redirect, None, false);
        }
    }

    /// Ends a stage of a pipeline that may have been given a here-document.
    fn check_input(&mut self) {
        if self.own < self.opened.len() {
            let words = if self.piped {
                &self.later
            } else {
                &self.command.words
            };
            self.refused |= may_run_its_input(words);
        }
        self.later.clear();
    }

    /// `None` when the command reads verbatim.
    fn end_command(&mut self, budget: &mut Budget) -> Option<()> {
        self.check_input();
        if self.refused {
            return None;
        }
        let command = std::mem::take(&mut self.command);
        if !command.words.is_empty() || command.redirected && !self.piped {
            let verdict = judge(&command, self.depth, budget);
            if verdict == Verdict::ReadOnly {
                return None;
            }
            if verdict == Verdict::ToFile {
                for document in &mut self.opened[self.own..] {
                    document.accepted = true;
                }
            }
            self.commands.push(command);
        }
        self.own = self.opened.len();
        self.piped = false;
        Some(())
    }

    /// Takes the bodies that follow a line. `None` when one has to be skipped
    /// and its end is in doubt.
    fn end_line(&mut self, chars: &mut Peekable<Chars>) -> Option<()> {
        let opened = std::mem::take(&mut self.opened);
        self.own = 0;
        if !opened.iter().any(|document| document.accepted) {
            self.read_as_commands |= !opened.is_empty();
            return Some(());
        }
        if self.read_as_commands || self.doubt {
            return None;
        }
        for document in opened {
            let plain_end = !document.end.is_empty()
                && (document.end.bytes()).all(|b| b.is_ascii_alphanumeric() || b == b'_');
            if !(document.accepted && plain_end) {
                return None;
            }
            skip_body(chars, &document)?;
        }
        Some(())
    }
}

/// Reads up to the line that ends a here-document, whose body is taken as it
/// stands. `None` when there is none.
fn skip_body(chars: &mut Peekable<Chars>, document: &HereDocument) -> Option<()> {
    loop {
        let mut line = String::new();
        let mut next = chars.next();
        while let Some(c) = next.filter(|&c| c != '\n') {
            line.push(c);
            next = chars.next();
        }
        let text = if document.strip_tabs {
            line.trim_start_matches('\t')
        } else {
            &line
        };
        if text == document.end {
            return Some(());
        }
        next?;
    }
}

/// The commands of a command line. `None` when one reads verbatim, a quote is
/// left open, the end of a here-document is in doubt or the budget is spent.
fn parse(command: &str, depth: usize, budget: &mut Budget) -> Option<Vec<Command>> {
    let Some(left) = budget.left.checked_sub(command.len()) else {
        budget.exceeded = true;
        return None;
    };
    budget.left = left;
    budget.read += command.len() as u64;
    let mut parser = Parser {
        depth,
        // A carriage return is part of a word to a shell, not a blank.
        doubt: command.contains('\r'),
        ..Parser::default()
    };
    // The unquoted `$` characters just read, for `$'…'`, `${…}` and `$[…]`.
    let mut dollars = 0usize;
    let mut chars = command.chars().peekable();
    loop {
        let c = chars.next();
        let before = dollars;
        dollars = if c == Some('$') { dollars + 1 } else { 0 };
        parser.doubt |= before > 0 && matches!(c, Some('{' | '['));
        match c {
            Some('\'') => {
                let word = parser.word.get_or_insert_default();
                parser.quoted = true;
                loop {
                    match chars.next()? {
                        '\'' => break,
                        '\\' if before % 2 == 1 => word.extend(['\\', chars.next()?]),
                        c => word.push(c),
                    }
                }
                continue;
            }
            Some('"') => {
                let word = parser.word.get_or_insert_default();
                parser.quoted = true;
                let start = word.len();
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
                // Quotes may nest in a substitution, which is not followed.
                parser.doubt |= ["$(", "${", "$[", "`"]
                    .iter()
                    .any(|s| word[start..].contains(s));
                continue;
            }
            Some('\\') => {
                if let Some(c) = chars.next()
                    && c != '\n'
                {
                    parser.word.get_or_insert_default().push(c);
                    parser.quoted = true;
                }
                continue;
            }
            Some('#') if parser.word.is_none() => {
                // A comment inside backticks ends where they do.
                let backtick = parser.backtick;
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
                parser.word.get_or_insert_default().push(c);
                continue;
            }
            _ => {}
        }
        if let Some(c) = c
            && (matches!(c, '<' | '>') || c == '&' && chars.peek() == Some(&'>'))
        {
            // Digits or `{name}` touching the operator name its descriptor.
            let descriptor = parser.word.as_deref().filter(|w| {
                c != '&'
                    && !parser.quoted
                    && (w.bytes().all(|b| b.is_ascii_digit())
                        || w.starts_with('{') && w.ends_with('}'))
            });
            let names_stdout = descriptor.map(|w| w.trim_start_matches('0') == "1");
            let padded = names_stdout == Some(true) && descriptor != Some("1");
            // `1>>` is not one of the accepted spellings.
            let numbered = names_stdout.is_some();
            if names_stdout.is_some() {
                parser.word = None;
            }
            parser.end_stage();
            let mut next = |wanted| chars.next_if_eq(&wanted).is_some();
            let operator = match c {
                '&' => {
                    next('>');
                    next('>');
                    Operator::OtherWrite
                }
                '>' if next('&') || next('|') => Operator::OtherWrite,
                '>' if next('>') && numbered => Operator::OtherWrite,
                '>' => Operator::Write,
                '<' if next('<') => {
                    if next('<') {
                        // A here-string.
                        parser.refused = true;
                        Operator::Read
                    } else {
                        Operator::HereDocument {
                            strip_tabs: next('-'),
                        }
                    }
                }
                _ => {
                    let _ = next('&') || next('>');
                    Operator::Read
                }
            };
            parser.redirect = Some(Redirect {
                operator,
                names_stdout,
                padded,
            });
            parser.command.redirected = true;
            continue;
        }
        match c {
            // A blank may stand between an operator and its target.
            Some(' ' | '\t' | '\r') => parser.end_word(),
            // `||` ends the command; `|` and `|&` start a later stage.
            Some('|') if chars.next_if_eq(&'|').is_none() => {
                chars.next_if_eq(&'&');
                parser.end_stage();
                parser.check_input();
                parser.command.stdout = Stdout::Elsewhere;
                parser.piped = true;
            }
            _ => {
                parser.end_stage();
                // The same when one begins or ends between it and its body.
                parser.doubt |= matches!(c, Some('(' | ')' | '`')) && !parser.opened.is_empty();
                // The command goes on after a substitution, where it may send
                // its output elsewhere.
                if c == Some('(') || c == Some('`') && !parser.backtick {
                    parser.command.stdout = Stdout::Elsewhere;
                }
                parser.end_command(budget)?;
                match c {
                    Some('(') => parser.parens += 1,
                    Some(')') => parser.parens = parser.parens.saturating_sub(1),
                    Some('`') => parser.backtick = !parser.backtick,
                    Some('\n') => parser.end_line(&mut chars)?,
                    None => {
                        let unended = parser.opened.iter().any(|document| document.accepted);
                        return (!unended).then_some(parser.commands);
                    }
                    _ => {}
                }
            }
        }
    }
}
