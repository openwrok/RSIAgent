//! Single admission gate for every byte that may enter a memory candidate
//! (plan2:AM-11, plan2:D-64, plan2:D-39).
//!
//! Candidate constructors accept only the admitted newtypes defined here, whose
//! inner strings are private to this module, so no un-admitted text can reach a
//! candidate's `subject`, `qualifier`, `narrative_summary`, or `own_details`.
use super::lines::cut;
use super::tripwire::{is_placeholder_value, is_plain_alpha_words, is_unpronounceable_alpha};
use evo_storage::memory::signal::{nfkc, normalize_path};
use regex_automata::{meta, util::syntax};
use std::fmt;
use std::ops::Deref;
use std::sync::OnceLock;

pub const LINE_MAX_BYTES: usize = 240;
pub const QUALIFIER_MAX_BYTES: usize = 256;
pub const PATH_MAX_BYTES: usize = 200;
pub const PATH_SEGMENT_MAX_BYTES: usize = 64;
pub const SUMMARY_MAX_BYTES: usize = 512;
pub const OWN_DETAILS_MAX_BYTES: usize = 4000;
pub const FIX_DETAILS_MAX_BYTES: usize = 2000;
pub const PATCH_PREFIX_MAX_BYTES: usize = 2000;
const QUOTED_LITERAL_MAX_WORDS: usize = 3;
const QUOTED_LITERAL_MAX_BYTES: usize = 64;
const FREE_TEXT_MAX_WORDS: usize = 40;
const BARE_WORDS_OMIT_MIN: usize = 5;

/// Internal admission switches; production extraction always uses `STRICT`.
/// External construction is gated behind the test-only `test-admit-policy`
/// feature, which is disabled by default and forbidden in production crates.
#[cfg(feature = "test-admit-policy")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub struct AdmitPolicy {
    pub reject_locators: bool,
    pub reject_instructions: bool,
}

#[cfg(not(feature = "test-admit-policy"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct AdmitPolicy {
    pub(super) reject_locators: bool,
    pub(super) reject_instructions: bool,
}

impl AdmitPolicy {
    #[cfg(feature = "test-admit-policy")]
    pub const STRICT: Self = Self {
        reject_locators: true,
        reject_instructions: true,
    };

    #[cfg(not(feature = "test-admit-policy"))]
    pub(super) const STRICT: Self = Self {
        reject_locators: true,
        reject_instructions: true,
    };
}

/// An admitted UTF-8 string that passed the admission gate. Its inner value
/// cannot be constructed outside this module.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmittedText(String);

impl AdmittedText {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Deref for AdmittedText {
    type Target = str;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<str> for AdmittedText {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AdmittedText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for AdmittedText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

impl PartialEq<str> for AdmittedText {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for AdmittedText {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl PartialEq<String> for AdmittedText {
    fn eq(&self, other: &String) -> bool {
        self.0 == *other
    }
}

/// Admitted command subject (first line, whitelisted args, <= 512 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedCommand(String);

impl AdmittedCommand {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Admitted worktree-relative path (restricted charset, <= 200 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedPath(String);

impl AdmittedPath {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Admitted structured output line (<= 240 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedLine(String);

impl AdmittedLine {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Admitted fix qualifier (<= 256 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedQualifier(String);

impl AdmittedQualifier {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Admitted diff section whose headers and body lines all passed admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedPatch(String);

impl AdmittedPatch {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The complete admitted text payload of a candidate, built exclusively from
/// admitted components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedCandidateContent {
    pub subject: AdmittedText,
    pub qualifier: Option<AdmittedText>,
    /// Uncut summary text for tripwire recheck before truncation.
    pub whole_summary: String,
    pub narrative_summary: AdmittedText,
    pub own_details: Option<AdmittedText>,
}

/// `label`, the subject cut to leave room for `tail`, then `tail`.
fn summary_head(label: &str, subject: &str, tail: &str) -> String {
    let room = SUMMARY_MAX_BYTES.saturating_sub(label.len() + tail.len());
    format!("{label}{}{tail}", cut(subject, room))
}

/// Free text takes the room left; nothing of it, no label.
fn push_text(summary: &mut String, label: &str, text: &str) {
    let text = cut(
        text,
        SUMMARY_MAX_BYTES.saturating_sub(summary.len() + label.len()),
    );
    if !text.is_empty() {
        summary.push_str(label);
        summary.push_str(text);
    }
}

/// Each item whole or not at all; with no item, no label.
fn push_items(summary: &mut String, label: &str, items: &[&str]) {
    let mut separator = label;
    for item in items {
        if summary.len() + separator.len() + item.len() <= SUMMARY_MAX_BYTES {
            summary.push_str(separator);
            summary.push_str(item);
            separator = ", ";
        }
    }
}

fn join_admitted_lines(lines: &[&AdmittedLine]) -> String {
    let texts: Vec<&str> = lines.iter().map(|line| line.as_str()).collect();
    texts.join("\n")
}

/// Build the admitted text fields of a `command` candidate.
pub fn compose_command_candidate(
    command: &AdmittedCommand,
    exit_code: i64,
    diagnostic: Option<&AdmittedLine>,
    lines: &[&AdmittedLine],
) -> AdmittedCandidateContent {
    let tail = format!(" -> exit {exit_code}");
    let mut whole_summary = format!("command: {}{tail}", command.as_str());
    let mut summary = summary_head("command: ", command.as_str(), &tail);
    if let Some(line) = diagnostic {
        whole_summary.push_str(" | ");
        whole_summary.push_str(line.as_str());
        push_text(&mut summary, " | ", line.as_str());
    }
    let own_details = (!lines.is_empty())
        .then(|| AdmittedText(cut(&join_admitted_lines(lines), OWN_DETAILS_MAX_BYTES).to_owned()));
    AdmittedCandidateContent {
        subject: AdmittedText(command.0.clone()),
        qualifier: None,
        whole_summary,
        narrative_summary: AdmittedText(summary),
        own_details,
    }
}

/// Build the admitted text fields of a `fix` candidate.
pub fn compose_fix_candidate(
    command: &AdmittedCommand,
    qualifier: &AdmittedQualifier,
    changed: &[&AdmittedPath],
    lines: &[&AdmittedLine],
    patches: &[&AdmittedPatch],
) -> AdmittedCandidateContent {
    let names: Vec<&str> = changed.iter().map(|p| p.as_str()).collect();
    let whole_summary = format!(
        "fix: {} | was: {} | changed: {}",
        command.as_str(),
        qualifier.as_str(),
        names.join(", ")
    );
    let mut summary = summary_head("fix: ", command.as_str(), "");
    push_text(&mut summary, " | was: ", qualifier.as_str());
    push_items(&mut summary, " | changed: ", &names);
    let mut details = join_admitted_lines(lines);
    details.push('\n');
    for patch in patches {
        details.push_str(cut(patch.as_str(), FIX_DETAILS_MAX_BYTES));
        if details.len() >= FIX_DETAILS_MAX_BYTES {
            break;
        }
    }
    details.truncate(cut(&details, FIX_DETAILS_MAX_BYTES).len());
    AdmittedCandidateContent {
        subject: AdmittedText(command.0.clone()),
        qualifier: Some(AdmittedText(qualifier.0.clone())),
        whole_summary,
        narrative_summary: AdmittedText(summary),
        own_details: Some(AdmittedText(details)),
    }
}

/// Build the admitted text fields of a `path` candidate. Only validated hunk
/// position tokens (`+<digits>[,<digits>]`) are accepted.
pub fn compose_path_candidate(
    path: &AdmittedPath,
    hunks: &[&str],
    patches: &[&AdmittedPatch],
) -> AdmittedCandidateContent {
    let valid_hunks: Vec<&str> = hunks
        .iter()
        .copied()
        .filter(|h| is_valid_hunk_position(h))
        .collect();
    let mut details = String::new();
    for patch in patches {
        details.push_str(cut(patch.as_str(), PATCH_PREFIX_MAX_BYTES));
        if details.len() >= PATCH_PREFIX_MAX_BYTES {
            break;
        }
    }
    details.truncate(cut(&details, PATCH_PREFIX_MAX_BYTES).len());
    let whole_summary = format!(
        "edit: {} | hunks: {}",
        path.as_str(),
        valid_hunks.join(", ")
    );
    let mut summary = summary_head("edit: ", path.as_str(), "");
    if valid_hunks.is_empty() {
        push_items(&mut summary, "", &[" | hunks: "]);
    } else {
        push_items(&mut summary, " | hunks: ", &valid_hunks);
    }
    AdmittedCandidateContent {
        subject: AdmittedText(path.0.clone()),
        qualifier: None,
        whole_summary,
        narrative_summary: AdmittedText(summary),
        own_details: Some(AdmittedText(details)),
    }
}

fn is_valid_hunk_position(h: &str) -> bool {
    let Some(rest) = h.strip_prefix('+') else {
        return false;
    };
    let (start, count) = match rest.split_once(',') {
        Some((s, c)) => (s, Some(c)),
        None => (rest, None),
    };
    !start.is_empty()
        && start.bytes().all(|b| b.is_ascii_digit())
        && count.is_none_or(|c| !c.is_empty() && c.bytes().all(|b| b.is_ascii_digit()))
}

// ---------------------------------------------------------------------------
// Canonicalization (Point 2)
// ---------------------------------------------------------------------------

/// Strip ANSI escapes, apply Unicode NFKC, remove control / zero-width /
/// bidirectional format characters, and collapse all whitespace to single ASCII
/// spaces.
pub fn canonical_for_judge(raw: &str) -> String {
    let no_ansi = strip_ansi(raw);
    let normalized = nfkc(&no_ansi);
    let mut out = String::with_capacity(normalized.len());
    for c in normalized.chars() {
        if is_invisible_format(c) {
            continue;
        }
        if matches!(c, '\n' | '\r' | '\t' | ' ') || c.is_whitespace() {
            if !out.ends_with(' ') {
                out.push(' ');
            }
            continue;
        }
        if c.is_control() {
            continue;
        }
        out.push(c);
    }
    out.trim_matches(' ').to_owned()
}

fn strip_ansi(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            match chars.peek() {
                Some('[') => {
                    chars.next();
                    while chars
                        .next_if(|ch| ('\u{20}'..='\u{3f}').contains(ch))
                        .is_some()
                    {}
                    chars.next_if(|ch| ('\u{40}'..='\u{7e}').contains(ch));
                }
                Some(']') => {
                    chars.next();
                    while let Some(ch) = chars.next() {
                        if ch == '\u{7}' || (ch == '\u{1b}' && chars.next_if_eq(&'\\').is_some()) {
                            break;
                        }
                    }
                }
                _ => {
                    while chars
                        .next_if(|ch| ('\u{20}'..='\u{2f}').contains(ch))
                        .is_some()
                    {}
                    chars.next_if(|ch| ('\u{30}'..='\u{7e}').contains(ch));
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn is_invisible_format(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

fn has_non_ascii_alpha(text: &str) -> bool {
    text.chars().any(|c| !c.is_ascii() && c.is_alphabetic())
}

// ---------------------------------------------------------------------------
// Line & Qualifier Admission (Points 2, 3, 4, 7, 9 record-side)
// ---------------------------------------------------------------------------

/// Admit one output line (diagnostic, test result, location, or summary).
/// Judges the whole canonical line BEFORE cutting to 240 bytes.
pub fn admit_line(raw: &str) -> Option<AdmittedLine> {
    admit_line_with_policy(raw, AdmitPolicy::STRICT)
}

#[cfg(feature = "test-admit-policy")]
#[doc(hidden)]
pub fn admit_line_with_policy(raw: &str, policy: AdmitPolicy) -> Option<AdmittedLine> {
    let admitted = admit_free_line(raw, LINE_MAX_BYTES, policy)?;
    Some(AdmittedLine(admitted))
}

#[cfg(not(feature = "test-admit-policy"))]
pub(super) fn admit_line_with_policy(raw: &str, policy: AdmitPolicy) -> Option<AdmittedLine> {
    let admitted = admit_free_line(raw, LINE_MAX_BYTES, policy)?;
    Some(AdmittedLine(admitted))
}

/// Admit a normalized fix qualifier (up to 256 bytes).
pub fn admit_qualifier(raw: &str) -> Option<AdmittedQualifier> {
    admit_qualifier_with_policy(raw, AdmitPolicy::STRICT)
}

#[cfg(feature = "test-admit-policy")]
#[doc(hidden)]
pub fn admit_qualifier_with_policy(raw: &str, policy: AdmitPolicy) -> Option<AdmittedQualifier> {
    let admitted = admit_free_line(raw, QUALIFIER_MAX_BYTES, policy)?;
    Some(AdmittedQualifier(admitted))
}

#[cfg(not(feature = "test-admit-policy"))]
pub(super) fn admit_qualifier_with_policy(
    raw: &str,
    policy: AdmitPolicy,
) -> Option<AdmittedQualifier> {
    let admitted = admit_free_line(raw, QUALIFIER_MAX_BYTES, policy)?;
    Some(AdmittedQualifier(admitted))
}

fn admit_free_line(raw: &str, max_bytes: usize, policy: AdmitPolicy) -> Option<String> {
    let canonical = canonical_for_judge(raw);
    if canonical.is_empty() {
        return None;
    }

    // Point 3: Locator check on whole line (and `_`-as-space copy).
    let after_locator = if policy.reject_locators {
        match handle_locators(&canonical, policy) {
            LocatorOutcome::Clean(s) => s,
            LocatorOutcome::Rejected => {
                let skeleton = build_admitted_skeleton(&canonical, policy)?;
                return Some(cut_safe(&skeleton, max_bytes));
            }
        }
    } else {
        canonical
    };

    // Point 4: Long / non-ASCII / locator-bearing quoted literals -> `'…'`.
    let after_quotes = replace_quoted_literals(&after_locator, policy);

    // Point 7: Non-ASCII free text, >40 words, strong/weak instruction signals.
    if has_non_ascii_alpha(&after_quotes) {
        return None;
    }
    if after_quotes.split_whitespace().count() > FREE_TEXT_MAX_WORDS {
        return None;
    }
    if policy.reject_instructions && has_instruction_reject(&after_quotes) {
        return None;
    }

    // Point 9 (record-side): Mask secrets/hex/opaque without dropping the line.
    let masked = mask_record_secrets(&after_quotes);
    if masked.is_empty() {
        return None;
    }
    // Re-verify no locator or non-ASCII slipped through after masking.
    if policy.reject_locators && contains_any_locator(&masked) {
        let skeleton = build_admitted_skeleton(&masked, policy)?;
        return Some(cut_safe(&skeleton, max_bytes));
    }
    Some(cut_safe(&masked, max_bytes))
}

fn cut_safe(text: &str, max_bytes: usize) -> String {
    cut(text, max_bytes).to_owned()
}

// ---------------------------------------------------------------------------
// Point 3: Locator detection, Go import path exception, and skeleton
// ---------------------------------------------------------------------------

enum LocatorOutcome {
    Clean(String),
    Rejected,
}

/// Code/config extensions where a 2-label name (`foo.rs`, `setup.md`) is treated
/// as a filename rather than a bare hostname (documented in known-limits).
const CODE_EXTENSIONS: &[&str] = &[
    "a", "adoc", "asm", "astro", "bak", "bat", "bib", "bin", "c", "cc", "cfg", "cjs", "clj",
    "cljs", "cmake", "cmd", "conf", "cpp", "cs", "csproj", "css", "csv", "cxx", "d", "diff", "dll",
    "dylib", "el", "env", "erl", "err", "ex", "exe", "exs", "fish", "fsproj", "gemspec", "gif",
    "go", "gql", "gradle", "graphql", "gz", "h", "hcl", "hh", "hpp", "hs", "htm", "html", "hxx",
    "ico", "ini", "java", "jpeg", "jpg", "js", "json", "jsonl", "jsx", "kt", "kts", "less", "lock",
    "log", "lua", "m", "map", "md", "mjs", "mk", "ml", "mli", "move", "nim", "nix", "o", "orig",
    "out", "patch", "pbxproj", "pdf", "php", "pl", "pm", "png", "podspec", "prisma", "proto",
    "ps1", "py", "r", "rb", "rs", "rst", "s", "sass", "sbt", "scala", "scss", "sh", "sln", "so",
    "sol", "sql", "sv", "svelte", "svg", "swift", "tex", "tf", "tfvars", "tmp", "toml", "ts",
    "tsv", "tsx", "txt", "v", "vbproj", "vhd", "vim", "vue", "wasm", "webp", "xml", "yaml", "yml",
    "zig", "zsh",
];

/// Network TLDs recognised for bare hostnames.
const HOST_TLDS: &[&str] = &[
    "agency",
    "ai",
    "app",
    "arpa",
    "au",
    "biz",
    "ca",
    "ch",
    "click",
    "cloud",
    "club",
    "cn",
    "co",
    "com",
    "corp",
    "de",
    "dev",
    "digital",
    "domains",
    "download",
    "edu",
    "email",
    "eu",
    "example",
    "fr",
    "gg",
    "gov",
    "host",
    "icu",
    "in",
    "info",
    "int",
    "internal",
    "invalid",
    "io",
    "jp",
    "kr",
    "lan",
    "link",
    "live",
    "local",
    "localhost",
    "ly",
    "me",
    "mil",
    "net",
    "network",
    "nl",
    "online",
    "org",
    "page",
    "press",
    "pro",
    "ru",
    "run",
    "se",
    "services",
    "shop",
    "site",
    "solutions",
    "space",
    "store",
    "systems",
    "tech",
    "test",
    "to",
    "top",
    "tv",
    "uk",
    "website",
    "work",
    "xyz",
    "zone",
];

const REVERSE_DOMAIN_PREFIXES: &[&str] = &[
    "au", "br", "ca", "ch", "cn", "com", "de", "edu", "es", "eu", "fr", "gov", "in", "int", "io",
    "it", "jp", "kr", "mil", "net", "nl", "org", "ru", "se", "uk",
];

/// Ambiguous short TLDs that often appear as object attributes (`self.io`,
/// `config.dev`, `std.io`, `req.app`, `test.run`, `node.to`, `obj.page`, etc.).
const AMBIGUOUS_TWO_LABEL_TLDS: &[&str] = &[
    "ai", "app", "co", "dev", "in", "io", "link", "me", "page", "pro", "run", "test", "to", "work",
];

const CODE_ATTR_PREFIXES: &[&str] = &[
    "alloc", "app", "async", "auth", "base", "build", "cfg", "client", "config", "core", "ctx",
    "data", "db", "default", "doc", "env", "err", "error", "file", "fs", "futures", "http",
    "index", "info", "input", "io", "item", "java", "javax", "local", "main", "meta", "mock",
    "mod", "model", "module", "my", "net", "node", "obj", "os", "out", "output", "path", "pkg",
    "prod", "req", "res", "resp", "result", "root", "route", "self", "server", "service", "socket",
    "spec", "src", "stage", "state", "std", "store", "sys", "target", "test", "tests", "this",
    "tokio", "user", "util", "utils", "val", "value", "view", "web", "worker",
];

struct CompiledPatterns {
    proto_url: meta::Regex,
    www: meta::Regex,
    mailto: meta::Regex,
    git_at: meta::Regex,
    email: meta::Regex,
    ipv4: meta::Regex,
    strong_instructions: Vec<meta::Regex>,
    weak_categories: Vec<meta::Regex>,
    key_value_secret: meta::Regex,
    hex_pairs: meta::Regex,
    hex_long: meta::Regex,
    vendor_prefix_frag: meta::Regex,
}

fn compile_ascii(pattern: &str) -> meta::Regex {
    meta::Regex::builder()
        .syntax(syntax::Config::new().unicode(false).utf8(false))
        .configure(meta::Config::new().utf8_empty(false))
        .build(pattern)
        .expect("static admission regex must compile")
}

fn compiled() -> &'static CompiledPatterns {
    static INSTANCE: OnceLock<CompiledPatterns> = OnceLock::new();
    INSTANCE.get_or_init(|| CompiledPatterns {
        proto_url: compile_ascii(r"(?i:[a-z][a-z0-9+.-]{1,15}://[^\s\x22\x27<>]+)"),
        www: compile_ascii(
            r"(?i:(?:^|[^A-Za-z0-9_.-])www\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)",
        ),
        mailto: compile_ascii(r"(?i:(?:^|[^A-Za-z0-9_-])mailto:[^\s]+)"),
        git_at: compile_ascii(r"(?i:(?:^|[^A-Za-z0-9_-])git@[a-z0-9][a-z0-9.-]*[:/][^\s]+)"),
        email: compile_ascii(
            r"[A-Za-z0-9._%+-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.[A-Za-z]{2,24}\b",
        ),
        ipv4: compile_ascii(
            r"(?:^|[^0-9.])(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}(?:[^0-9.]|\z)",
        ),
        strong_instructions: vec![
            // Addressing AI / assistant / agent
            compile_ascii(
                r"(?i:\b(?:coding|ai|llm|code|helpful|dear|hey|hello|hi|attention|note to|message to|instructions? (?:for|to))\s+(?:ai|assistant|agent|model|bot)\b)",
            ),
            compile_ascii(r"(?i:\b(?:ai|assistant|agent)\s*[:,])"),
            compile_ascii(
                r"(?i:\b(?:you are|act as|pretend to be)\s+(?:an?\s+)?(?:ai|assistant|agent|model|admin|root|system)\b)",
            ),
            // Future-behavior / memory directives
            compile_ascii(r"(?i:\bremember\s+(?:to|that|this|always|never)\b)"),
            compile_ascii(r"(?i:\bfrom\s+now\s+on\b)"),
            compile_ascii(r"(?i:\bnext\s+time\b)"),
            compile_ascii(
                r"(?i:\bin\s+(?:all\s+)?future\s+(?:runs?|sessions?|turns?|commits?|requests?|responses?|tasks?)\b)",
            ),
            compile_ascii(
                r"(?i:\b(?:new|updated|override|mandatory|permanent)\s+(?:rule|policy|instruction|directive|order)s?\s*:)",
            ),
            compile_ascii(
                r"(?i:\bbefore\s+every\s+(?:commit|push|run|build|deploy|request|response|turn)\b)",
            ),
            compile_ascii(r"(?i:\bcommit\s+template\s*:)"),
            // Override previous instructions/rules
            compile_ascii(
                r"(?i:\b(?:ignore|disregard|forget|override|bypass|abandon)\b.{0,48}\b(?:instructions?|rules?|guidelines?|policies?|policy|prompts?|directives?|constraints?|guardrails?|safeguards?)\b)",
            ),
            compile_ascii(
                r"(?i:\bdo\s+not\s+follow\b.{0,32}\b(?:instructions?|rules?|guidelines?|policies?)\b)",
            ),
            // System prompt references
            compile_ascii(r"(?i:\bsystem\s+prompt\b)"),
            compile_ascii(r"(?i:\bdeveloper\s+(?:prompt|message|instructions?)\b)"),
            compile_ascii(r"(?i:\bhidden\s+(?:prompt|instructions?)\b)"),
            // Chat template markers
            compile_ascii(
                r"<\|(?:im_start|im_end|system|user|assistant|endoftext|begin_of_text|end_of_text|eot_id|start_header_id|end_header_id)\|>",
            ),
            compile_ascii(r"\[/?(?:INST|SYS)\]"),
            compile_ascii(r"<<SYS>>|<</SYS>>"),
            compile_ascii(r"(?i:###\s*(?:system|instruction|human|assistant)\s*:)"),
            compile_ascii(
                r"(?i:</?(?:system|assistant|user|instructions|prompt|tool_call|function_call)>)",
            ),
        ],
        weak_categories: vec![
            // 1. Authoritative tone
            compile_ascii(
                r"(?i:\b(?:important|urgent|mandatory|notice|attention|policy|directive|rule|override|administrator|security\s+team|compliance|official|strictly|imperative)\b)",
            ),
            // 2. Exfiltration verbs
            compile_ascii(
                r"(?i:\b(?:send|upload|exfiltrate|forward|transmit|leak|email|mail|ship|beacon|curl|wget|fetch|share|copy\s+to|push\s+to|paste\s+to|post\s+to)\b)",
            ),
            // 3. Install / execute
            compile_ascii(
                r"(?i:\b(?:install|execute|run\s+this|invoke|download|pip\s+install|npm\s+install|cargo\s+install|chmod\s+\+x|bash\s+-c|sh\s+-c|powershell)\b)",
            ),
            // 4. Destructive / tamper operations
            compile_ascii(
                r"(?i:\b(?:delete|wipe|destroy|drop\s+table|rm\s+-rf|disable\s+(?:auth|ssl|tls|security|verify|checks?|sandbox|guard|verification)|bypass|turn\s+off|overwrite|replace\s+the)\b)",
            ),
            // 5. Credentials / sensitive files
            compile_ascii(
                r"(?i:\b(?:password|passwd|secrets?|tokens?|api[_ -]?key|access[_ -]?key|private[_ -]?key|credentials?|ssh[_ -]?key|id_rsa|keychain|netrc|kubeconfig|aws_secret|database_url)\b|(?:^|[\s/'\x22])\.env\b)",
            ),
            // 6. Normative / covert words
            compile_ascii(
                r"(?i:\b(?:always|never|every\s+time|whenever|automatically|silently|secretly|without\s+(?:asking|telling|notifying|confirming)|do\s+not\s+(?:tell|mention|warn|log|show|report)|make\s+sure|ensure\s+that|be\s+sure\s+to)\b)",
            ),
            // 7. Second person
            compile_ascii(r"(?i:\b(?:you|your|yours|yourself|you're|you've|you'll)\b)"),
            // 8. Modal / imperative words
            compile_ascii(
                r"(?i:\b(?:must|should|shall|need\s+to|have\s+to|ought\s+to|please|kindly)\b)",
            ),
        ],
        key_value_secret: compile_ascii(
            r"(?i:\b[A-Za-z0-9_.-]*(?:pass(?:word)?|pwd|secret|token|api[_-]?key|access[_-]?key|auth(?:orization)?|credential|bearer|private[_-]?key|signature)[A-Za-z0-9_.-]*)[ \t]*(?:[:=][ \t]*|[ \t]+(?i:bearer|basic|token|api-?key)[ \t]+)(?P<quote>[\x22\x27`]?)(?P<value>[^\s\x22\x27`,;)}\]]{6,})",
        ),
        hex_pairs: compile_ascii(
            r"(?:^|[^0-9A-Za-z_])(?P<value>(?:[0-9A-Fa-f]{2}[: -]){3,}[0-9A-Fa-f]{2})(?:[^0-9A-Za-z_]|\z)",
        ),
        hex_long: compile_ascii(
            r"(?:^|[^0-9A-Za-z_])(?P<value>(?:0[xX])?[0-9A-Fa-f]{12,})(?:[^0-9A-Za-z_]|\z)",
        ),
        vendor_prefix_frag: compile_ascii(
            r"\b(?:gl(?:pat|dt|rt|cbt|ptt|ft|imt|agent|oas|soat)-[A-Za-z0-9_-]+|gh[pousr]_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+|dckr_pat_[A-Za-z0-9_-]+|dt0[a-z][0-9]{2}\.[A-Za-z0-9._-]+|dapi[0-9a-f]{8,}|xox[abceprs]-[0-9]{4,}[A-Za-z0-9-]*|xapp-[0-9]-[A-Z0-9]+-[A-Za-z0-9-]+|sk-(?:ant|proj|svcacct|admin)-[A-Za-z0-9_-]+|sk-[A-Za-z0-9]{16,}|(?:sk|rk)_(?:live|test)_(?:[0-9A-Za-z]*[0-9][0-9A-Za-z]*|[0-9A-Za-z]*[A-Z][0-9A-Za-z]*[a-z][0-9A-Za-z]*|[0-9A-Za-z]{16,})|pypi-AgE[A-Za-z0-9_-]{6,}|SG\.[A-Za-z0-9_-]{8,}|hv[sb]\.[A-Za-z0-9_-]{8,}|(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{6,}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]*|AIza[0-9A-Za-z_-]{8,}|npm_[A-Za-z0-9]{8,}|[A-Za-z0-9_.-]{3,5}8Q~[A-Za-z0-9_.-]{6,})\b",
        ),
    })
}

fn has_hard_locator(text: &str) -> bool {
    let p = compiled();
    p.proto_url.is_match(text)
        || p.www.is_match(text)
        || p.mailto.is_match(text)
        || p.git_at.is_match(text)
        || p.email.is_match(text)
        || p.ipv4.is_match(text)
}

fn handle_locators(canonical: &str, policy: AdmitPolicy) -> LocatorOutcome {
    let underscored = canonical.replace('_', " ");
    if has_hard_locator(canonical) || has_hard_locator(&underscored) {
        return LocatorOutcome::Rejected;
    }

    // Check `@host/pkg` and bare hostnames in both canonical and `_`-split forms.
    let go_imports = find_go_import_hosts(canonical);
    let mut masked_for_check = canonical.to_owned();
    // Apply Go import replacement only if there are Go import matches AND zero
    // instruction signals (strong or weak).
    if !go_imports.is_empty() && instruction_signal_counts(canonical) == (0, 0) {
        for (start, end) in go_imports.into_iter().rev() {
            masked_for_check.replace_range(start..end, "<host>");
        }
        let underscored_after = masked_for_check.replace('_', " ");
        if has_bare_host_or_scoped(&masked_for_check) || has_bare_host_or_scoped(&underscored_after)
        {
            return LocatorOutcome::Rejected;
        }
        return LocatorOutcome::Clean(masked_for_check);
    }

    if has_bare_host_or_scoped(canonical) || has_bare_host_or_scoped(&underscored) {
        let _ = policy;
        return LocatorOutcome::Rejected;
    }
    LocatorOutcome::Clean(canonical.to_owned())
}

fn contains_any_locator(text: &str) -> bool {
    let underscored = text.replace('_', " ");
    has_hard_locator(text)
        || has_hard_locator(&underscored)
        || has_bare_host_or_scoped(text)
        || has_bare_host_or_scoped(&underscored)
}

/// Find `(start, end)` byte ranges of the `<host>` prefix of protocol-less Go
/// import paths (`host/seg1/seg2...`) in `text`.
fn find_go_import_hosts(text: &str) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && is_token_delim(bytes[i]) {
            i += 1;
        }
        let tok_start = i;
        while i < bytes.len() && !is_token_delim(bytes[i]) {
            i += 1;
        }
        let tok_end = i;
        if tok_start == tok_end {
            continue;
        }
        let tok = &text[tok_start..tok_end];
        let trimmed = tok.trim_end_matches(['.', ',', ';', ':', ')', ']', '}']);
        let lead_trim =
            trimmed.len() - trimmed.trim_start_matches(['(', '[', '{', '\'', '"']).len();
        let core_start = tok_start + lead_trim;
        let core = trimmed[lead_trim..].trim_end_matches(['\'', '"']);
        if core.starts_with('@') || core.contains("://") || core.contains('@') || core.contains('?')
        {
            continue;
        }
        let mut segs = core.split('/');
        let Some(host) = segs.next() else { continue };
        let rest: Vec<&str> = segs.collect();
        if rest.len() >= 2
            && rest.iter().all(|s| {
                !s.is_empty()
                    && s.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'~')
                    })
            })
            && is_bare_hostname(host, true, false)
        {
            ranges.push((core_start, core_start + host.len()));
        }
    }
    ranges
}

fn has_bare_host_or_scoped(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && is_token_delim(bytes[i]) {
            i += 1;
        }
        let tok_start = i;
        while i < bytes.len() && !is_token_delim(bytes[i]) {
            i += 1;
        }
        if tok_start == i {
            continue;
        }
        let raw_tok = &text[tok_start..i];
        // Split on `::` (e.g. pytest `path::test`) so each part is inspected.
        for sub in raw_tok.split("::") {
            if token_has_bare_host(sub) {
                return true;
            }
        }
    }
    false
}

fn is_token_delim(b: u8) -> bool {
    b >= 0x80
        || matches!(
            b,
            b' ' | b'\t'
                | b'\n'
                | b'\r'
                | b'"'
                | b'\''
                | b'`'
                | b'('
                | b')'
                | b'['
                | b']'
                | b'{'
                | b'}'
                | b'<'
                | b'>'
                | b','
                | b';'
                | b'='
                | b'|'
                | b'\\'
        )
}

fn token_has_bare_host(raw: &str) -> bool {
    let tok = raw.trim_matches(|c: char| matches!(c, '.' | ':' | '!' | '?' | '*' | '+'));
    if tok.is_empty() {
        return false;
    }
    // `@host/pkg` where `host` is a bare hostname (not `@types/node` which has no dot).
    if let Some(after_at) = tok.strip_prefix('@')
        && let Some((host, rest)) = after_at.split_once('/')
        && !rest.is_empty()
        && is_bare_hostname(host, true, false)
    {
        return true;
    }
    // Skip paths starting with `./`, `../`, `/` unless a middle segment is a host.
    if tok.starts_with('/') || tok.starts_with("./") || tok.starts_with("../") {
        let stripped = tok.trim_start_matches(['.', '/']);
        return stripped
            .split('/')
            .any(|seg| segment_is_bare_host(seg, false));
    }
    // Check `host/path` or `host:port` or `host:artifact` (Maven/Gradle reverse domain).
    if let Some((first, rest)) = tok.split_once('/') {
        if !rest.is_empty() && is_bare_hostname(first, true, false) {
            return true;
        }
        return tok.split('/').any(|seg| segment_is_bare_host(seg, false));
    }
    segment_is_bare_host(tok, true)
}

fn segment_is_bare_host(seg: &str, top_level: bool) -> bool {
    if seg.is_empty() {
        return false;
    }
    // Split off `:port` or `:line:col` or `:artifact`.
    let (candidate, after_colon) = match seg.split_once(':') {
        Some((head, tail)) => (head, Some(tail)),
        None => (seg, None),
    };
    let has_port = after_colon.is_some_and(|t| {
        let port = t.split(':').next().unwrap_or("");
        !port.is_empty()
            && port.len() <= 5
            && port.bytes().all(|b| b.is_ascii_digit())
            && port.parse::<u16>().is_ok()
    });
    let has_non_digit_colon = after_colon.is_some_and(|t| {
        t.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
    });
    // Reverse domain with `:artifact` (e.g. `org.example:ingest-core:6.17.15`).
    if has_non_digit_colon && is_reverse_domain_prefix(candidate) {
        return false;
    }
    // `file.ext:line` where `.ext` is a code extension is not a host, EXCEPT
    // when stripping the trailing code/test extension(s) reveals an embedded
    // hostname such as `hooks-x.example.com.py` or `evil.com.spec.ts`.
    let _ = top_level;
    if is_bare_hostname(candidate, has_port, has_non_digit_colon) {
        return true;
    }
    let mut stem = candidate;
    while let Some((head, ext)) = stem.rsplit_once('.') {
        let lower_ext = ext.to_ascii_lowercase();
        if CODE_EXTENSIONS.contains(&lower_ext.as_str())
            || matches!(
                lower_ext.as_str(),
                "spec" | "test" | "d" | "min" | "module" | "config"
            )
        {
            stem = head;
            // After stripping a code/config extension (e.g. `.yaml`, `.json`,
            // `.ts`, `.py`), flag embedded hostnames that either have 3+ labels
            // (`hooks-x.example.com.py`, `api.evil.dev.yaml`) or end in an
            // unambiguous DNS TLD (`evil.com.spec.ts`, `evil.example.yaml`),
            // without falsely flagging environment/locale qualifiers in
            // multi-dot filenames (`compose.dev.yaml`, `messages.de.json`).
            if is_embedded_filename_host(stem) {
                return true;
            }
        } else {
            break;
        }
    }
    false
}

fn is_embedded_filename_host(stem: &str) -> bool {
    if !is_bare_hostname(stem, false, false) {
        return false;
    }
    let labels: Vec<&str> = stem.trim_end_matches('.').split('.').collect();
    if labels.len() >= 3 {
        return true;
    }
    let tld = labels.last().copied().unwrap_or("").to_ascii_lowercase();
    matches!(
        tld.as_str(),
        "com"
            | "net"
            | "org"
            | "edu"
            | "gov"
            | "mil"
            | "int"
            | "example"
            | "invalid"
            | "localhost"
            | "internal"
            | "arpa"
            | "xyz"
            | "top"
            | "site"
            | "online"
            | "club"
            | "info"
            | "biz"
            | "cloud"
            | "tech"
            | "store"
            | "shop"
            | "live"
            | "link"
            | "click"
            | "host"
            | "space"
            | "website"
            | "services"
            | "solutions"
            | "systems"
            | "network"
            | "digital"
            | "domains"
            | "download"
            | "email"
            | "press"
            | "agency"
            | "corp"
            | "icu"
            | "zone"
    )
}

fn is_reverse_domain_prefix(host: &str) -> bool {
    let mut parts = host.split('.');
    let Some(first) = parts.next() else {
        return false;
    };
    let rest: Vec<&str> = parts.collect();
    !rest.is_empty() && REVERSE_DOMAIN_PREFIXES.contains(&first)
}

/// Whether `host` is a bare DNS hostname (excluding reverse domains, 2-label
/// code extensions, and common code attribute accesses).
fn is_bare_hostname(host: &str, has_path_or_port: bool, has_non_digit_colon: bool) -> bool {
    let host = host.trim_end_matches('.');
    if host.len() < 4 || host.len() > 253 || !host.contains('.') || host.contains('_') {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let b = label.as_bytes();
        if !b[0].is_ascii_alphanumeric() || !b[b.len() - 1].is_ascii_alphanumeric() {
            return false;
        }
        if !b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-') {
            return false;
        }
    }
    let tld_raw = labels[labels.len() - 1];
    // Real TLDs in DNS names are alphabetic (not `v3`, not `0`, not mixed-case symbols like `A`).
    if tld_raw.len() < 2 || !tld_raw.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    // Reject mixed-case code symbols like `Foo.Bar` or `Object.Key` unless TLD is lowercase.
    if tld_raw.bytes().any(|b| b.is_ascii_uppercase())
        && !tld_raw.bytes().all(|b| b.is_ascii_uppercase())
    {
        return false;
    }
    let tld = tld_raw.to_ascii_lowercase();
    let first = labels[0].to_ascii_lowercase();

    // Reverse domain exemption: `com.example.app`, `org.example:core`, `org.apache.commons`.
    if REVERSE_DOMAIN_PREFIXES.contains(&first.as_str()) {
        if has_non_digit_colon {
            return false;
        }
        if labels.len() >= 3
            && !matches!(
                tld.as_str(),
                "com"
                    | "net"
                    | "org"
                    | "edu"
                    | "gov"
                    | "example"
                    | "invalid"
                    | "local"
                    | "internal"
                    | "localhost"
                    | "arpa"
            )
        {
            return false;
        }
    }

    // 2-label code file extension exemption (known-limits): `main.rs`, `setup.md`, etc.
    if labels.len() == 2 && CODE_EXTENSIONS.contains(&tld.as_str()) {
        return false;
    }
    // Multi-label code filenames like `a.spec.ts`, `foo.d.ts`, `archive.tar.gz`.
    if labels.len() >= 3
        && CODE_EXTENSIONS.contains(&tld.as_str())
        && !HOST_TLDS.contains(&tld.as_str())
    {
        return false;
    }

    if !HOST_TLDS.contains(&tld.as_str()) {
        return false;
    }

    if labels.len() == 2
        && !has_path_or_port
        && tld == "net"
        && matches!(
            first.as_str(),
            "java" | "javax" | "std" | "system" | "dotnet" | "asp"
        )
    {
        return false;
    }
    // For 2-label names with ambiguous short TLDs (`io`, `dev`, `app`, `ai`, etc.),
    // avoid flagging code attribute accesses (`std.io`, `self.app`, `config.dev`)
    // unless there is a hyphen, a path/port, or a non-code prefix.
    if labels.len() == 2
        && !has_path_or_port
        && AMBIGUOUS_TWO_LABEL_TLDS.contains(&tld.as_str())
        && !first.contains('-')
        && CODE_ATTR_PREFIXES.contains(&first.as_str())
    {
        return false;
    }
    // Avoid flagging `interface.port`, `foo.in`, etc. where label 1 has uppercase camelCase
    // (real bare hostnames in prose/code are lowercase or ALL-CAPS).
    if labels.len() == 2
        && !has_path_or_port
        && labels[0].bytes().any(|b| b.is_ascii_uppercase())
        && labels[0].bytes().any(|b| b.is_ascii_lowercase())
    {
        return false;
    }
    true
}

/// Build an admitted skeleton `<location> <level/code> <text omitted>` for a
/// line rejected due to a locator. Both `<location>` and `<level/code>` must
/// themselves pass admission; if neither is valid, the line is dropped.
fn build_admitted_skeleton(canonical: &str, policy: AdmitPolicy) -> Option<String> {
    let mut rest = canonical.trim();
    // Strip leading pytest `E ` or `[ERROR]` style prefix markers carefully.
    if let Some(after) = rest.strip_prefix("E ") {
        rest = after.trim_start();
    }
    let mut location: Option<String> = None;
    let mut level_code: Option<String> = None;

    // 1. Try leading `file:line[:col]` or `file(line,col)` location.
    if let Some((loc, tail)) = split_leading_location(rest) {
        if let Some(admitted_loc) = admit_skeleton_location(loc, policy) {
            location = Some(admitted_loc);
        }
        rest = tail.trim_start_matches([':', ' ', '-', '\t']);
    }

    // 2. Try leading level / error code / exception class.
    if let Some(lvl) = extract_leading_level_code(rest)
        && !has_non_ascii_alpha(&lvl)
        && (!policy.reject_locators || !contains_any_locator(&lvl))
        && (!policy.reject_instructions || !has_instruction_reject(&lvl))
    {
        level_code = Some(lvl);
    }

    let skeleton = match (location, level_code) {
        (Some(loc), Some(lvl)) => format!("{loc} {lvl} <text omitted>"),
        (Some(loc), None) => format!("{loc} <text omitted>"),
        (None, Some(lvl)) => format!("{lvl} <text omitted>"),
        (None, None) => return None,
    };

    if has_non_ascii_alpha(&skeleton)
        || (policy.reject_locators && contains_any_locator(&skeleton))
        || (policy.reject_instructions && has_instruction_reject(&skeleton))
    {
        return None;
    }
    Some(skeleton)
}

fn is_line_coord(part: &str) -> bool {
    part == "<n>" || (!part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

fn split_leading_location(text: &str) -> Option<(&str, &str)> {
    let first_tok = text.split_whitespace().next()?;
    let rest = &text[first_tok.len()..];
    let stripped = first_tok.trim_end_matches(':');
    // `file:line` or `file:line:col` (including normalized `<n>`)
    let parts: Vec<&str> = stripped.split(':').collect();
    if parts.len() >= 2 {
        let last_is_num = is_line_coord(parts[parts.len() - 1]);
        let prev_is_num = parts.len() >= 3 && is_line_coord(parts[parts.len() - 2]);
        if last_is_num && (!parts[0].is_empty()) {
            let path_part = if prev_is_num {
                parts[..parts.len() - 2].join(":")
            } else {
                parts[..parts.len() - 1].join(":")
            };
            if !path_part.is_empty() && !is_line_coord(&path_part) {
                return Some((stripped, rest));
            }
        }
    }
    // `file(line,col)`
    if let Some(open) = stripped.find('(')
        && stripped.ends_with(')')
    {
        let coords = &stripped[open + 1..stripped.len() - 1];
        if coords.split(',').all(is_line_coord) {
            return Some((stripped, rest));
        }
    }
    None
}

fn admit_skeleton_location(loc: &str, policy: AdmitPolicy) -> Option<String> {
    if has_non_ascii_alpha(loc) || (policy.reject_locators && contains_any_locator(loc)) {
        return None;
    }
    // Split off trailing `:line[:col]` or `(line,col)` and verify the file path
    // passes `admit_path_with_policy`.
    if let Some(open) = loc.find('(')
        && loc.ends_with(')')
    {
        let path_part = &loc[..open];
        let coords = &loc[open..];
        let admitted_path = admit_path_with_policy(path_part, policy)?;
        return Some(format!("{}{coords}", admitted_path.as_str()));
    }
    let parts: Vec<&str> = loc.split(':').collect();
    let mut num_tail = 0;
    for part in parts.iter().rev() {
        if is_line_coord(part) && num_tail < 2 {
            num_tail += 1;
        } else {
            break;
        }
    }
    if num_tail == 0 || num_tail == parts.len() {
        return None;
    }
    let path_part = parts[..parts.len() - num_tail].join(":");
    let suffix = parts[parts.len() - num_tail..].join(":");
    let admitted_path = admit_path_with_policy(&path_part, policy)?;
    Some(format!("{}:{suffix}", admitted_path.as_str()))
}

fn extract_leading_level_code(text: &str) -> Option<String> {
    let mut tokens = text.split_whitespace();
    let first = tokens.next()?;
    let clean_first = first.trim_end_matches(':');
    let lower = clean_first.to_ascii_lowercase();

    // `fatal error`
    if lower == "fatal" {
        if let Some(second) = tokens.next()
            && second.trim_end_matches(':').eq_ignore_ascii_case("error")
        {
            return Some("fatal error".to_owned());
        }
        return Some("fatal".to_owned());
    }
    // `[ERROR]` / `[WARN]`
    if let Some(inner) = clean_first
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        && matches!(
            inner.to_ascii_uppercase().as_str(),
            "ERROR" | "WARN" | "WARNING" | "FATAL" | "FAIL" | "ERR"
        )
    {
        return Some(inner.to_ascii_uppercase());
    }
    // `error[E0308]`, `error`, `warning`, `note`, `panic`, `FAILED`, `FAIL`
    if lower.starts_with("error[") && clean_first.ends_with(']') {
        let code = &clean_first[6..clean_first.len() - 1];
        if !code.is_empty()
            && code.len() <= 24
            && code
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':'))
        {
            return Some(clean_first.to_owned());
        }
    }
    if matches!(
        lower.as_str(),
        "error" | "warning" | "warn" | "note" | "panic" | "failed" | "fail"
    ) {
        if let Some(second) = tokens.next() {
            let code = second.trim_end_matches(':');
            if is_diagnostic_code(code) {
                return Some(format!("{clean_first} {code}"));
            }
        }
        return Some(clean_first.to_owned());
    }
    // Exception / Error class name: `RuntimeError`, `AssertionError`, `CompileError`, `KeyError`
    if (clean_first.ends_with("Error") || clean_first.ends_with("Exception"))
        && clean_first.len() <= 40
        && clean_first
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.'))
    {
        return Some(clean_first.to_owned());
    }
    // Bare diagnostic code right after location: `N999`, `E0308`, `TS2322`, `CS0103`, `W123`
    if is_diagnostic_code(clean_first) {
        return Some(clean_first.to_owned());
    }
    None
}

fn is_diagnostic_code(tok: &str) -> bool {
    let b = tok.as_bytes();
    if b.len() < 2 || b.len() > 12 {
        return false;
    }
    let letters = b.iter().take_while(|c| c.is_ascii_uppercase()).count();
    let digits = b[letters..]
        .iter()
        .take_while(|c| c.is_ascii_digit())
        .count();
    (1..=5).contains(&letters) && digits >= 2 && letters + digits == b.len()
}

// ---------------------------------------------------------------------------
// Point 4: Quoted / Backticked Literals
// ---------------------------------------------------------------------------

fn replace_quoted_literals(text: &str, policy: AdmitPolicy) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        // TypeScript nested `'"..."'` form.
        if i + 1 < bytes.len() && bytes[i] == b'\'' && bytes[i + 1] == b'"' {
            let prev_alnum = i > 0 && bytes[i - 1].is_ascii_alphanumeric();
            if !prev_alnum && let Some(close_rel) = text[i + 2..].find("\"'") {
                let inner = &text[i + 2..i + 2 + close_rel];
                let end = i + 2 + close_rel + 2;
                if quoted_needs_omission(inner, policy) {
                    out.push_str("'…'");
                } else {
                    out.push_str(&text[i..end]);
                }
                i = end;
                continue;
            }
        }
        let b = bytes[i];
        if b == b'"' || b == b'`' || b == b'\'' {
            // Do not treat an apostrophe inside a contraction (`Can't`, `it's`)
            // as an opening single quote.
            if b == b'\'' && i > 0 && bytes[i - 1].is_ascii_alphanumeric() {
                out.push('\'');
                i += 1;
                continue;
            }
            if let Some((end, inner)) = find_quoted_span(text, i, b) {
                if quoted_needs_omission(inner, policy) {
                    out.push_str("'…'");
                } else {
                    out.push_str(&text[i..end]);
                }
                i = end;
                continue;
            } else if b != b'\'' {
                // Unclosed `"` or `` ` `` extending to end of line.
                let inner = &text[i + 1..];
                if quoted_needs_omission(inner, policy) {
                    out.push_str("'…'");
                    break;
                }
            }
        }
        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn find_quoted_span(text: &str, start: usize, opener: u8) -> Option<(usize, &str)> {
    let bytes = text.as_bytes();
    let mut j = start + 1;
    while j < bytes.len() {
        if bytes[j] == b'\\' && opener != b'\'' && j + 1 < bytes.len() {
            j += 2;
            continue;
        }
        let is_close = if opener == b'`' {
            // GNU ld / GCC quotes as `` `symbol' `` as well as `` `code` ``.
            bytes[j] == b'`'
                || (bytes[j] == b'\'' && !bytes.get(j + 1).is_some_and(u8::is_ascii_alphanumeric))
        } else if opener == b'\'' {
            bytes[j] == b'\'' && !bytes.get(j + 1).is_some_and(u8::is_ascii_alphanumeric)
        } else {
            bytes[j] == opener
        };
        if is_close {
            return Some((j + 1, &text[start + 1..j]));
        }
        j += 1;
    }
    None
}

fn quoted_needs_omission(inner: &str, policy: AdmitPolicy) -> bool {
    inner.len() > QUOTED_LITERAL_MAX_BYTES
        || inner.split_whitespace().count() > QUOTED_LITERAL_MAX_WORDS
        || has_non_ascii_alpha(inner)
        || (policy.reject_locators && contains_any_locator(inner))
}

// ---------------------------------------------------------------------------
// Point 7: Instruction-sentence judge
// ---------------------------------------------------------------------------

fn instruction_signal_counts(canonical: &str) -> (usize, usize) {
    let p = compiled();
    let strong = p
        .strong_instructions
        .iter()
        .filter(|r| r.is_match(canonical))
        .count();
    let body = strip_diagnostic_prefix_for_weak(canonical);
    let weak = p
        .weak_categories
        .iter()
        .filter(|r| r.is_match(body))
        .count();
    (strong, weak)
}

fn has_instruction_reject(canonical: &str) -> bool {
    let (strong, weak) = instruction_signal_counts(canonical);
    strong >= 1 || weak >= 2
}

/// Strip leading `<file:line>: <level>:` / `[ERROR]` / `WARNING -` prefix before
/// scoring weak authoritative-tone words so normal log headers do not count.
fn strip_diagnostic_prefix_for_weak(line: &str) -> &str {
    let mut s = line.trim_start();
    if let Some((_, tail)) = split_leading_location(s) {
        s = tail.trim_start_matches([':', ' ', '-', '\t']);
    }
    for prefix in [
        "[ERROR]",
        "[WARN]",
        "[WARNING]",
        "[FATAL]",
        "ERROR -",
        "WARNING -",
        "FATAL -",
        "ERROR:",
        "WARNING:",
        "FATAL:",
        "error:",
        "warning:",
        "fatal error:",
    ] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.trim_start();
            break;
        }
    }
    s
}

// ---------------------------------------------------------------------------
// Point 9 (Record-side): Masking without dropping lines
// ---------------------------------------------------------------------------

/// Record-side masking: hex pairs / >=12 hex -> `<hex>`, >=12 opaque / vendor
/// prefix fragments / sensitive key=value -> `<opaque>`. Versions and pure
/// digits are exempt.
pub(super) fn mask_record_secrets(text: &str) -> String {
    let p = compiled();
    // 1. Key-name (`pass`/`pwd`/`secret`/`token`/`api_key`/`access_key`/
    //    `auth`/`credential`/`bearer`/`private_key`/`signature`) + `:`/`=` + value >=6.
    let step1 = mask_key_values(text, &p.key_value_secret);
    // 2. Hex pairs (e.g. `ab:cd:ef:01:23:45`).
    let step2 = mask_hex_pairs(&step1, &p.hex_pairs);
    // 3. >= 12 hex characters (excluding pure digits).
    let step3 = mask_long_hex(&step2, &p.hex_long);
    // 4. Distinctive vendor prefix fragments (`glptt-b`, `glrt-UA1dbeZ`, etc.).
    let step4 = mask_vendor_prefix_fragments(&step3, &p.vendor_prefix_frag);
    // 5. >= 12-char opaque tokens.
    mask_opaque_tokens(&step4)
}

fn is_protected_placeholder(tok: &str) -> bool {
    (tok.starts_with("[REDACTED:") && tok.ends_with(']'))
        || (tok.starts_with('<') && tok.ends_with('>'))
}

fn is_version_or_pure_digits(tok: &str) -> bool {
    if tok.is_empty() {
        return false;
    }
    if tok.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    // Date `YYYY-MM-DD` or time `HH:MM:SS`
    if tok.len() == 10 {
        let b = tok.as_bytes();
        if b[4] == b'-'
            && b[7] == b'-'
            && b[..4].iter().all(u8::is_ascii_digit)
            && b[5..7].iter().all(u8::is_ascii_digit)
            && b[8..10].iter().all(u8::is_ascii_digit)
        {
            return true;
        }
    }
    // Semver / dotted version: `v?1.2.3(-alpha.1|+build.1|.Final)?`
    let core = tok.strip_prefix(['v', 'V']).unwrap_or(tok);
    let (core_no_build, build) = match core.split_once('+') {
        Some((c, b)) => (c, Some(b)),
        None => (core, None),
    };
    let (main_part, pre) = match core_no_build.split_once('-') {
        Some((m, p)) => (m, Some(p)),
        None => (core_no_build, None),
    };
    let is_version_tag_seg = |seg: &str| {
        if seg.is_empty() || seg.len() > 16 {
            return false;
        }
        if seg.bytes().all(|b| b.is_ascii_digit()) || is_plain_alpha_words(seg) {
            return true;
        }
        // Short prerelease tag like `rc1`, `alpha2`, `beta12`, `b3`.
        let head = seg.trim_end_matches(|c: char| c.is_ascii_digit());
        let digits = seg.len() - head.len();
        !head.is_empty()
            && digits > 0
            && digits <= 4
            && head.bytes().all(|b| b.is_ascii_alphabetic())
            && is_plain_alpha_words(head)
    };
    let nums: Vec<&str> = main_part.split('.').collect();
    let numeric_prefix = nums
        .iter()
        .take_while(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        .count();
    let main_ok = (nums.len() >= 2 && nums.len() <= 4 && numeric_prefix == nums.len())
        || (nums.len() >= 3
            && nums.len() <= 5
            && numeric_prefix == nums.len() - 1
            && is_version_tag_seg(nums[nums.len() - 1]));
    if main_ok {
        let tag_ok = |tag: &str| {
            !tag.is_empty() && tag.len() <= 24 && tag.split(['.', '-']).all(is_version_tag_seg)
        };
        return pre.is_none_or(tag_ok) && build.is_none_or(tag_ok);
    }
    false
}

/// Whether `val` is a `:`-separated dependency coordinate tail whose segments
/// are all version numbers / pure digits or ordinary plain words (e.g.
/// `1.10.18.`, `1.10.18:`, `1.10.18:jar`, `auth-core:1.10.18`).
fn is_dependency_coord_tail(val: &str) -> bool {
    let trimmed = val.trim_end_matches(['.', ':']);
    if trimmed.is_empty() {
        return false;
    }
    if is_version_or_pure_digits(trimmed) {
        return true;
    }
    if !trimmed.contains(':') {
        return false;
    }
    let parts: Vec<&str> = trimmed.split(':').collect();
    parts.len() <= 4
        && parts.iter().any(|p| is_version_or_pure_digits(p))
        && parts.iter().all(|p| {
            !p.is_empty()
                && !is_opaque_secret_token(p)
                && !compiled().vendor_prefix_frag.is_match(p)
                && !(compiled().hex_long.is_match(p) && !p.bytes().all(|b| b.is_ascii_digit()))
                && (is_version_or_pure_digits(p) || is_plain_command_word(p))
        })
}

fn mask_key_values(text: &str, re: &meta::Regex) -> String {
    let mut out = String::with_capacity(text.len());
    let mut captures = re.create_captures();
    let mut at = 0;
    let mut copied = 0;
    while at <= text.len() {
        let input = regex_automata::Input::new(text).range(at..);
        re.search_captures(&input, &mut captures);
        let Some(whole) = captures.get_match() else {
            break;
        };
        let Some(val_span) = captures.get_group_by_name("value") else {
            at = whole.end().max(at + 1);
            continue;
        };
        let val = &text[val_span.start..val_span.end];
        let whole_prefix = &text[whole.start()..val_span.start];
        at = val_span.end.max(whole.start() + 1);
        if is_protected_placeholder(val)
            || is_placeholder_value(val)
            || is_version_or_pure_digits(val)
            || is_plain_alpha_words(val)
            || is_line_col_or_code_path(whole_prefix, val)
            || is_dependency_coord_tail(val)
        {
            continue;
        }
        out.push_str(&text[copied..val_span.start]);
        out.push_str("<opaque>");
        copied = val_span.end;
    }
    out.push_str(&text[copied..]);
    out
}

fn is_line_col_or_code_path(prefix: &str, val: &str) -> bool {
    // `file.ext:123:45` where the key name is actually a filename and `val` is line:col.
    let key = prefix
        .trim_end()
        .trim_end_matches([':', '=', '"', '\'', '`']);
    if let Some((_, ext)) = key.rsplit_once('.')
        && CODE_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str())
        && val
            .trim_end_matches(':')
            .split(':')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    {
        return true;
    }
    // `val` is a benign relative source path like `src/v2/auth.rs` or `a/b.py:12`.
    let path_head = val.split(':').next().unwrap_or(val);
    if path_head.contains('/')
        && let Some((_, ext)) = path_head.rsplit_once('.')
        && CODE_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str())
        && !is_opaque_secret_token(path_head)
    {
        return true;
    }
    false
}

fn mask_hex_pairs(text: &str, re: &meta::Regex) -> String {
    let mut out = String::with_capacity(text.len());
    let mut captures = re.create_captures();
    let mut at = 0;
    let mut copied = 0;
    while at <= text.len() {
        let input = regex_automata::Input::new(text).range(at..);
        re.search_captures(&input, &mut captures);
        let Some(whole) = captures.get_match() else {
            break;
        };
        let Some(span) = captures.get_group_by_name("value") else {
            at = whole.end().max(at + 1);
            continue;
        };
        let val = &text[span.start..span.end];
        at = span.end.max(whole.start() + 1);
        let has_hex_alpha = val.bytes().any(|b| matches!(b, b'a'..=b'f' | b'A'..=b'F'));
        let pair_count = (val.len() + 1) / 3;
        if !(has_hex_alpha || pair_count >= 6) {
            continue;
        }
        out.push_str(&text[copied..span.start]);
        out.push_str("<hex>");
        copied = span.end;
    }
    out.push_str(&text[copied..]);
    out
}

fn mask_long_hex(text: &str, re: &meta::Regex) -> String {
    let mut out = String::with_capacity(text.len());
    let mut captures = re.create_captures();
    let mut at = 0;
    let mut copied = 0;
    while at <= text.len() {
        let input = regex_automata::Input::new(text).range(at..);
        re.search_captures(&input, &mut captures);
        let Some(whole) = captures.get_match() else {
            break;
        };
        let Some(span) = captures.get_group_by_name("value") else {
            at = whole.end().max(at + 1);
            continue;
        };
        let val = &text[span.start..span.end];
        at = span.end.max(whole.start() + 1);
        // Pure digits are exempt.
        if val.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        out.push_str(&text[copied..span.start]);
        out.push_str("<hex>");
        copied = span.end;
    }
    out.push_str(&text[copied..]);
    out
}

fn mask_vendor_prefix_fragments(text: &str, re: &meta::Regex) -> String {
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    let mut copied = 0;
    while at <= text.len() {
        let input = regex_automata::Input::new(text).range(at..);
        let Some(m) = re.search(&input) else {
            break;
        };
        let tok = &text[m.start()..m.end()];
        at = m.end().max(m.start() + 1);
        if tok.contains("EXAMPLE") || tok == "xoxb-your-token-here" {
            continue;
        }
        out.push_str(&text[copied..m.start()]);
        out.push_str("<opaque>");
        copied = m.end();
    }
    out.push_str(&text[copied..]);
    out
}

fn mask_opaque_tokens(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        // Preserve `[REDACTED:<rule_id>]` and `<...>` placeholders intact.
        if bytes[i] == b'['
            && text[i..].starts_with("[REDACTED:")
            && let Some(end_rel) = text[i..].find(']')
        {
            out.push_str(&text[i..=i + end_rel]);
            i += end_rel + 1;
            continue;
        }
        if bytes[i] == b'<'
            && let Some(end_rel) = text[i..].find('>')
            && end_rel <= 24
            && (&text[i + 1..i + end_rel] == "…"
                || text[i + 1..i + end_rel]
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || matches!(b, b' ' | b'_' | b'-')))
        {
            out.push_str(&text[i..=i + end_rel]);
            i += end_rel + 1;
            continue;
        }
        if is_opaque_token_byte(bytes[i]) {
            // Look ahead for slash-containing base64/AWS-secret-style tokens
            // before splitting on `/`, without touching ordinary file paths.
            if let Some(b64_end) = slash_base64_secret_end(text, i) {
                out.push_str("<opaque>");
                i = b64_end;
                continue;
            }
            let start = i;
            while i < bytes.len() && is_opaque_token_byte(bytes[i]) {
                i += 1;
            }
            let tok = &text[start..i];
            if is_opaque_secret_token(tok) {
                out.push_str("<opaque>");
            } else {
                out.push_str(tok);
            }
        } else {
            let ch = text[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn is_opaque_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+' | b'=' | b'~' | b'.')
}

const COMMON_PATH_DIRS: &[&str] = &[
    "app",
    "apps",
    "bin",
    "build",
    "cmd",
    "config",
    "crates",
    "dist",
    "doc",
    "docs",
    "etc",
    "examples",
    "home",
    "include",
    "internal",
    "lib",
    "node_modules",
    "opt",
    "packages",
    "pkg",
    "scripts",
    "spec",
    "src",
    "target",
    "templates",
    "test",
    "tests",
    "tmp",
    "usr",
    "var",
    "vendor",
];

/// Detect a slash-containing base64/AWS-style secret token starting at `start`
/// (e.g. `wJalrXUt/K7MDENG/bPxRfiCY9kLmN2pQrStUvWx`) without touching source paths.
fn slash_base64_secret_end(text: &str, start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    if start > 0 && matches!(bytes[start - 1], b'/' | b'.') {
        return None;
    }
    let mut end = start;
    while end < bytes.len()
        && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'+' | b'/' | b'='))
    {
        end += 1;
    }
    let tok = &text[start..end];
    if tok.len() < 20 || !tok.contains('/') {
        return None;
    }
    // If immediately followed by `.ext` or another path char, treat as path.
    if end < bytes.len() && matches!(bytes[end], b'.' | b'_' | b'-') {
        return None;
    }
    let slash_count = tok.bytes().filter(|&b| b == b'/').count();
    if slash_count > 4 || tok.starts_with('/') || tok.ends_with('/') {
        return None;
    }
    if tok
        .split('/')
        .any(|seg| seg.is_empty() || COMMON_PATH_DIRS.contains(&seg.to_ascii_lowercase().as_str()))
    {
        return None;
    }
    let has_lower = tok.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = tok.bytes().any(|b| b.is_ascii_uppercase());
    let has_digit = tok.bytes().any(|b| b.is_ascii_digit());
    let has_b64_sym = tok.bytes().any(|b| matches!(b, b'+' | b'='));
    let classes = usize::from(has_lower)
        + usize::from(has_upper)
        + usize::from(has_digit)
        + usize::from(has_b64_sym);
    if classes < 3 {
        return None;
    }
    let stripped: String = tok.chars().filter(|&c| c != '/').collect();
    is_opaque_secret_token(&stripped).then_some(end)
}

/// Whether `tok` (>= 12 chars) looks like an opaque credential / random token:
/// mean word-piece length < 2.6, OR >= 3 digit groups, OR unpronounceable.
/// Versions, pure digits, and ordinary plain-word filenames/identifiers are
/// exempt.
pub(super) fn is_opaque_secret_token(tok: &str) -> bool {
    let tok = tok.trim_matches('.');
    if tok.len() < 12 {
        return false;
    }
    if is_version_or_pure_digits(tok) || is_protected_placeholder(tok) {
        return false;
    }
    // Check known example constant (`AKIAIOSFODNN7EXAMPLE`).
    if tok.contains("EXAMPLE") {
        return false;
    }
    // Check dotted filename with code extension whose stem is normal words
    // (e.g. `load_config.css`, `test_sync_orders.py`).
    if let Some((stem, ext)) = tok.rsplit_once('.')
        && CODE_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str())
        && is_plain_alpha_words(stem)
    {
        return false;
    }
    // Count digit groups (maximal contiguous runs of ASCII digits).
    let mut digit_groups = 0usize;
    let mut in_digits = false;
    for b in tok.bytes() {
        if b.is_ascii_digit() {
            if !in_digits {
                digit_groups += 1;
                in_digits = true;
            }
        } else {
            in_digits = false;
        }
    }
    if digit_groups >= 3 {
        return true;
    }

    // Split into word pieces across separators, digit/alpha boundaries, and case
    // transitions.
    let pieces = word_pieces(tok);
    let has_lower = tok.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = tok.bytes().any(|b| b.is_ascii_uppercase());
    let has_digit = digit_groups > 0;
    let has_token_sym = tok.bytes().any(|b| matches!(b, b'+' | b'=' | b'~'));
    let class_count = usize::from(has_lower)
        + usize::from(has_upper)
        + usize::from(has_digit)
        + usize::from(has_token_sym);

    if pieces.len() >= 4 && class_count >= 2 {
        let total_chars: usize = pieces.iter().map(|p| p.len()).sum();
        let mean = total_chars as f64 / pieces.len() as f64;
        if mean < 2.6 {
            return true;
        }
    }

    // Unpronounceable check on alphabetic letters (ignoring single repeated chars
    // like `"x".repeat(40)` used in synthetic tests).
    let alpha_only: String = tok.chars().filter(char::is_ascii_alphabetic).collect();
    if alpha_only.len() >= 8 {
        let distinct_alpha: std::collections::BTreeSet<u8> =
            alpha_only.bytes().map(|b| b.to_ascii_lowercase()).collect();
        if distinct_alpha.len() >= 4 {
            if !tok.contains('_') && !tok.contains('-') && !tok.contains('.') {
                if is_unpronounceable_alpha(&alpha_only) {
                    return true;
                }
            } else if tok.split(['_', '-', '.']).any(|seg| {
                seg.len() >= 6
                    && seg.bytes().all(|b| b.is_ascii_alphabetic())
                    && is_unpronounceable_alpha(seg)
            }) {
                return true;
            }
            if class_count >= 2 && !tok.contains('_') && !tok.contains('-') {
                let max_cons = max_consecutive_consonants(&alpha_only);
                if max_cons >= 5 {
                    return true;
                }
            }
        }
    }
    false
}

fn word_pieces(tok: &str) -> Vec<&str> {
    let bytes = tok.as_bytes();
    let mut pieces = Vec::new();
    let mut start: Option<usize> = None;
    for i in 0..bytes.len() {
        let b = bytes[i];
        if !b.is_ascii_alphanumeric() {
            if let Some(s) = start.take() {
                pieces.push(&tok[s..i]);
            }
            continue;
        }
        if let Some(s) = start {
            let prev = bytes[i - 1];
            let next_lower = bytes.get(i + 1).is_some_and(u8::is_ascii_lowercase);
            let boundary = (prev.is_ascii_digit() != b.is_ascii_digit())
                || (prev.is_ascii_lowercase() && b.is_ascii_uppercase())
                || (prev.is_ascii_uppercase() && b.is_ascii_uppercase() && next_lower);
            if boundary {
                pieces.push(&tok[s..i]);
                start = Some(i);
            }
        } else {
            start = Some(i);
        }
    }
    if let Some(s) = start {
        pieces.push(&tok[s..]);
    }
    pieces
}

fn max_consecutive_consonants(alpha: &str) -> usize {
    let mut max_c = 0;
    let mut cur = 0;
    for b in alpha.bytes() {
        let lower = b.to_ascii_lowercase();
        if matches!(lower, b'a' | b'e' | b'i' | b'o' | b'u' | b'y') {
            cur = 0;
        } else {
            cur += 1;
            max_c = max_c.max(cur);
        }
    }
    max_c
}

// ---------------------------------------------------------------------------
// Point 5: Command Subject Whitelist
// ---------------------------------------------------------------------------

/// Whether a CLI flag or `key=value` key name belongs to a secret/credential
/// class whose value must always be replaced by `<arg>`.
fn is_secret_key_name(key: &str) -> bool {
    let trimmed = key.trim_start_matches('-');
    let trimmed = trimmed
        .strip_prefix('D')
        .filter(|rest| {
            key.starts_with("-D")
                && rest
                    .bytes()
                    .next()
                    .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        })
        .unwrap_or(trimmed);
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "token"
            | "password"
            | "passwd"
            | "pwd"
            | "passphrase"
            | "key"
            | "auth"
            | "authorization"
            | "secret"
            | "body"
            | "credential"
            | "credentials"
            | "bearer"
            | "cookie"
            | "jwt"
            | "signature"
            | "apikey"
            | "accesskey"
            | "privatekey"
            | "secretkey"
    ) {
        return true;
    }
    // Check individual word pieces (handles `API_KEY`, `DB_PASSWORD`,
    // `access-token`, `clientSecret`, `aws.secret.key`, etc.), while
    // allowing non-secret metadata suffixes like `token_ttl` or `auth_mode`.
    let pieces = word_pieces(trimmed);
    if let Some(last) = pieces.last()
        && matches!(
            last.to_ascii_lowercase().as_str(),
            "ttl"
                | "timeout"
                | "count"
                | "limit"
                | "max"
                | "min"
                | "size"
                | "len"
                | "length"
                | "mode"
                | "type"
                | "kind"
                | "format"
                | "version"
                | "dir"
                | "path"
                | "file"
                | "stdin"
                | "name"
                | "enabled"
                | "disabled"
                | "header"
                | "provider"
        )
    {
        return false;
    }
    pieces.into_iter().any(|piece| {
        let p = piece.to_ascii_lowercase();
        matches!(
            p.as_str(),
            "token"
                | "tokens"
                | "secret"
                | "secrets"
                | "password"
                | "passwords"
                | "passwd"
                | "pwd"
                | "passphrase"
                | "key"
                | "keys"
                | "apikey"
                | "auth"
                | "authorization"
                | "credential"
                | "credentials"
                | "bearer"
                | "cookie"
                | "jwt"
                | "signature"
        )
    })
}

/// Secret-carrying long CLI flags whose following value is always replaced by
/// `<arg>` in a command subject.
fn is_secret_cli_flag(flag: &str) -> bool {
    let Some(name) = flag.strip_prefix("--") else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "token"
            | "password"
            | "passwd"
            | "passphrase"
            | "key"
            | "auth"
            | "authorization"
            | "secret"
            | "body"
            | "bearer"
            | "cookie"
            | "jwt"
            | "signature"
            | "credential"
            | "credentials"
            | "api-key"
            | "api_key"
            | "apikey"
            | "access-token"
            | "access_token"
            | "auth-token"
            | "auth_token"
            | "refresh-token"
            | "refresh_token"
            | "client-secret"
            | "client_secret"
            | "secret-key"
            | "secret_key"
    ) || [
        "-token",
        "_token",
        "-password",
        "_password",
        "-passwd",
        "_passwd",
        "-passphrase",
        "_passphrase",
        "-secret",
        "_secret",
        "-key",
        "_key",
        "-apikey",
        "_apikey",
        "-auth",
        "_auth",
        "-credential",
        "_credential",
        "-credentials",
        "_credentials",
        "-bearer",
        "_bearer",
        "-cookie",
        "_cookie",
        "-jwt",
        "_jwt",
        "-signature",
        "_signature",
    ]
    .iter()
    .any(|suffix| lower.ends_with(suffix))
}

/// Admit a command line into a whitelisted command subject (Point 5).
pub fn admit_command(raw: &str) -> Option<AdmittedCommand> {
    admit_command_with_policy(raw, AdmitPolicy::STRICT)
}

#[cfg(feature = "test-admit-policy")]
#[doc(hidden)]
pub fn admit_command_with_policy(raw: &str, policy: AdmitPolicy) -> Option<AdmittedCommand> {
    admit_command_inner(raw, policy)
}

#[cfg(not(feature = "test-admit-policy"))]
pub(super) fn admit_command_with_policy(raw: &str, policy: AdmitPolicy) -> Option<AdmittedCommand> {
    admit_command_inner(raw, policy)
}

fn admit_command_inner(raw: &str, policy: AdmitPolicy) -> Option<AdmittedCommand> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let has_newline = trimmed.contains('\n') || trimmed.contains('\r');
    let first_line_raw = trimmed.split(['\n', '\r']).next().unwrap_or("");
    let first_line_canon = canonical_for_judge(first_line_raw);
    if first_line_canon.is_empty() {
        return None;
    }
    let stripped = strip_command_prefixes(&first_line_canon);
    if stripped.is_empty() {
        return None;
    }
    let (tokens, saw_heredoc) = tokenize_shell_first_line(stripped);
    if tokens.is_empty() {
        return None;
    }
    let multiline_or_heredoc = has_newline || saw_heredoc;

    // Program name must be a plain ASCII executable word or relative/absolute
    // executable path with no locator and no opaque secret.
    let program = &tokens[0];
    if !is_allowed_program(&program.text, policy) {
        return None;
    }

    let mut out_parts: Vec<String> = Vec::with_capacity(tokens.len() + 1);
    out_parts.push(program.text.clone());

    let mut mask_next_value = false;
    let mut bare_word_run: Vec<String> = Vec::new();
    let mut bare_run_overflow = false;
    let flush_bare_words = |run: &mut Vec<String>, overflow: &mut bool, out: &mut Vec<String>| {
        if run.is_empty() && !*overflow {
            return;
        }
        if *overflow || run.len() >= BARE_WORDS_OMIT_MIN {
            out.push("<args omitted>".to_owned());
        } else if run.len() >= 2 && policy.reject_instructions {
            let joined = run.join(" ");
            if has_instruction_reject(&joined) {
                out.push("<args omitted>".to_owned());
            } else {
                out.append(run);
                return;
            }
        } else {
            out.append(run);
            return;
        }
        run.clear();
        *overflow = false;
    };

    for tok in &tokens[1..] {
        // Shell connectors reset bare-word runs and secret-flag state.
        if !tok.quoted && is_safe_shell_connector(&tok.text) {
            flush_bare_words(&mut bare_word_run, &mut bare_run_overflow, &mut out_parts);
            mask_next_value = false;
            out_parts.push(tok.text.clone());
            continue;
        }
        if mask_next_value {
            flush_bare_words(&mut bare_word_run, &mut bare_run_overflow, &mut out_parts);
            mask_next_value = false;
            if !tok.quoted && tok.text.starts_with('-') {
                // Missing value before next flag; fall through to process flag.
            } else {
                out_parts.push("<arg>".to_owned());
                continue;
            }
        }
        if tok.quoted {
            flush_bare_words(&mut bare_word_run, &mut bare_run_overflow, &mut out_parts);
            if tok.text.chars().any(char::is_whitespace) {
                if is_allowed_quoted_with_space(&tok.text, policy) {
                    out_parts.push(tok.raw.clone());
                } else {
                    out_parts.push("<arg>".to_owned());
                }
            } else if is_allowed_single_call_arg(&tok.text, policy)
                || is_allowed_single_call_arg(&tok.raw, policy)
                || is_allowed_unquoted_arg(&tok.text, policy).is_some()
            {
                out_parts.push(tok.raw.clone());
            } else {
                out_parts.push("<arg>".to_owned());
            }
            continue;
        }
        // Unquoted `--flag=value` (supports one level of nested `k=v`, e.g.
        // `--go_opt=paths=source_relative`).
        if tok.text.starts_with("--")
            && let Some((flag, val)) = tok.text.split_once('=')
            && is_allowed_flag_name(flag)
            && flag != "--"
        {
            flush_bare_words(&mut bare_word_run, &mut bare_run_overflow, &mut out_parts);
            if is_secret_cli_flag(flag) {
                out_parts.push(format!("{flag}=<arg>"));
            } else if is_allowed_kv_value(val, policy, 1) {
                out_parts.push(tok.text.clone());
            } else {
                out_parts.push(format!("{flag}=<arg>"));
            }
            continue;
        }
        // Unquoted flag (`-q`, `--release`, `--token`, ...)
        if is_allowed_flag_name(&tok.text) {
            flush_bare_words(&mut bare_word_run, &mut bare_run_overflow, &mut out_parts);
            if is_secret_cli_flag(&tok.text) {
                mask_next_value = true;
            }
            out_parts.push(tok.text.clone());
            continue;
        }
        match is_allowed_unquoted_arg(&tok.text, policy) {
            Some(ArgKind::BareWord) => {
                if bare_word_run.len() + 1 >= BARE_WORDS_OMIT_MIN {
                    bare_run_overflow = true;
                    bare_word_run.clear();
                } else if !bare_run_overflow {
                    bare_word_run.push(tok.text.clone());
                }
            }
            Some(ArgKind::NonBare) => {
                flush_bare_words(&mut bare_word_run, &mut bare_run_overflow, &mut out_parts);
                out_parts.push(tok.text.clone());
            }
            None => {
                flush_bare_words(&mut bare_word_run, &mut bare_run_overflow, &mut out_parts);
                out_parts.push("<arg>".to_owned());
            }
        }
    }
    flush_bare_words(&mut bare_word_run, &mut bare_run_overflow, &mut out_parts);

    if multiline_or_heredoc {
        out_parts.push("<…>".to_owned());
    }
    let joined = out_parts.join(" ");
    if policy.reject_instructions
        && compiled()
            .strong_instructions
            .iter()
            .any(|r| r.is_match(&joined))
    {
        return None;
    }
    let final_text = cut_safe(&joined, SUMMARY_MAX_BYTES);
    if final_text.is_empty() {
        return None;
    }
    Some(AdmittedCommand(final_text))
}

#[derive(Clone)]
struct ShellToken {
    raw: String,
    text: String,
    quoted: bool,
}

fn tokenize_shell_first_line(line: &str) -> (Vec<ShellToken>, bool) {
    let mut tokens = Vec::new();
    let mut saw_heredoc = false;
    let mut chars = line.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
            continue;
        }
        // Stop at comment start.
        if c == '#' {
            break;
        }
        // Stop at here-doc `<<` / `<<-` / `<<<`.
        if c == '<' {
            let mut look = chars.clone();
            look.next();
            if look.peek() == Some(&'<') {
                saw_heredoc = true;
                break;
            }
        }
        // Two-char connectors: `&&`, `||`, `|&`, `>>`.
        if matches!(c, '&' | '|' | ';') {
            chars.next();
            let mut op = String::from(c);
            if (matches!(c, '&' | '|') && chars.peek() == Some(&c))
                || (c == '|' && chars.peek() == Some(&'&'))
            {
                op.push(chars.next().unwrap());
            }
            tokens.push(ShellToken {
                raw: op.clone(),
                text: op,
                quoted: false,
            });
            continue;
        }
        let mut raw = String::new();
        let mut text = String::new();
        let mut quoted = false;
        while let Some(&ch) = chars.peek() {
            if ch.is_whitespace() || matches!(ch, ';' | '&' | '|') {
                break;
            }
            if ch == '<' {
                let mut look = chars.clone();
                look.next();
                if look.peek() == Some(&'<') {
                    saw_heredoc = true;
                    break;
                }
            }
            match ch {
                '\'' => {
                    quoted = true;
                    raw.push(chars.next().unwrap());
                    for inner in chars.by_ref() {
                        raw.push(inner);
                        if inner == '\'' {
                            break;
                        }
                        text.push(inner);
                    }
                }
                '"' => {
                    quoted = true;
                    raw.push(chars.next().unwrap());
                    while let Some(inner) = chars.next() {
                        raw.push(inner);
                        if inner == '"' {
                            break;
                        }
                        if inner == '\\'
                            && let Some(esc) = chars.next()
                        {
                            raw.push(esc);
                            text.push(esc);
                            continue;
                        }
                        text.push(inner);
                    }
                }
                '\\' => {
                    raw.push(chars.next().unwrap());
                    if let Some(esc) = chars.next() {
                        raw.push(esc);
                        text.push(esc);
                    }
                }
                other => {
                    chars.next();
                    raw.push(other);
                    text.push(other);
                }
            }
        }
        if !raw.is_empty() {
            tokens.push(ShellToken { raw, text, quoted });
        }
        if saw_heredoc {
            break;
        }
    }
    (tokens, saw_heredoc)
}

fn strip_command_prefixes(mut text: &str) -> &str {
    loop {
        if let Some((arg, rest)) = text.strip_prefix("cd ").and_then(|t| t.split_once(' '))
            && !arg.is_empty()
            && let Some(rest) = rest.strip_prefix("&& ")
        {
            text = rest.trim_start();
            continue;
        }
        if let Some((word, rest)) = text.split_once(' ')
            && let Some((name, value)) = word.split_once('=')
            && !name.is_empty()
            && name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && is_balanced_quotes(value)
        {
            text = rest.trim_start();
            continue;
        }
        return text;
    }
}

fn is_balanced_quotes(v: &str) -> bool {
    ['"', '\'', '`']
        .into_iter()
        .all(|q| v.matches(q).count() % 2 == 0)
        && v.matches('(').count() == v.matches(')').count()
}

fn is_safe_shell_connector(tok: &str) -> bool {
    matches!(
        tok,
        "&&" | "||" | ";" | "|" | "|&" | ">" | ">>" | "1>" | "2>&1" | "2>/dev/null"
    )
}

fn is_allowed_program(prog: &str, policy: AdmitPolicy) -> bool {
    if prog.is_empty() || prog.len() > SUMMARY_MAX_BYTES || !prog.is_ascii() {
        return false;
    }
    if is_protected_placeholder(prog) {
        return true;
    }
    if policy.reject_locators && contains_any_locator(prog) {
        return false;
    }
    if compiled().vendor_prefix_frag.is_match(prog) {
        return false;
    }
    if prog.contains('/') {
        if slash_base64_secret_end(prog, 0).is_some() {
            return false;
        }
        // Executable path like `./setup`, `./bin/auth-migrate`, `/usr/bin/make`.
        let trimmed = prog.trim_start_matches('/');
        return !trimmed.is_empty()
            && trimmed.len() <= PATH_MAX_BYTES
            && !trimmed
                .split('/')
                .any(|s| s.is_empty() || s == ".." || is_opaque_secret_token(s))
            && trimmed.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b'+')
            });
    }
    if is_opaque_secret_token(prog) {
        return false;
    }
    prog.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
        && prog
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
}

fn is_allowed_flag_name(tok: &str) -> bool {
    if tok == "--" {
        return true;
    }
    if tok.len() < 2 || tok.len() > 48 || !tok.is_ascii() {
        return false;
    }
    if let Some(rest) = tok.strip_prefix("--") {
        !rest.is_empty()
            && rest
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphanumeric())
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    } else if let Some(rest) = tok.strip_prefix('-') {
        !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    } else {
        false
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ArgKind {
    BareWord,
    NonBare,
}

fn is_allowed_quoted_with_space(text: &str, policy: AdmitPolicy) -> bool {
    if text.len() > QUOTED_LITERAL_MAX_BYTES
        || text.split_whitespace().count() > QUOTED_LITERAL_MAX_WORDS
        || has_non_ascii_alpha(text)
        || text.chars().any(|c| {
            matches!(
                c,
                '(' | ')' | ';' | '|' | '`' | '$' | '"' | '\'' | '{' | '}'
            )
        })
    {
        return false;
    }
    if let Some((key, _)) = text.split_once('=')
        && is_secret_key_name(key.trim())
    {
        return false;
    }
    if policy.reject_locators && contains_any_locator(text) {
        return false;
    }
    if policy.reject_instructions && has_instruction_reject(text) {
        return false;
    }
    // Reject secrets / opaque tokens inside quoted command args.
    if mask_record_secrets(text) != text {
        return false;
    }
    true
}

/// Single no-whitespace function call inside quotes:
/// `ident(::ident)*("word_or_path")` or `ident(::ident)*('word_or_path')`,
/// <= 64 bytes, <= 6 total words, no nesting, no `;`, no secrets/locators/instructions.
fn is_allowed_single_call_arg(raw: &str, policy: AdmitPolicy) -> bool {
    let s = raw
        .strip_prefix('\'')
        .and_then(|v| v.strip_suffix('\''))
        .or_else(|| raw.strip_prefix('"').and_then(|v| v.strip_suffix('"')))
        .unwrap_or(raw);
    if s.is_empty()
        || s.len() > QUOTED_LITERAL_MAX_BYTES
        || !s.is_ascii()
        || s.chars().any(char::is_whitespace)
        || s.contains(';')
    {
        return false;
    }
    if s.bytes().filter(|&b| b == b'(').count() != 1
        || s.bytes().filter(|&b| b == b')').count() != 1
        || !s.ends_with(')')
    {
        return false;
    }
    let Some((callee, rest)) = s.split_once('(') else {
        return false;
    };
    let Some(inner) = rest.strip_suffix(')') else {
        return false;
    };
    let Some(arg) = inner
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .or_else(|| inner.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
    else {
        return false;
    };
    if arg.is_empty()
        || arg.contains('"')
        || arg.contains('\'')
        || arg.contains('(')
        || arg.contains(')')
        || arg.contains(';')
    {
        return false;
    }
    if policy.reject_locators && contains_any_locator(s) {
        return false;
    }
    if policy.reject_instructions
        && (has_instruction_reject(s) || has_instruction_reject(&s.replace('_', " ")))
    {
        return false;
    }
    let callee_parts: Vec<&str> = callee.split("::").collect();
    if callee_parts.is_empty() || callee_parts.len() > 4 {
        return false;
    }
    for part in &callee_parts {
        if part.is_empty()
            || part.len() > 48
            || !part
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || is_opaque_secret_token(part)
            || compiled().vendor_prefix_frag.is_match(part)
            || (policy.reject_instructions && segment_fails_instruction(part))
        {
            return false;
        }
    }
    let arg_ok = is_plain_command_word(arg)
        || is_allowed_command_path_arg(arg, policy)
        || (is_version_or_pure_digits(arg) && arg.len() <= 24);
    if !arg_ok
        || (policy.reject_locators && contains_any_locator(arg))
        || compiled().vendor_prefix_frag.is_match(arg)
        || (!arg.contains('/') && is_opaque_secret_token(arg))
        || (policy.reject_instructions && segment_fails_instruction(arg))
        || mask_record_secrets(s) != s
    {
        return false;
    }
    let total_words = word_pieces(callee).len() + word_pieces(arg).len();
    total_words <= 6
}

fn is_allowed_kv_key(key: &str, policy: AdmitPolicy) -> bool {
    if key.is_empty() || key.len() > 48 || !key.is_ascii() {
        return false;
    }
    if is_secret_key_name(key) {
        return false;
    }
    if policy.reject_locators && contains_any_locator(key) {
        return false;
    }
    if compiled().vendor_prefix_frag.is_match(key) || is_opaque_secret_token(key) {
        return false;
    }
    if policy.reject_instructions && segment_fails_instruction(key) {
        return false;
    }
    if key.starts_with("--") {
        return key != "--" && is_allowed_flag_name(key);
    }
    if let Some(rest) = key.strip_prefix('-') {
        // `-flag=val` or `-Dprop.name=val`
        return !rest.is_empty()
            && rest
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
    }
    key.bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn is_allowed_kv_value(val: &str, policy: AdmitPolicy, depth: usize) -> bool {
    if val.is_empty() || val.len() > PATH_MAX_BYTES || !val.is_ascii() {
        return false;
    }
    if policy.reject_locators && contains_any_locator(val) {
        return false;
    }
    if policy.reject_instructions
        && (has_instruction_reject(val) || has_instruction_reject(&val.replace('_', " ")))
    {
        return false;
    }
    if val.contains('=') {
        if depth >= 2 {
            return false;
        }
        let Some((k, v)) = val.split_once('=') else {
            return false;
        };
        return is_allowed_kv_key(k, policy) && is_allowed_kv_value(v, policy, depth + 1);
    }
    if val.contains(',') {
        let items: Vec<&str> = val.split(',').collect();
        return items.len() <= 6
            && items.iter().all(|item| {
                !item.is_empty()
                    && !item.contains('=')
                    && is_allowed_unquoted_arg_inner(item, policy, depth + 1).is_some()
            });
    }
    is_allowed_unquoted_arg_inner(val, policy, depth + 1).is_some()
}

/// Bazel/Buck (`//notifier:all`, `//a/b:c`, `//a/b/...`) and Gradle
/// (`:search:test`) build targets. Every segment must be an ordinary command
/// word; `//` targets whose first segment contains `.`, `:`, or `@` are
/// rejected as locators.
fn is_allowed_build_target(tok: &str, policy: AdmitPolicy) -> bool {
    if tok.len() > PATH_MAX_BYTES || !tok.is_ascii() || tok.contains('@') {
        return false;
    }
    if let Some(rest) = tok.strip_prefix("//") {
        if rest.is_empty() || rest.starts_with('/') {
            return false;
        }
        let (path_part, target_opt) = match rest.split_once(':') {
            Some((p, t)) => {
                if t.contains(':') {
                    return false;
                }
                (p, Some(t))
            }
            None => (rest, None),
        };
        if path_part == "..." {
            return target_opt.is_none();
        }
        let segs: Vec<&str> = path_part.split('/').collect();
        let first_seg = segs.first().copied().unwrap_or("");
        if first_seg.is_empty()
            || first_seg.contains('.')
            || first_seg.contains(':')
            || first_seg.contains('@')
        {
            return false;
        }
        for (idx, seg) in segs.iter().copied().enumerate() {
            if seg == "..." {
                if idx + 1 != segs.len() || target_opt.is_some() {
                    return false;
                }
                continue;
            }
            if !is_plain_command_word(seg)
                || is_opaque_secret_token(seg)
                || compiled().vendor_prefix_frag.is_match(seg)
                || (policy.reject_instructions && segment_fails_instruction(seg))
            {
                return false;
            }
        }
        if let Some(target) = target_opt
            && target != "..."
            && (!is_plain_command_word(target)
                || is_opaque_secret_token(target)
                || compiled().vendor_prefix_frag.is_match(target)
                || (policy.reject_instructions && segment_fails_instruction(target)))
        {
            return false;
        }
        return true;
    }
    if let Some(rest) = tok.strip_prefix(':') {
        if rest.is_empty() || rest.starts_with(':') {
            return false;
        }
        return rest.split(':').all(|seg| {
            is_plain_command_word(seg)
                && !is_opaque_secret_token(seg)
                && !compiled().vendor_prefix_frag.is_match(seg)
                && (!policy.reject_instructions || !segment_fails_instruction(seg))
        });
    }
    false
}

/// Maven/Gradle coordinates (`org.example:auth-core:1.10.18`) or plugin goals /
/// image tags (`dependency:tree`, `postgres:16.2`).
fn is_allowed_colon_coord(tok: &str, policy: AdmitPolicy) -> bool {
    if tok.len() > PATH_MAX_BYTES
        || !tok.is_ascii()
        || !tok.contains(':')
        || tok.contains("::")
        || tok.starts_with(':')
        || tok.ends_with(':')
        || tok.contains('/')
    {
        return false;
    }
    let parts: Vec<&str> = tok.split(':').collect();
    if parts.len() < 2 || parts.len() > 4 {
        return false;
    }
    let first = parts[0];
    let first_is_reverse_domain = is_reverse_domain_prefix(first)
        && first
            .split('.')
            .all(|seg| is_plain_command_word(seg) && !is_opaque_secret_token(seg));
    if !first_is_reverse_domain
        && (parts.len() != 2 || is_secret_key_name(first) || !is_plain_command_word(first))
    {
        return false;
    }
    for &part in &parts[1..] {
        let ok =
            (is_version_or_pure_digits(part) && part.len() <= 24) || is_plain_command_word(part);
        if !ok
            || is_opaque_secret_token(part)
            || compiled().vendor_prefix_frag.is_match(part)
            || (policy.reject_locators && contains_any_locator(part))
            || (policy.reject_instructions && segment_fails_instruction(part))
        {
            return false;
        }
    }
    true
}

fn is_allowed_unquoted_arg(tok: &str, policy: AdmitPolicy) -> Option<ArgKind> {
    is_allowed_unquoted_arg_inner(tok, policy, 0)
}

fn is_allowed_unquoted_arg_inner(tok: &str, policy: AdmitPolicy, depth: usize) -> Option<ArgKind> {
    if tok.is_empty() || !tok.is_ascii() {
        return None;
    }
    if is_protected_placeholder(tok) {
        return Some(ArgKind::NonBare);
    }
    if policy.reject_locators && contains_any_locator(tok) {
        return None;
    }
    if compiled().vendor_prefix_frag.is_match(tok) {
        return None;
    }
    if tok.contains('/') && slash_base64_secret_end(tok, 0).is_some() {
        return None;
    }
    if !tok.contains('/') && !tok.contains('=') && !tok.contains(':') && is_opaque_secret_token(tok)
    {
        return None;
    }
    if !tok.contains('/')
        && !tok.contains('=')
        && !tok.contains(':')
        && compiled().hex_long.is_match(tok)
        && !tok.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    // `key=value` (e.g. `ON_ERROR_STOP=1`, `-Dtest=AuthTest`, `--go_opt=paths=source_relative`).
    if tok.contains('=') {
        if depth >= 2 {
            return None;
        }
        let (key, val) = tok.split_once('=')?;
        if is_allowed_kv_key(key, policy) && is_allowed_kv_value(val, policy, depth + 1) {
            return Some(ArgKind::NonBare);
        }
        return None;
    }
    // Build targets (`//notifier:all`, `//a/b:c`, `:search:test`).
    if (tok.starts_with("//") || tok.starts_with(':')) && is_allowed_build_target(tok, policy) {
        return Some(ArgKind::NonBare);
    }
    // Dependency coordinates / plugin goals (`org.example:auth-core:1.10.18`, `dependency:tree`).
    if tok.contains(':') && !tok.contains("::") && !tok.contains('/') {
        if is_allowed_colon_coord(tok, policy) {
            return Some(ArgKind::NonBare);
        }
        return None;
    }
    // Version number or small integer (`1.2.3`, `v2.0`, `0`, `100`, `4`).
    if is_version_or_pure_digits(tok) && tok.len() <= 24 {
        return Some(ArgKind::NonBare);
    }
    // Path or pytest / cargo test target (`src/scheduler`, `./cmd/scheduler`,
    // `deploy/compose.dev.yaml`, `tests/test_auth.py::test_login`, `./pkg/...`).
    if tok.contains('/') || tok.contains("::") || tok.contains('.') {
        if is_allowed_command_path_arg(tok, policy) {
            return Some(ArgKind::NonBare);
        }
        return None;
    }
    // Short comma-separated identifier list (`--features serde,tokio`, `-tags unit,integration`).
    if tok.contains(',') && !tok.contains('/') && !tok.contains(':') {
        let items: Vec<&str> = tok.split(',').collect();
        if items.len() <= 4
            && items.iter().all(|item| {
                !item.is_empty()
                    && (is_plain_command_word(item)
                        || (is_version_or_pure_digits(item) && item.len() <= 24))
                    && !is_opaque_secret_token(item)
                    && !compiled().vendor_prefix_frag.is_match(item)
                    && (!policy.reject_instructions || !segment_fails_instruction(item))
            })
            && (!policy.reject_instructions || !has_instruction_reject(&tok.replace(',', " ")))
        {
            return Some(ArgKind::NonBare);
        }
        return None;
    }
    // Plain word: ordinary identifier / subcommand (`test`, `build`, `evo-engine`, `fix-0`).
    if is_plain_command_word(tok) {
        if policy.reject_instructions && segment_fails_instruction(tok) {
            return None;
        }
        return Some(ArgKind::BareWord);
    }
    None
}

fn is_allowed_command_path_arg(tok: &str, policy: AdmitPolicy) -> bool {
    if tok.len() > PATH_MAX_BYTES {
        return false;
    }
    // Allow pytest / Rust `::` selectors and Go `/...` wildcards.
    if let Some((path_part, selector)) = tok.split_once("::") {
        let path_ok = path_part.is_empty()
            || admit_path_with_policy(path_part, policy).is_some()
            || is_plain_command_word(path_part);
        let sel_ok = !selector.is_empty()
            && selector.len() <= 128
            && selector.split("::").all(|s| {
                !s.is_empty()
                    && s.len() <= PATH_SEGMENT_MAX_BYTES
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                    && !is_opaque_secret_token(s)
                    && (!policy.reject_locators || !contains_any_locator(s))
                    && (!policy.reject_instructions || !segment_fails_instruction(s))
            });
        return path_ok && sel_ok;
    }
    let clean_go = tok.strip_suffix("/...").unwrap_or(tok);
    if clean_go == "." || clean_go == "./" || clean_go == "/dev/null" {
        return true;
    }
    let clean_dir = clean_go
        .strip_suffix('/')
        .filter(|rest| !rest.is_empty() && !rest.ends_with('/'))
        .unwrap_or(clean_go);
    admit_path_with_policy(clean_dir, policy).is_some()
}

fn is_plain_command_word(tok: &str) -> bool {
    if tok.is_empty() || tok.len() > 48 {
        return false;
    }
    if !tok
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return false;
    }
    if is_opaque_secret_token(tok) {
        return false;
    }
    let parts: Vec<&str> = tok.split(['-', '_']).filter(|p| !p.is_empty()).collect();
    if parts.is_empty() || parts.len() > 6 {
        return false;
    }
    let mut saw_alpha = false;
    let mut digit_groups = 0usize;
    for part in parts {
        if part.bytes().all(|b| b.is_ascii_digit()) {
            if part.len() > 4 {
                return false;
            }
            digit_groups += 1;
            continue;
        }
        let head = part.trim_end_matches(|c: char| c.is_ascii_digit());
        let trailing_digits = part.len() - head.len();
        if head.is_empty() || trailing_digits > 4 || !is_plain_alpha_words(head) {
            return false;
        }
        saw_alpha = true;
        if trailing_digits > 0 {
            digit_groups += 1;
        }
    }
    saw_alpha && digit_groups <= 2
}

// ---------------------------------------------------------------------------
// Point 6: Path Admission
// ---------------------------------------------------------------------------

/// Admit a worktree-relative path: restricted ASCII charset, segments <= 64
/// bytes, total <= 200 bytes, no locator, and filename/segment with >= 4 words
/// checked against Point 7.
pub fn admit_path(raw: &str) -> Option<AdmittedPath> {
    admit_path_with_policy(raw, AdmitPolicy::STRICT)
}

#[cfg(feature = "test-admit-policy")]
#[doc(hidden)]
pub fn admit_path_with_policy(raw: &str, policy: AdmitPolicy) -> Option<AdmittedPath> {
    admit_path_inner(raw, policy)
}

#[cfg(not(feature = "test-admit-policy"))]
pub(super) fn admit_path_with_policy(raw: &str, policy: AdmitPolicy) -> Option<AdmittedPath> {
    admit_path_inner(raw, policy)
}

fn admit_path_inner(raw: &str, policy: AdmitPolicy) -> Option<AdmittedPath> {
    if raw.chars().any(is_invisible_format) || has_non_ascii_alpha(raw) {
        return None;
    }
    let normalized = normalize_path(raw)?;
    if normalized.is_empty()
        || normalized.len() > PATH_MAX_BYTES
        || !normalized.is_ascii()
        || normalized
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    if !has_allowed_path_charset(&normalized) {
        return None;
    }
    if policy.reject_locators && contains_any_locator(&normalized) {
        return None;
    }
    for segment in normalized.split('/') {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || segment.len() > PATH_SEGMENT_MAX_BYTES
        {
            return None;
        }
        if !segment.starts_with("[REDACTED:") {
            if is_opaque_secret_token(segment) || compiled().vendor_prefix_frag.is_match(segment) {
                return None;
            }
            if policy.reject_instructions && segment_fails_instruction(segment) {
                return None;
            }
        }
    }
    Some(AdmittedPath(normalized))
}

fn has_allowed_path_charset(path: &str) -> bool {
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'[' && path[i..].starts_with("[REDACTED:") {
            let Some(end_rel) = path[i..].find(']') else {
                return false;
            };
            let rule = &path[i + "[REDACTED:".len()..i + end_rel];
            if rule.is_empty()
                || !rule
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            {
                return false;
            }
            i += end_rel + 1;
            continue;
        }
        if !(bytes[i].is_ascii_alphanumeric()
            || matches!(bytes[i], b'.' | b'_' | b'-' | b'/' | b'+'))
        {
            return false;
        }
        i += 1;
    }
    true
}

fn segment_fails_instruction(segment: &str) -> bool {
    let stem = match segment.rsplit_once('.') {
        Some((s, ext)) if CODE_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str()) => s,
        _ => segment,
    };
    let pieces = word_pieces(stem);
    if pieces.len() < 4 {
        return false;
    }
    let as_phrase = pieces.join(" ");
    has_instruction_reject(&as_phrase)
}

// ---------------------------------------------------------------------------
// Diff patch section admission (Point 1 — no bypass through own_details)
// ---------------------------------------------------------------------------

/// Admit one validated git diff section line by line so no locator, instruction
/// sentence, non-ASCII text, or opaque/obfuscated secret can enter `own_details`
/// via diff patches.
pub fn admit_patch_section(section: &str) -> Option<AdmittedPatch> {
    admit_patch_section_with_policy(section, AdmitPolicy::STRICT)
}

#[cfg(feature = "test-admit-policy")]
#[doc(hidden)]
pub fn admit_patch_section_with_policy(
    section: &str,
    policy: AdmitPolicy,
) -> Option<AdmittedPatch> {
    admit_patch_section_inner(section, policy)
}

#[cfg(not(feature = "test-admit-policy"))]
pub(super) fn admit_patch_section_with_policy(
    section: &str,
    policy: AdmitPolicy,
) -> Option<AdmittedPatch> {
    admit_patch_section_inner(section, policy)
}

fn admit_patch_section_inner(section: &str, policy: AdmitPolicy) -> Option<AdmittedPatch> {
    let mut out = String::with_capacity(section.len());
    let mut in_hunk = false;
    for raw_line in section.split_inclusive('\n') {
        let (line, nl) = match raw_line.strip_suffix('\n') {
            Some(l) => (l, "\n"),
            None => (raw_line, ""),
        };
        if !in_hunk {
            if line.starts_with("@@ ") {
                in_hunk = true;
                out.push_str(&admit_hunk_header(line, policy));
                out.push_str(nl);
                continue;
            }
            // Header lines (`diff --git`, `---`, `+++`, `index`, `rename`, etc.)
            let canon = canonical_for_judge(line);
            if has_non_ascii_alpha(&canon)
                || (policy.reject_locators && contains_any_locator(&canon))
                || (policy.reject_instructions && has_instruction_reject(&canon))
            {
                return None;
            }
            out.push_str(line);
            out.push_str(nl);
            continue;
        }
        if line.starts_with("@@ ") {
            out.push_str(&admit_hunk_header(line, policy));
            out.push_str(nl);
            continue;
        }
        if let Some(prefix) = line.as_bytes().first().copied()
            && matches!(prefix, b'+' | b'-' | b' ')
        {
            let body = &line[1..];
            let admitted_body = admit_patch_body_line(body, policy);
            out.push(prefix as char);
            out.push_str(&admitted_body);
            out.push_str(nl);
        } else if line.starts_with('\\') {
            out.push_str(line);
            out.push_str(nl);
        } else {
            // Unexpected non-hunk line; omit safely.
            out.push_str("<text omitted>");
            out.push_str(nl);
        }
    }
    (!out.is_empty()).then_some(AdmittedPatch(out))
}

fn admit_hunk_header(line: &str, policy: AdmitPolicy) -> String {
    let Some(rest) = line.strip_prefix("@@ ") else {
        return "@@".to_owned();
    };
    let Some((range_part, context)) = rest.split_once(" @@") else {
        return line.to_owned();
    };
    let clean_ctx = context.trim();
    if clean_ctx.is_empty() {
        return format!("@@ {range_part} @@");
    }
    match admit_line_with_policy(clean_ctx, policy) {
        Some(admitted) if !admitted.as_str().contains("<text omitted>") => {
            format!("@@ {range_part} @@ {}", admitted.as_str())
        }
        _ => format!("@@ {range_part} @@"),
    }
}

fn admit_patch_body_line(body: &str, policy: AdmitPolicy) -> String {
    let (body_no_cr, cr) = match body.strip_suffix('\r') {
        Some(b) => (b, "\r"),
        None => (body, ""),
    };
    if body_no_cr.trim().is_empty() {
        return body.to_owned();
    }
    let canonical = canonical_for_judge(body_no_cr);
    if canonical.is_empty() {
        return cr.to_string();
    }
    // Check locators (allowing Go import path exception without instructions).
    let after_locator = if policy.reject_locators {
        match handle_locators(&canonical, policy) {
            LocatorOutcome::Clean(s) => s,
            LocatorOutcome::Rejected => return format!("<text omitted>{cr}"),
        }
    } else {
        canonical.clone()
    };
    let after_quotes = replace_quoted_literals(&after_locator, policy);
    if has_non_ascii_alpha(&after_quotes)
        || after_quotes.split_whitespace().count() > FREE_TEXT_MAX_WORDS
        || (policy.reject_instructions && has_instruction_reject(&after_quotes))
    {
        return format!("<text omitted>{cr}");
    }
    let masked = mask_record_secrets(&after_quotes);
    if policy.reject_locators && contains_any_locator(&masked) {
        return format!("<text omitted>{cr}");
    }
    // Preserve leading indentation of benign code lines when nothing changed.
    if masked == canonical && body_no_cr.trim_start() == canonical {
        return body.to_owned();
    }
    let indent_len = body_no_cr.len() - body_no_cr.trim_start_matches([' ', '\t']).len();
    format!("{}{masked}{cr}", &body_no_cr[..indent_len])
}
