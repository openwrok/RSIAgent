//! Workspace checkpoints around one agent turn (plan2:D-37).
//!
//! `capture-pre` and `capture-post` store the worktree as a Git tree under
//! `refs/rsia/checkpoints/<run_id>/<step_key>/<turn>/{pre,post}`; `diff-verify`
//! emits the patch between two such trees and checks that it replays. The
//! worktree, the real index, HEAD and existing refs are never written: all
//! staging happens in a temporary index inside the Git directory.
//!
//! Nothing a repository configures is run: the tree being captured may have
//! been written by the program that is being contained. Files are staged under
//! a Git directory made here, so the repository's configuration is not read for
//! it, into an empty index, so nothing of the real index stands for a file. The
//! tree holds the bytes on disk apart from the line-ending, encoding and ident
//! conversions the worktree's `.gitattributes` asks for. Every process able to
//! write the worktree or its Git directory should have ended before a capture.
//!
//! `rollback` puts the worktree back to the `pre` tree of a turn.
//!
//! Exit codes: 0 done; 2 arguments or path; 10 not a worktree; 11 the ref
//! exists; 12 no `pre` ref; 13 the patch does not replay; 14 an object is
//! missing; 20 the state is not the one `rollback` was told to undo; 21 the real
//! index changed during a capture, or a rollback did not verify; 1 anything else.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

mod rollback;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const MAX_PATCH_BYTES: usize = 1_048_576;

/// Inherited variables that would point Git somewhere other than `--worktree`,
/// add configuration behind the settings below, or name a program to run.
const REMOVED: [&str; 9] = [
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE",
    "GIT_CONFIG_PARAMETERS",
    "GIT_EXTERNAL_DIFF",
];

/// No object is fetched, over no transport: a fetch runs what the repository's
/// remote, SSH and credential settings say.
const FIXED: [(&str, &str); 4] = [
    ("GIT_NO_LAZY_FETCH", "1"),
    ("GIT_ALLOW_PROTOCOL", "none"),
    ("GIT_TERMINAL_PROMPT", "0"),
    ("GIT_PAGER", "cat"),
];

/// Settings that keep Git from running hooks, monitors or helpers, or from
/// being reshaped by the user's configuration.
const SETTINGS: [(&str, &str); 13] = [
    ("core.hooksPath", "/dev/null"),
    ("core.fsmonitor", "false"),
    ("core.pager", "cat"),
    ("core.untrackedCache", "false"),
    ("core.splitIndex", "false"),
    ("core.ignoreStat", "false"),
    ("core.quotePath", "true"),
    ("diff.suppressBlankEmpty", "false"),
    ("apply.ignoreWhitespace", "no"),
    ("advice.addEmbeddedRepo", "false"),
    ("gc.auto", "0"),
    ("maintenance.auto", "false"),
    ("submodule.recurse", "false"),
];

/// Empties the commands named in the repositories' own configuration. They are
/// passed like [`SETTINGS`], in the environment, which Git's child processes
/// inherit and which needs no quoting of the names.
static EMPTIED: OnceLock<Vec<(OsString, &'static str)>> = OnceLock::new();

/// What goes to standard output, with the exit code.
pub struct Report {
    pub json: Value,
    pub code: u8,
}

/// An exit without output; the message goes to standard error.
pub struct Failure {
    pub code: u8,
    pub message: String,
}

fn fail(code: u8, message: impl Into<String>) -> Failure {
    Failure {
        code,
        message: message.into(),
    }
}

fn io(error: std::io::Error) -> Failure {
    fail(1, error.to_string())
}

fn hex(digest: Sha256) -> String {
    digest
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn sha256(bytes: &[u8]) -> String {
    hex(Sha256::new_with_prefix(bytes))
}

struct Git {
    dir: PathBuf,
    index: Option<PathBuf>,
    isolated: Option<Isolated>,
}

/// A Git directory written here, in place of the repository's: its own
/// configuration and nothing else, over the repository's objects.
#[derive(Clone)]
struct Isolated {
    git_dir: PathBuf,
    objects: PathBuf,
    /// Objects that may be read but not added to.
    alternate: Option<PathBuf>,
    excludes: Option<OsString>,
}

impl Git {
    fn at(dir: &Path) -> Git {
        Git {
            dir: dir.to_path_buf(),
            index: None,
            isolated: None,
        }
    }

    fn command<I: IntoIterator<Item = S>, S: AsRef<OsStr>>(&self, args: I) -> Command {
        let mut command = Command::new("git");
        command.arg("-C").arg(&self.dir);
        command.args(["--no-optional-locks", "--no-replace-objects"]);
        command.args(args);
        for name in REMOVED {
            command.env_remove(name);
        }
        command.envs(FIXED);
        // Appended to what the caller passes this way, so that these come last.
        let mut number = std::env::var("GIT_CONFIG_COUNT")
            .ok()
            .and_then(|n| n.parse::<usize>().ok())
            .unwrap_or(0);
        let mut own: Vec<(&OsStr, &OsStr)> = Vec::new();
        if let Some(isolated) = &self.isolated {
            number = 0;
            command.env("GIT_DIR", &isolated.git_dir);
            command.env("GIT_WORK_TREE", &self.dir);
            command.env("GIT_OBJECT_DIRECTORY", &isolated.objects);
            if let Some(alternate) = &isolated.alternate {
                command.env("GIT_ALTERNATE_OBJECT_DIRECTORIES", alternate);
            }
            command.env("GIT_CONFIG_NOSYSTEM", "1");
            command.env("GIT_CONFIG_GLOBAL", "/dev/null");
            own.push((OsStr::new("core.attributesFile"), OsStr::new("/dev/null")));
            if let Some(excludes) = &isolated.excludes {
                own.push((OsStr::new("core.excludesFile"), excludes));
            }
        }
        let settings = SETTINGS
            .iter()
            .map(|(key, value)| (OsStr::new(key), OsStr::new(value)));
        let emptied = EMPTIED.get().into_iter().flatten();
        let emptied = emptied.map(|(k, v)| (k.as_os_str(), OsStr::new(v)));
        for (key, value) in settings.chain(emptied).chain(own) {
            command.env(format!("GIT_CONFIG_KEY_{number}"), key);
            command.env(format!("GIT_CONFIG_VALUE_{number}"), value);
            number += 1;
        }
        command.env("GIT_CONFIG_COUNT", number.to_string());
        if let Some(index) = &self.index {
            command.env("GIT_INDEX_FILE", index);
        }
        command.stdin(Stdio::null());
        command
    }

    fn output(&self, args: &[&str]) -> Result<Output, Failure> {
        self.command(args).output().map_err(io)
    }

    /// Standard output of a command that has to succeed.
    fn bytes(&self, args: &[&str]) -> Result<Vec<u8>, Failure> {
        let output = self.output(args)?;
        if !output.status.success() {
            return Err(fail(
                1,
                format!(
                    "git {}: {}",
                    args.join(" "),
                    String::from_utf8_lossy(&output.stderr).trim()
                ),
            ));
        }
        Ok(output.stdout)
    }

    fn line(&self, args: &[&str]) -> Result<Vec<u8>, Failure> {
        let mut out = self.bytes(args)?;
        if out.last() == Some(&b'\n') {
            out.pop();
        }
        Ok(out)
    }

    fn text(&self, args: &[&str]) -> Result<String, Failure> {
        String::from_utf8(self.line(args)?).map_err(|_| fail(1, "git answered in non-UTF-8"))
    }

    /// The first line of a command that may answer "no" by failing.
    fn ask(&self, args: &[&str]) -> Result<Option<String>, Failure> {
        let output = self.output(args)?;
        Ok(output
            .status
            .success()
            .then(|| String::from_utf8_lossy(&output.stdout).trim().to_string()))
    }

    fn feed(&self, args: &[&str], input: &[u8]) -> Result<bool, Failure> {
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(io)?;
        // A child that stops reading early reports through its exit status.
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(input);
        }
        Ok(child.wait().map_err(io)?.success())
    }

    /// Standard output up to `limit` bytes; `None` when there is more.
    fn capped(&self, args: &[&str], limit: usize) -> Result<Option<Vec<u8>>, Failure> {
        let mut child = self
            .command(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(io)?;
        let mut out = Vec::new();
        if let Some(stdout) = child.stdout.take() {
            stdout
                .take(limit as u64 + 1)
                .read_to_end(&mut out)
                .map_err(io)?;
        }
        if out.len() > limit {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(None);
        }
        if !child.wait().map_err(io)?.success() {
            return Err(fail(14, "git could not read every object of the two trees"));
        }
        Ok(Some(out))
    }
}

/// A directory for a temporary index, inside the Git directory so that
/// `git add` cannot pick it up.
struct Scratch(PathBuf);

impl Scratch {
    fn new(git_dir: &Path) -> Result<Scratch, Failure> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = git_dir.join(format!("rsia-checkpoint-{}-{nanos}", std::process::id()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(io)?;
        Ok(Scratch(path))
    }

    /// Left for the enclosing scratch directory to remove.
    fn keep(mut self) -> PathBuf {
        std::mem::take(&mut self.0)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Worktree {
    git: Git,
    top: PathBuf,
    git_dir: PathBuf,
    filters_disabled: usize,
}

fn open_worktree(dir: &OsStr) -> Result<Worktree, Failure> {
    let dir = Path::new(dir);
    if !dir.is_dir() {
        return Err(fail(2, "--worktree is not a directory"));
    }
    let probe = Git::at(dir);
    if probe
        .ask(&["rev-parse", "--is-inside-work-tree"])?
        .as_deref()
        != Some("true")
    {
        return Err(fail(10, "--worktree is not a Git worktree"));
    }
    let path = |args: &[&str]| -> Result<PathBuf, Failure> {
        Ok(PathBuf::from(OsString::from_vec(probe.line(args)?)))
    };
    let top = path(&["rev-parse", "--show-toplevel"])?;
    let git_dir = path(&["rev-parse", "--absolute-git-dir"])?;
    let filters_disabled = empty_repository_commands(&top)?;
    Ok(Worktree {
        filters_disabled,
        git: Git::at(&top),
        top,
        git_dir,
    })
}

/// Reads the configuration of the worktree and of every repository inside it,
/// which runs nothing, and empties each filter and configured hook it names, for
/// the commands that run under the repository's own Git directory. Returns the
/// number of filters; anything unreadable stops the run.
fn empty_repository_commands(top: &Path) -> Result<usize, Failure> {
    let mut filters = BTreeSet::new();
    let mut hooks = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut waiting = vec![top.to_path_buf()];
    while let Some(dir) = waiting.pop() {
        if !seen.insert(fs::canonicalize(&dir).map_err(io)?) {
            continue;
        }
        let git = Git::at(&dir);
        for key in records(&git.bytes(&["config", "--list", "--name-only", "-z"])?) {
            let Some(last) = key.iter().rposition(|b| *b == b'.') else {
                continue;
            };
            let variable = &key[last + 1..];
            if let Some(name) = key[..last].strip_prefix(b"filter.") {
                if [&b"clean"[..], b"smudge", b"process"].contains(&variable) {
                    filters.insert(name.to_vec());
                }
            } else if let Some(name) = key[..last].strip_prefix(b"hook.") {
                hooks.insert(name.to_vec());
            }
        }
        let tracked = git.bytes(&["ls-files", "--stage", "-z"])?;
        let tracked = records(&tracked)
            .filter(|r| r.starts_with(b"160000 "))
            .filter_map(|r| r.splitn(2, |b| *b == b'\t').nth(1));
        let others = git.bytes(&["ls-files", "-z", "--others", "--exclude-standard"])?;
        for path in tracked.chain(records(&others).filter(|p| p.ends_with(b"/"))) {
            let inner = dir.join(OsStr::from_bytes(path));
            let real = fs::symlink_metadata(&inner).is_ok_and(|m| m.is_dir());
            if real && inner.join(".git").exists() {
                waiting.push(inner);
            }
        }
    }
    let key = |section: &str, name: &[u8], variable: &str| {
        let mut key = section.as_bytes().to_vec();
        key.extend_from_slice(name);
        key.extend_from_slice(variable.as_bytes());
        OsString::from_vec(key)
    };
    let mut emptied = Vec::new();
    for name in &filters {
        for variable in [".clean", ".smudge", ".process"] {
            emptied.push((key("filter.", name, variable), ""));
        }
        emptied.push((key("filter.", name, ".required"), "false"));
    }
    for name in &hooks {
        emptied.push((key("hook.", name, ".enabled"), "false"));
        emptied.push((key("hook.", name, ".event"), ""));
    }
    // One worktree per process.
    let _ = EMPTIED.set(emptied);
    Ok(filters.len())
}

/// `--name value` pairs, each given once.
struct Options(Vec<(String, OsString)>);

impl Options {
    fn parse(args: &[OsString], known: &[&str]) -> Result<Options, Failure> {
        let mut found: Vec<(String, OsString)> = Vec::new();
        for pair in args.chunks(2) {
            let name = pair[0].to_str().unwrap_or_default();
            if pair.len() != 2 || !known.contains(&name) || found.iter().any(|(n, _)| n == name) {
                return Err(fail(2, format!("unexpected argument {:?}", pair[0])));
            }
            found.push((name.to_string(), pair[1].clone()));
        }
        Ok(Options(found))
    }

    fn raw(&self, name: &str) -> Result<&OsStr, Failure> {
        self.0
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_os_str())
            .ok_or_else(|| fail(2, format!("{name} is required")))
    }

    fn text(&self, name: &str) -> Result<&str, Failure> {
        self.raw(name)?
            .to_str()
            .ok_or_else(|| fail(2, format!("{name} is not UTF-8")))
    }

    fn number(&self, name: &str, lowest: u64, highest: u64) -> Result<u64, Failure> {
        let text = self.text(name)?;
        text.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| text.parse().ok())
            .flatten()
            .filter(|n| (lowest..=highest).contains(n))
            .ok_or_else(|| fail(2, format!("{name} must be {lowest} to {highest}")))
    }

    /// `--run-id` and `--step-key`: an identifier that is also a ref component.
    fn component(&self, name: &str) -> Result<&str, Failure> {
        let value = self.text(name)?;
        let allowed = (1..=128).contains(&value.len())
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            && !value.contains("..")
            && !value.starts_with('.')
            && !value.ends_with('.')
            && !value.ends_with(".lock");
        if allowed {
            Ok(value)
        } else {
            Err(fail(2, format!("{name} is not allowed")))
        }
    }

    fn object_id(&self, name: &str) -> Result<&str, Failure> {
        let value = self.text(name)?;
        let full = matches!(value.len(), 40 | 64)
            && value.bytes().all(|b| b"0123456789abcdef".contains(&b));
        if full {
            Ok(value)
        } else {
            Err(fail(2, format!("{name} must be a full object id")))
        }
    }
}

/// Runs one subcommand.
pub fn run(args: Vec<OsString>) -> Result<Report, Failure> {
    let (command, rest) = args
        .split_first()
        .ok_or_else(|| fail(2, "a subcommand is required"))?;
    let capture_names = ["--worktree", "--run-id", "--step-key", "--turn"];
    match command.to_str() {
        Some("capture-pre") => capture(&Options::parse(rest, &capture_names)?, "pre"),
        Some("capture-post") => capture(&Options::parse(rest, &capture_names)?, "post"),
        Some("diff-verify") => diff_verify(&Options::parse(
            rest,
            &[
                "--worktree",
                "--pre-tree",
                "--post-tree",
                "--max-bytes",
                "--redact-rules",
            ],
        )?),
        Some("rollback") => rollback::rollback(&Options::parse(
            rest,
            &[
                "--worktree",
                "--pre-ref",
                "--expected-post-ref",
                "--expected-index-sha256",
                "--expected-head",
                "--expected-branch",
                "--expected-worktree-state-sha256",
            ],
        )?),
        _ => Err(fail(2, "unknown subcommand")),
    }
}

fn capture(options: &Options, phase: &str) -> Result<Report, Failure> {
    let run_id = options.component("--run-id")?;
    let step_key = options.component("--step-key")?;
    let turn = options.number("--turn", 0, 65_535)?;
    let worktree = open_worktree(options.raw("--worktree")?)?;
    let git = &worktree.git;

    let base = format!("refs/rsia/checkpoints/{run_id}/{step_key}/{turn}");
    let name = format!("{base}/{phase}");
    if !git.output(&["check-ref-format", &name])?.status.success() {
        return Err(fail(2, format!("Git refuses the ref name {name}")));
    }
    let exists = |name: &str| -> Result<bool, Failure> {
        Ok(git.ask(&["rev-parse", "-q", "--verify", name])?.is_some())
    };
    if exists(&name)? {
        return Err(fail(11, format!("{name} already exists")));
    }
    if phase == "post" && !exists(&format!("{base}/pre"))? {
        return Err(fail(12, format!("{base}/pre does not exist")));
    }

    let snapshot = snapshot(&worktree)?;
    let tree = &snapshot.tree;
    // An empty old value: create only, never overwrite.
    if !git
        .output(&["update-ref", &name, tree, ""])?
        .status
        .success()
    {
        return Err(if exists(&name)? {
            fail(11, format!("{name} already exists"))
        } else {
            fail(1, format!("cannot write {name}"))
        });
    }

    Ok(Report {
        json: json!({
            "schema": "rsia.checkpoint.v1",
            "ref": name,
            "tree_sha": tree,
            "head_sha": snapshot.head,
            "branch_ref": snapshot.branch,
            "real_index_sha256": snapshot.index_sha256,
            "staged_state_sha256": snapshot.staged_sha256,
            "worktree_state_sha256": snapshot.state_sha256,
            "gap_reasons": snapshot.gaps,
        }),
        code: 0,
    })
}

/// The worktree as it is now, read without writing anything the user has.
struct Snapshot {
    head: Option<String>,
    branch: String,
    index_sha256: String,
    staged_sha256: String,
    state_sha256: String,
    tree: String,
    gaps: Vec<String>,
    /// A copy of the real index with the whole worktree staged.
    temporary: Git,
    _scratch: Scratch,
}

fn snapshot(worktree: &Worktree) -> Result<Snapshot, Failure> {
    let git = &worktree.git;
    let index = worktree.top.join(OsString::from_vec(git.line(&[
        "rev-parse",
        "--git-path",
        "index",
    ])?));
    let read_index = || match fs::read(&index) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(io(error)),
    };
    let original = read_index()?;
    let index_sha256 = sha256(original.as_deref().unwrap_or_default());

    let head = git.ask(&["rev-parse", "-q", "--verify", "HEAD"])?;
    let branch = git
        .ask(&["symbolic-ref", "-q", "HEAD"])?
        .unwrap_or_else(|| "DETACHED".to_string());
    let stage = git.bytes(&["ls-files", "--stage", "-z"])?;
    let staged = sha256(&stage);
    let submodules: Vec<&[u8]> = records(&stage)
        .filter(|r| r.starts_with(b"160000 "))
        .filter_map(|r| r.splitn(2, |b| *b == b'\t').nth(1))
        .collect();
    let ignored = records(&git.bytes(&[
        "ls-files",
        "-z",
        "--others",
        "--ignored",
        "--exclude-standard",
    ])?)
    .count();

    let skipped = records(&git.bytes(&["ls-files", "-v", "-z"])?)
        .filter(|r| r[0].eq_ignore_ascii_case(&b'S'))
        .count();

    let scratch = Scratch::new(&worktree.git_dir)?;
    let (temporary, empty_nested) = stage_worktree(&worktree.top, &scratch.0, false)?;
    let tree = temporary.text(&["write-tree"])?;
    let (state, dirty_submodules, nested) =
        worktree_state(&temporary, &worktree.top, &submodules, &scratch.0)?;

    let converted = converted_files(&temporary, &worktree.top)?;

    let now = read_index()?;
    if sha256(now.as_deref().unwrap_or_default()) != index_sha256 {
        return Err(fail(21, "the real index changed during the capture"));
    }
    let gaps: Vec<String> = [
        ("ignored_files", ignored),
        ("submodule_dirty", dirty_submodules),
        ("nested_repositories", nested),
        ("empty_nested_repositories", empty_nested),
        ("skip_worktree_files", skipped),
        ("filters_disabled", worktree.filters_disabled),
        ("content_converted", converted),
    ]
    .iter()
    .filter(|(_, count)| *count > 0)
    .map(|(kind, count)| format!("{kind}:{count}"))
    .collect();
    Ok(Snapshot {
        head,
        branch,
        index_sha256,
        staged_sha256: staged,
        state_sha256: state,
        tree,
        gaps,
        temporary,
        _scratch: scratch,
    })
}

/// The number of files whose stored blob is not the bytes on disk: line-ending,
/// encoding or ident conversion.
fn converted_files(git: &Git, top: &Path) -> Result<usize, Failure> {
    let listing = git.bytes(&["ls-files", "--stage", "-z"])?;
    let mut files = Vec::new();
    for record in records(&listing) {
        let Some(tab) = record.iter().position(|b| *b == b'\t') else {
            continue;
        };
        let path = OsStr::from_bytes(&record[tab + 1..]);
        let regular = record.starts_with(b"100")
            && fs::symlink_metadata(top.join(path)).is_ok_and(|m| m.is_file());
        if regular {
            let object = record[..tab].split(|b| *b == b' ').nth(1);
            files.push((path.to_os_string(), object.unwrap_or_default().to_vec()));
        }
    }
    let mut converted = 0;
    for batch in files.chunks(100) {
        let mut args: Vec<&OsStr> = ["hash-object", "--no-filters", "--"]
            .iter()
            .map(OsStr::new)
            .collect();
        args.extend(batch.iter().map(|(path, _)| path.as_os_str()));
        let output = git.command(args).output().map_err(io)?;
        if !output.status.success() {
            return Err(fail(1, "git hash-object failed"));
        }
        converted += output
            .stdout
            .split(|b| *b == b'\n')
            .zip(batch)
            .filter(|(raw, (_, stored))| *raw != stored.as_slice())
            .count();
    }
    Ok(converted)
}

/// The entries of NUL-terminated output.
fn records(out: &[u8]) -> impl Iterator<Item = &[u8]> {
    out.split(|b| *b == 0).filter(|r| !r.is_empty())
}

/// An empty index under a Git directory of its own, with every file of the
/// worktree at `top` staged in it from disk; also the number of nested
/// repositories left out. With `apart`, new objects stay under `scratch`.
fn stage_worktree(top: &Path, scratch: &Path, apart: bool) -> Result<(Git, usize), Failure> {
    let real = Git::at(top);
    let path = |name: &str| -> Result<PathBuf, Failure> {
        let found = real.line(&["rev-parse", "--git-path", name])?;
        Ok(top.join(OsString::from_vec(found)))
    };
    // Read, never run.
    let value = |kind: &str, key: &str| -> Result<Option<OsString>, Failure> {
        let output = real.output(&["config", kind, "-z", "--get", key])?;
        let found = output.status.success().then_some(output.stdout);
        Ok(found.map(|mut v| {
            v.pop();
            OsString::from_vec(v)
        }))
    };

    let own = Scratch::new(scratch)?.keep();
    let git_dir = own.join("git");
    for dir in ["refs", "info", "objects"] {
        fs::create_dir_all(git_dir.join(dir)).map_err(io)?;
    }
    fs::write(git_dir.join("HEAD"), "ref: refs/heads/none\n").map_err(io)?;
    let format = real.text(&["rev-parse", "--show-object-format"])?;
    let mut config = String::from("[core]\n\trepositoryformatversion = ");
    config.push_str(if format == "sha1" { "0\n" } else { "1\n" });
    for key in ["filemode", "symlinks", "ignorecase", "precomposeunicode"] {
        if let Some(value) = value("--type=bool", &format!("core.{key}"))? {
            config.push_str(&format!("\t{key} = {}\n", value.to_string_lossy()));
        }
    }
    if format != "sha1" {
        config.push_str(&format!("[extensions]\n\tobjectformat = {format}\n"));
    }
    fs::write(git_dir.join("config"), config).map_err(io)?;
    match fs::read(path("info/exclude")?) {
        Ok(rules) => fs::write(git_dir.join("info/exclude"), rules).map_err(io)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(io(error)),
    }

    let objects = path("objects")?;
    let mut git = Git::at(top);
    git.index = Some(own.join("index"));
    git.isolated = Some(Isolated {
        objects: if apart {
            git_dir.join("objects")
        } else {
            objects.clone()
        },
        alternate: apart.then_some(objects),
        excludes: value("--type=path", "core.excludesFile")?,
        git_dir,
    });

    // What the real index tracks is staged even where a rule ignores it.
    let listing = real.bytes(&["ls-files", "--stage", "-z"])?;
    let mut tracked = Vec::new();
    let mut gitlinks = Vec::new();
    for record in records(&listing) {
        let mut parts = record.splitn(2, |b| *b == b'\t');
        let (head, path) = (parts.next(), parts.next().unwrap_or_default());
        let head = head.unwrap_or_default();
        if head.starts_with(b"160000 ") {
            gitlinks.push((head.split(|b| *b == b' ').nth(1), path));
        } else if is_file_in(top, path) {
            tracked.extend_from_slice(b":(literal)");
            tracked.extend_from_slice(path);
            tracked.push(0);
        }
    }
    let add = |how: &str, pathspecs: &[u8]| -> Result<(), Failure> {
        let args = ["add", how, "--pathspec-from-file=-", "--pathspec-file-nul"];
        if git.feed(&args, pathspecs)? {
            Ok(())
        } else {
            Err(fail(1, "git add failed on the temporary index"))
        }
    };
    if !tracked.is_empty() {
        add("-f", &tracked)?;
    }
    let (everything, left_out) = everything_but_empty_repositories(&git, top)?;
    add("-A", &everything)?;

    // A submodule that is not checked out keeps the commit it is recorded at.
    for (object, path) in gitlinks {
        let inside = [path, b"/"].concat();
        let staged = git.bytes(&["ls-files", "-z"])?;
        let replaced = records(&staged).any(|p| p == path || p.starts_with(&inside));
        let dir = top.join(OsStr::from_bytes(path));
        if replaced || !fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
            continue;
        }
        let mut entry = b"160000 ".to_vec();
        entry.extend_from_slice(object.unwrap_or_default());
        entry.push(b'\t');
        entry.extend_from_slice(path);
        entry.push(0);
        if !git.feed(&["update-index", "-z", "--index-info"], &entry)? {
            return Err(fail(1, "cannot record a submodule in the temporary index"));
        }
    }
    Ok((git, left_out))
}

/// Whether `path` is a file or link reached through real directories only.
fn is_file_in(top: &Path, path: &[u8]) -> bool {
    let path = Path::new(OsStr::from_bytes(path));
    let mut dirs = path.ancestors().skip(1);
    dirs.all(|d| fs::symlink_metadata(top.join(d)).is_ok_and(|m| m.is_dir()))
        && fs::symlink_metadata(top.join(path)).is_ok_and(|m| !m.is_dir())
}

/// Whether the worktree of a submodule differs from the commit it is at, going
/// by what is on disk, its own submodules included.
fn is_dirty(top: &Path, scratch: &Path) -> Result<bool, Failure> {
    let real = Git::at(top);
    let (git, left_out) = stage_worktree(top, scratch, true)?;
    let commit = real.ask(&["rev-parse", "-q", "--verify", "HEAD^{tree}"])?;
    if left_out > 0 || commit != Some(git.text(&["write-tree"])?) {
        return Ok(true);
    }
    let listing = git.bytes(&["ls-files", "--stage", "-z"])?;
    for record in records(&listing).filter(|r| r.starts_with(b"160000 ")) {
        let path = record.splitn(2, |b| *b == b'\t').nth(1).unwrap_or_default();
        let inner = top.join(OsStr::from_bytes(path));
        if inner.join(".git").exists() && is_dirty(&inner, scratch)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The pathspecs of `git add -A` without the nested repositories that have no
/// commit, which Git cannot record; also returns how many those are.
fn everything_but_empty_repositories(git: &Git, top: &Path) -> Result<(Vec<u8>, usize), Failure> {
    let others = git.bytes(&["ls-files", "-z", "--others", "--exclude-standard"])?;
    let mut pathspecs = b".\0".to_vec();
    let mut left_out = 0;
    for path in records(&others).filter(|p| p.ends_with(b"/")) {
        let nested = Git::at(&top.join(OsStr::from_bytes(path)));
        if nested
            .ask(&["rev-parse", "-q", "--verify", "HEAD"])?
            .is_none()
        {
            pathspecs.extend_from_slice(b":(exclude,literal)");
            pathspecs.extend_from_slice(path);
            pathspecs.push(0);
            left_out += 1;
        }
    }
    Ok((pathspecs, left_out))
}

/// The digest of every tracked and untracked, not ignored, file: path, mode and
/// content, in path byte order. Also counts the dirty submodules and the nested
/// repositories that are not submodules in the real index.
fn worktree_state(
    git: &Git,
    top: &Path,
    submodules: &[&[u8]],
    scratch: &Path,
) -> Result<(String, usize, usize), Failure> {
    let listing = git.bytes(&["ls-files", "--stage", "-z"])?;
    let mut digest = Sha256::new();
    let mut dirty = 0;
    let mut nested = 0;
    for record in records(&listing) {
        let tab = record
            .iter()
            .position(|b| *b == b'\t')
            .ok_or_else(|| fail(1, "unreadable index listing"))?;
        let mut head = record[..tab].split(|b| *b == b' ');
        let mode = head.next().unwrap_or_default();
        let object = head.next().unwrap_or_default();
        let path = &record[tab + 1..];
        let file = top.join(OsStr::from_bytes(path));
        let content = match mode {
            b"160000" => {
                let mut content = object.to_vec();
                let registered = submodules.contains(&path);
                nested += usize::from(!registered);
                // Without its own .git, Git would answer for the outer repository.
                if file.join(".git").exists() {
                    let inner = Git::at(&file);
                    if let Some(head) = inner.ask(&["rev-parse", "-q", "--verify", "HEAD"])? {
                        content = head.into_bytes();
                    }
                    if registered && is_dirty(&file, scratch)? {
                        content.extend_from_slice(b"+dirty");
                        dirty += 1;
                    }
                }
                content
            }
            b"120000" => match fs::read_link(&file) {
                Ok(target) => sha256(target.as_os_str().as_bytes()).into_bytes(),
                // core.symlinks=false keeps links as plain files.
                Err(_) => file_sha256(&file, object)?,
            },
            _ => file_sha256(&file, object)?,
        };
        for part in [path, mode, content.as_slice()] {
            digest.update(part);
            digest.update([0]);
        }
    }
    Ok((hex(digest), dirty, nested))
}

/// The digest of a regular file's bytes. A skip-worktree entry has no file and
/// keeps its object id.
fn file_sha256(path: &Path, object: &[u8]) -> Result<Vec<u8>, Failure> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => {
            let mut digest = Sha256::new();
            let mut file = fs::File::open(path).map_err(io)?;
            let mut buffer = vec![0; 64 * 1024];
            loop {
                let read = file.read(&mut buffer).map_err(io)?;
                if read == 0 {
                    return Ok(hex(digest).into_bytes());
                }
                digest.update(&buffer[..read]);
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(object.to_vec()),
        Err(error) => Err(io(error)),
        Ok(_) => Err(fail(1, format!("{} changed its type", path.display()))),
    }
}

fn diff_verify(options: &Options) -> Result<Report, Failure> {
    // No rule format is defined; emitting an unredacted patch would be worse.
    if options.raw("--redact-rules").is_ok() {
        return Err(fail(2, "--redact-rules is not supported"));
    }
    let pre = options.object_id("--pre-tree")?;
    let post = options.object_id("--post-tree")?;
    let max = options.number("--max-bytes", 1, MAX_PATCH_BYTES as u64)? as usize;
    let worktree = open_worktree(options.raw("--worktree")?)?;
    let git = &worktree.git;
    for tree in [pre, post] {
        if git.ask(&["cat-file", "-t", tree])?.as_deref() != Some("tree") {
            return Err(fail(14, format!("there is no tree {tree}")));
        }
    }
    let numstat = git.output(&[
        "diff-tree",
        "-r",
        "-z",
        "--numstat",
        "--no-renames",
        "--no-ext-diff",
        "--no-textconv",
        pre,
        post,
    ])?;
    if !numstat.status.success() {
        return Err(fail(14, "git could not read every object of the two trees"));
    }
    let binary = records(&numstat.stdout).any(|r| r.starts_with(b"-\t-\t"));
    let patch = git.capped(
        &[
            "diff-tree",
            "-r",
            "-p",
            "--binary",
            "--full-index",
            "--no-renames",
            "--no-ext-diff",
            "--no-textconv",
            "--no-color",
            "--src-prefix=a/",
            "--dst-prefix=b/",
            "--submodule=short",
            "--ignore-submodules=none",
            pre,
            post,
        ],
        max,
    )?;
    let report = |patch: Option<&str>, gap: Option<&str>, code: u8| Report {
        json: json!({
            "schema": "rsia.diff_verify.v1",
            "before_tree_sha": pre,
            "after_tree_sha": post,
            "unified_patch": patch.unwrap_or_default(),
            "patch_sha256": patch.map(|p| sha256(p.as_bytes())),
            "binary_present": binary,
            "exact_replayable": gap.is_none(),
            "gap_reasons": gap.into_iter().collect::<Vec<_>>(),
        }),
        code,
    };
    let Some(patch) = patch else {
        return Ok(report(None, Some("patch_too_large"), 0));
    };
    let Ok(patch) = String::from_utf8(patch) else {
        return Ok(report(None, Some("patch_not_utf8"), 0));
    };

    let scratch = Scratch::new(&worktree.git_dir)?;
    let mut replay = Git::at(&worktree.top);
    replay.index = Some(scratch.0.join("index"));
    replay.bytes(&["read-tree", pre])?;
    let applied = patch.is_empty()
        || replay.feed(
            &["apply", "--cached", "--whitespace=nowarn", "-"],
            patch.as_bytes(),
        )?;
    if applied && replay.text(&["write-tree"])? == post {
        Ok(report(Some(&patch), None, 0))
    } else {
        Ok(report(Some(&patch), Some("replay_mismatch"), 13))
    }
}
