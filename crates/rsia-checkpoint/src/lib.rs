//! Workspace checkpoints around one agent turn (plan2:D-37).
//!
//! `capture-pre` and `capture-post` store the worktree as a Git tree under
//! `refs/rsia/checkpoints/<run_id>/<step_key>/<turn>/{pre,post}`; `diff-verify`
//! emits the patch between two such trees and checks that it replays. The
//! worktree, the real index, HEAD and existing refs are never written.
//!
//! The contained program can write the worktree and everything in `.git`, so
//! neither is believed, and neither holds anything of the tool's. Files are
//! staged under a Git directory made in the state directory, into an
//! empty index, with no attribute applied: the tree holds the bytes on disk and
//! nothing the repository configures runs. What the later steps go by (the
//! `pre` tree id, ignore rules, file system settings) is recorded by
//! `capture-pre` there too. The state directory is outside the repository; the
//! caller keeps it out of the contained program's reach. Every process able to
//! write the worktree should have ended before a capture. Git 2.41 or later is
//! required.
//!
//! `rollback` puts the worktree back to the `pre` tree of a turn.
//!
//! Exit codes: 0 done; 2 arguments or path; 10 not a worktree; 11 the ref or
//! record exists; 12 no `pre`; 13 the patch does not replay; 14 an object is
//! missing or is not what its id names; 20 `rollback` refuses and has changed
//! nothing; 21 the real index changed during a capture, or a rollback stopped
//! or did not verify; 1 anything else.

mod private;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;

mod rollback;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use private::{Record, Rules, Scratch, require_git, state_dir, temporary_root, verify_objects};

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
const FIXED: [(&str, &str); 5] = [
    ("GIT_NO_LAZY_FETCH", "1"),
    ("GIT_ALLOW_PROTOCOL", "none"),
    ("GIT_TERMINAL_PROMPT", "0"),
    ("GIT_PAGER", "cat"),
    ("GIT_ATTR_NOSYSTEM", "1"),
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

#[derive(Clone)]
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
    excludes: PathBuf,
    /// The tree attributes are read from: the empty one.
    attributes: &'static str,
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
        if let Some(isolated) = &self.isolated {
            command.arg(format!("--attr-source={}", isolated.attributes));
        }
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
            own.push((
                OsStr::new("core.excludesFile"),
                isolated.excludes.as_os_str(),
            ));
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

struct Worktree {
    git: Git,
    top: PathBuf,
    /// Directories the contained program writes.
    contained: Vec<PathBuf>,
    state: PathBuf,
    scratch_root: PathBuf,
    /// Held while anything under `scratch_root` is in use.
    _in_use: fs::File,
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
    let common = top.join(path(&["rev-parse", "--git-common-dir"])?);
    let contained = vec![top.clone(), git_dir, common];
    let state = state_dir(&top, &borrowed(&contained))?;
    let (scratch_root, in_use) = temporary_root(&state)?;
    let filters_disabled = empty_repository_commands(&top)?;
    Ok(Worktree {
        filters_disabled,
        git: Git::at(&top),
        top,
        contained,
        state,
        scratch_root,
        _in_use: in_use,
    })
}

fn borrowed(paths: &[PathBuf]) -> Vec<&Path> {
    paths.iter().map(PathBuf::as_path).collect()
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
    require_git()?;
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
    let recorded = Record::path(&worktree.state, &base);
    let before = match phase {
        "pre" => None,
        _ => Some(
            Record::load(&recorded)?
                .ok_or_else(|| fail(12, format!("there is no record of {base}/pre")))?,
        ),
    };
    let (rules, known, untracked) = match before {
        Some(record) => (record.rules, record.paths, record.untracked),
        None => (Rules::read(&worktree.top)?, Vec::new(), Vec::new()),
    };

    let snapshot = snapshot(&worktree, &rules, &known)?;
    let tree = &snapshot.tree;
    if phase == "post" {
        refuse_respelled(&snapshot.temporary, &worktree.top, &known, &untracked)?;
    }
    if phase == "pre" {
        let listed = |args: &[&str]| -> Result<Vec<Vec<u8>>, Failure> {
            let out = snapshot.temporary.bytes(args)?;
            Ok(records(&out).map(<[u8]>::to_vec).collect())
        };
        let record = Record {
            tree: tree.clone(),
            paths: listed(&["ls-files", "-z"])?,
            // Without the exclude rules: everything on disk the tree leaves out.
            untracked: listed(&["ls-files", "-z", "--others"])?,
            rules,
        };
        if !record.create(&recorded)? {
            return Err(fail(11, format!("{base}/pre is already recorded")));
        }
    }
    // An empty old value: create only, never overwrite.
    if !git
        .output(&["update-ref", &name, tree, ""])?
        .status
        .success()
    {
        if phase == "pre" {
            fs::remove_file(&recorded).map_err(io)?;
        }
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
    /// Submodules and nested repositories holding changes no tree records.
    unclean: usize,
    /// An index of the tool's own with the whole worktree staged.
    temporary: Git,
    _scratch: Scratch,
}

fn snapshot(worktree: &Worktree, rules: &Rules, known: &[Vec<u8>]) -> Result<Snapshot, Failure> {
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

    let skipped = records(&git.bytes(&["ls-files", "-v", "-z"])?)
        .filter(|r| r[0].eq_ignore_ascii_case(&b'S'))
        .count();

    let scratch = Scratch::new(&worktree.scratch_root)?;
    let (temporary, left_out) = stage_worktree(&worktree.top, &scratch.0, false, rules, known)?;
    let tree = temporary.text(&["write-tree"])?;
    let (state_digest, dirty_submodules, nested, dirty_nested) =
        worktree_state(&temporary, &worktree.top, &submodules, &scratch.0, rules)?;
    // What is in a repository without a commit is in no tree.
    let mut unclean = dirty_submodules + dirty_nested;
    for path in &left_out {
        let mut entries = fs::read_dir(worktree.top.join(OsStr::from_bytes(path))).map_err(io)?;
        unclean += usize::from(entries.any(|e| e.is_ok_and(|e| e.file_name() != ".git")));
    }
    let ignored = records(&temporary.bytes(&[
        "ls-files",
        "-z",
        "--others",
        "--ignored",
        "--exclude-standard",
    ])?)
    .count();

    if converted_files(&temporary, &worktree.top)? > 0 {
        return Err(fail(1, "git stored something else than the bytes on disk"));
    }

    let now = read_index()?;
    if sha256(now.as_deref().unwrap_or_default()) != index_sha256 {
        return Err(fail(21, "the real index changed during the capture"));
    }
    let gaps: Vec<String> = [
        ("ignored_files", ignored),
        ("submodule_dirty", dirty_submodules),
        ("nested_repositories", nested),
        ("empty_nested_repositories", left_out.len()),
        ("skip_worktree_files", skipped),
        ("filters_disabled", worktree.filters_disabled),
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
        state_sha256: state_digest,
        tree,
        gaps,
        unclean,
        temporary,
        _scratch: scratch,
    })
}

/// The number of files whose stored blob is not the bytes on disk. No attribute
/// is applied, so any is a fault.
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
/// repositories left out. `known` names paths to stage even where a rule
/// ignores them, besides those the real index tracks. With `apart`, new objects
/// stay under `scratch`.
fn stage_worktree(
    top: &Path,
    scratch: &Path,
    apart: bool,
    rules: &Rules,
    known: &[Vec<u8>],
) -> Result<(Git, Vec<Vec<u8>>), Failure> {
    let real = Git::at(top);
    let git = isolated(top, scratch, apart, rules)?;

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
        }
    }
    let listed = records(&listing).filter_map(|r| r.splitn(2, |b| *b == b'\t').nth(1));
    let paths: BTreeSet<&[u8]> = listed.chain(known.iter().map(Vec::as_slice)).collect();
    for path in paths {
        if is_file_in(top, path) {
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
    one_name_per_file(&git, top)?;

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

/// Git over `top` and its objects, but under a Git directory written here:
/// none of the repository's configuration, attributes or index is read.
fn isolated(top: &Path, scratch: &Path, apart: bool, rules: &Rules) -> Result<Git, Failure> {
    let found = Git::at(top).line(&["rev-parse", "--git-path", "objects"])?;
    let objects = top.join(OsString::from_vec(found));
    let own = Scratch::new(scratch)?.keep();
    let git_dir = own.join("git");
    for dir in ["refs", "info", "objects"] {
        fs::create_dir_all(git_dir.join(dir)).map_err(io)?;
    }
    fs::write(git_dir.join("HEAD"), "ref: refs/heads/none\n").map_err(io)?;
    fs::write(git_dir.join("config"), rules.config()).map_err(io)?;
    fs::write(git_dir.join("info/exclude"), &rules.exclude).map_err(io)?;
    let excludes = own.join("excludes");
    fs::write(&excludes, &rules.global).map_err(io)?;
    let mut git = Git::at(top);
    git.index = Some(own.join("index"));
    git.isolated = Some(Isolated {
        objects: if apart {
            git_dir.join("objects")
        } else {
            objects.clone()
        },
        alternate: apart.then_some(objects),
        excludes,
        attributes: rules.empty_tree(),
        git_dir,
    });
    Ok(git)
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
fn is_dirty(top: &Path, scratch: &Path, rules: &Rules) -> Result<bool, Failure> {
    let real = Git::at(top);
    // Its own `info/exclude` could hide what is in it.
    let rules = Rules {
        exclude: Vec::new(),
        ..rules.clone()
    };
    let head = real.output(&["ls-tree", "-r", "-z", "--name-only", "--full-tree", "HEAD"])?;
    let known: Vec<Vec<u8>> = records(&head.stdout).map(<[u8]>::to_vec).collect();
    let (git, left_out) = stage_worktree(top, scratch, true, &rules, &known)?;
    let commit = real.ask(&["rev-parse", "-q", "--verify", "HEAD^{tree}"])?;
    if !left_out.is_empty() || commit != Some(git.text(&["write-tree"])?) {
        return Ok(true);
    }
    let listing = git.bytes(&["ls-files", "--stage", "-z"])?;
    for record in records(&listing).filter(|r| r.starts_with(b"160000 ")) {
        let path = record.splitn(2, |b| *b == b'\t').nth(1).unwrap_or_default();
        let inner = top.join(OsStr::from_bytes(path));
        if inner.join(".git").exists() && is_dirty(&inner, scratch, &rules)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The pathspecs of `git add -A` without the nested repositories that have no
/// commit, which Git cannot record; also returns those.
fn everything_but_empty_repositories(
    git: &Git,
    top: &Path,
) -> Result<(Vec<u8>, Vec<Vec<u8>>), Failure> {
    let others = git.bytes(&["ls-files", "-z", "--others", "--exclude-standard"])?;
    let mut pathspecs = b".\0".to_vec();
    let mut left_out = Vec::new();
    if let Some(path) = records(&others).find(|p| p.split(|b| *b == b'/').any(reads_as_git)) {
        return Err(fail(
            1,
            format!(
                "{}: the name reads as .git, which Git refuses to record; remove or rename it",
                String::from_utf8_lossy(path)
            ),
        ));
    }
    for path in records(&others).filter(|p| p.ends_with(b"/")) {
        let nested = Git::at(&top.join(OsStr::from_bytes(path)));
        if nested
            .ask(&["rev-parse", "-q", "--verify", "HEAD"])?
            .is_none()
        {
            pathspecs.extend_from_slice(b":(exclude,literal)");
            pathspecs.extend_from_slice(path);
            pathspecs.push(0);
            left_out.push(path.to_vec());
        }
    }
    Ok((pathspecs, left_out))
}

/// Whether Git's checks of a path (`core.protectNTFS`) read a name as `.git`.
/// The directory itself is never listed.
fn reads_as_git(name: &[u8]) -> bool {
    let end = name.iter().rposition(|b| !matches!(b, b'.' | b' '));
    let name = &name[..end.map_or(0, |i| i + 1)];
    name.eq_ignore_ascii_case(b".git") || name.eq_ignore_ascii_case(b"git~1")
}

/// The names in directories of the worktree, as they are listed.
#[derive(Default)]
struct Listings(BTreeMap<PathBuf, BTreeSet<OsString>>);

impl Listings {
    fn of(&mut self, directory: &Path) -> Result<&BTreeSet<OsString>, Failure> {
        if !self.0.contains_key(directory) {
            let mut found = BTreeSet::new();
            match fs::read_dir(directory) {
                Ok(entries) => {
                    for entry in entries {
                        found.insert(entry.map_err(io)?.file_name());
                    }
                }
                Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {}
                Err(e) => return Err(io(e)),
            }
            self.0.insert(directory.to_path_buf(), found);
        }
        Ok(&self.0[directory])
    }

    /// The first part of `path` that its directory does not list as spelled,
    /// with that directory.
    fn unlisted<'a>(
        &mut self,
        top: &Path,
        path: &'a [u8],
    ) -> Result<Option<(PathBuf, &'a OsStr)>, Failure> {
        let mut directory = top.to_path_buf();
        for part in Path::new(OsStr::from_bytes(path)) {
            if !self.of(&directory)?.contains(part) {
                return Ok(Some((directory, part)));
            }
            directory.push(part);
        }
        Ok(None)
    }
}

/// A name as a file system that takes no notice of case may see it.
fn folded(name: &[u8]) -> String {
    String::from_utf8_lossy(name).to_lowercase()
}

/// A listed name that differs from `name` only in case.
fn other_spelling<'a>(listed: &'a BTreeSet<OsString>, name: &OsStr) -> Option<&'a OsString> {
    let fold = folded(name.as_bytes());
    listed
        .iter()
        .find(|n| *n != name && folded(n.as_bytes()) == fold)
}

fn one_file(meta: &fs::Metadata) -> (u64, u64) {
    (meta.dev(), meta.ino())
}

fn recorded_otherwise(path: &[u8]) -> Failure {
    fail(
        1,
        format!(
            "{}: recorded under another spelling than the one on disk, \
             which the file system takes for the same name",
            String::from_utf8_lossy(path)
        ),
    )
}

/// Fails when a staged path is not spelled as on disk, as happens where the
/// file system takes two spellings for one name: the file is staged twice, or
/// the directory lists a name that differs only in case. No tree can say which
/// of them is there.
fn one_name_per_file(git: &Git, top: &Path) -> Result<(), Failure> {
    let listing = git.bytes(&["ls-files", "-z"])?;
    let mut listings = Listings::default();
    let mut entries = Vec::new();
    for path in records(&listing) {
        let Ok(meta) = fs::symlink_metadata(top.join(OsStr::from_bytes(path))) else {
            continue;
        };
        let unlisted = listings.unlisted(top, path)?;
        if let Some((directory, part)) = &unlisted
            && other_spelling(listings.of(directory)?, part).is_some()
        {
            return Err(recorded_otherwise(path));
        }
        entries.push((path, one_file(&meta), unlisted.is_none()));
    }
    match second_spelling(&entries) {
        Some(path) => Err(recorded_otherwise(path)),
        None => Ok(()),
    }
}

/// Fails when a file the tree of `pre` left out is gone under its name and a
/// new path differs from it only in case, or is the same file: the turn would
/// seem to have made a file that was there before it, and undoing the turn
/// would delete it. `paths` and `untracked` are the names there at `pre`.
fn refuse_respelled(
    git: &Git,
    top: &Path,
    paths: &[Vec<u8>],
    untracked: &[Vec<u8>],
) -> Result<(), Failure> {
    let listing = git.bytes(&["ls-files", "-z"])?;
    let before: BTreeSet<&[u8]> = paths.iter().chain(untracked).map(Vec::as_slice).collect();
    let new: Vec<&[u8]> = records(&listing).filter(|p| !before.contains(p)).collect();
    match respelled(top, paths, untracked, &new)? {
        Some((new, old)) => Err(fail(
            1,
            format!(
                "{} may be {}, which was there before the turn and is in no tree",
                String::from_utf8_lossy(new),
                String::from_utf8_lossy(old)
            ),
        )),
        None => Ok(()),
    }
}

/// Two paths that seem to name one file: the new one, then the old.
type Pair<'a> = (&'a [u8], &'a [u8]);

/// The first of `new` that stands for a path left out of the `pre` tree, and
/// that path.
fn respelled<'a>(
    top: &Path,
    paths: &[Vec<u8>],
    untracked: &'a [Vec<u8>],
    new: &[&'a [u8]],
) -> Result<Option<Pair<'a>>, Failure> {
    if new.is_empty() {
        return Ok(None);
    }
    let in_tree: BTreeSet<&[u8]> = paths.iter().map(Vec::as_slice).collect();
    let mut listings = Listings::default();
    let (mut folds, mut files) = (BTreeMap::new(), BTreeMap::new());
    for old in untracked.iter().map(Vec::as_slice) {
        if in_tree.contains(old) || listings.unlisted(top, old)?.is_none() {
            continue;
        }
        folds.insert(folded(old), old);
        // Still reached by its old name: the file system takes it for another.
        if let Ok(meta) = fs::symlink_metadata(top.join(OsStr::from_bytes(old))) {
            files.insert(one_file(&meta), old);
        }
    }
    for path in new {
        let same = fs::symlink_metadata(top.join(OsStr::from_bytes(path)))
            .ok()
            .and_then(|meta| files.get(&one_file(&meta)));
        if let Some(old) = folds.get(&folded(path)).or(same) {
            return Ok(Some((path, old)));
        }
    }
    Ok(None)
}

/// The first unlisted path that names the same file as another one. Entries are
/// (path, device and inode, whether the directories list it as spelled): two
/// listed paths of one file are hard links.
fn second_spelling<'a>(entries: &[(&'a [u8], (u64, u64), bool)]) -> Option<&'a [u8]> {
    let mut count = BTreeMap::new();
    for (_, id, _) in entries {
        *count.entry(*id).or_insert(0) += 1;
    }
    entries
        .iter()
        .find(|(_, id, listed)| !listed && count[id] > 1)
        .map(|(path, ..)| *path)
}

/// The digest of every tracked and untracked, not ignored, file: path, mode and
/// content, in path byte order. Also counts the dirty submodules and the nested
/// repositories that are not submodules in the real index.
fn worktree_state(
    git: &Git,
    top: &Path,
    submodules: &[&[u8]],
    scratch: &Path,
    rules: &Rules,
) -> Result<(String, usize, usize, usize), Failure> {
    let listing = git.bytes(&["ls-files", "--stage", "-z"])?;
    let mut digest = Sha256::new();
    let mut dirty = 0;
    let mut nested = 0;
    let mut dirty_nested = 0;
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
                    if is_dirty(&file, scratch, rules)? {
                        content.extend_from_slice(b"+dirty");
                        dirty += usize::from(registered);
                        dirty_nested += usize::from(!registered);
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
    Ok((hex(digest), dirty, nested, dirty_nested))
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
    let scratch = Scratch::new(&worktree.scratch_root)?;
    let rules = Rules::read(&worktree.top)?;
    // Its index is never written: with the real one, `diff-tree` would read a
    // worktree file in place of an object the index says it matches.
    let git = isolated(&worktree.top, &scratch.0, false, &rules)?;
    for tree in [pre, post] {
        if git.ask(&["cat-file", "-t", tree])?.as_deref() != Some("tree") {
            return Err(fail(14, format!("there is no tree {tree}")));
        }
    }
    verify_objects(&git, &differing_objects(&git, pre, post)?, &scratch.0)?;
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

    let mut replay = isolated(&worktree.top, &scratch.0, false, &rules)?;
    replay.index = Some(scratch.0.join("replay-index"));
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

/// The trees and blobs a difference between two trees is made from.
fn differing_objects(
    git: &Git,
    pre: &str,
    post: &str,
) -> Result<BTreeSet<(&'static str, String)>, Failure> {
    let output = git.output(&[
        "diff-tree",
        "-r",
        "-t",
        "-z",
        "--raw",
        "--no-renames",
        "--full-index",
        "--ignore-submodules=none",
        pre,
        post,
    ])?;
    if !output.status.success() {
        return Err(fail(14, "git could not read every object of the two trees"));
    }
    let mut objects = BTreeSet::from([("tree", pre.to_string()), ("tree", post.to_string())]);
    let mut fields = records(&output.stdout);
    while let Some(meta) = fields.next() {
        fields.next();
        let text = String::from_utf8_lossy(meta);
        let parts: Vec<&str> = text.trim_start_matches(':').split(' ').collect();
        let [old_mode, new_mode, old, new, ..] = parts[..] else {
            return Err(fail(1, "unreadable tree difference"));
        };
        for (mode, id) in [(old_mode, old), (new_mode, new)] {
            let kind = match mode {
                "000000" | "160000" => continue,
                "040000" => "tree",
                _ => "blob",
            };
            objects.insert((kind, id.to_string()));
        }
    }
    Ok(objects)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::ffi::{OsStr, OsString};

    use super::{other_spelling, reads_as_git, second_spelling};

    #[test]
    fn a_listed_name_that_differs_only_in_case_is_found() {
        let listed: BTreeSet<OsString> = ["README", "caf\u{e9}"].map(OsString::from).into();
        let find = |name: &str| other_spelling(&listed, OsStr::new(name));
        assert_eq!(find("Readme"), Some(&OsString::from("README")));
        assert_eq!(find("README"), None);
        // Another normalization of a name is not another case of it.
        assert_eq!(find("cafe\u{301}"), None);
    }

    #[test]
    fn a_file_staged_under_two_spellings_is_found() {
        let (old, new): (&[u8], &[u8]) = (b"Readme", b"README");
        // A file system that folds case lists only the new spelling.
        let folded = [(old, (1, 2), false), (new, (1, 2), true)];
        assert_eq!(second_spelling(&folded), Some(old));
        // Hard links are both listed.
        assert_eq!(
            second_spelling(&[(old, (1, 2), true), (new, (1, 2), true)]),
            None
        );
        // A name the directory lists in other bytes, staged once, is complete.
        assert_eq!(
            second_spelling(&[(old, (1, 2), false), (new, (1, 3), true)]),
            None
        );
    }

    #[test]
    fn names_that_read_as_the_git_directory() {
        for name in [".git", ".GIT", ".Git. ", "GIT~1"] {
            assert!(reads_as_git(name.as_bytes()), "{name}");
        }
        for name in ["git", ".gitignore", ".github", ""] {
            assert!(!reads_as_git(name.as_bytes()), "{name}");
        }
    }
}
