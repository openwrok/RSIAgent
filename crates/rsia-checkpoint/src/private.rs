//! What the tool trusts or writes for itself, kept where the contained program
//! cannot write: temporary directories, and the record of what a turn began
//! with. Also the two checks made before relying on Git: its version, and that
//! the objects read from the repository are the ones their ids name.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{Value, json};

use super::{Failure, Git, fail, io, sha256};

/// `--attr-source`, which keeps every attribute file of the worktree unread,
/// is new in Git 2.41.
pub(super) fn require_git() -> Result<(), Failure> {
    let output = Command::new("git").arg("version").output().map_err(io)?;
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let mut numbers = text
        .trim()
        .trim_start_matches("git version ")
        .split('.')
        .map(|n| n.parse::<u32>().ok());
    match (numbers.next().flatten(), numbers.next().flatten()) {
        (Some(major), Some(minor)) if (major, minor) >= (2, 41) => Ok(()),
        _ => Err(fail(
            1,
            format!("Git 2.41 or later is required; found {:?}", text.trim()),
        )),
    }
}

fn random_name() -> Result<String, Failure> {
    let mut bytes = [0u8; 16];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(io)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// Fails when `dir`, resolved, is one of the directories the contained program
/// writes or lies under one.
pub(super) fn outside(dir: &Path, contained: &[&Path]) -> Result<PathBuf, Failure> {
    let resolved = fs::canonicalize(dir).map_err(io)?;
    for other in contained {
        if resolved.starts_with(fs::canonicalize(other).map_err(io)?) {
            return Err(fail(
                1,
                format!(
                    "{} is inside the worktree or its Git directory",
                    dir.display()
                ),
            ));
        }
    }
    Ok(resolved)
}

const PREFIX: &str = "rsia-checkpoint-";

/// A new directory only this user can enter, removed when dropped.
pub(super) struct Scratch(pub(super) PathBuf);

impl Scratch {
    pub(super) fn new(root: &Path) -> Result<Scratch, Failure> {
        let path = root.join(format!("{PREFIX}{}", random_name()?));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(io)?;
        Ok(Scratch(path))
    }

    /// Left for the enclosing scratch directory to remove.
    pub(super) fn keep(mut self) -> PathBuf {
        std::mem::take(&mut self.0)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The directory that outlives a run, one per worktree. It is taken from
/// `RSIA_CHECKPOINT_STATE_DIR`, or the user's state directory.
pub(super) fn state_dir(top: &Path, contained: &[&Path]) -> Result<PathBuf, Failure> {
    let set = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty());
    let root = set("RSIA_CHECKPOINT_STATE_DIR")
        .map(PathBuf::from)
        .or_else(|| set("XDG_STATE_HOME").map(|v| PathBuf::from(v).join("rsia-checkpoint")))
        .or_else(|| set("HOME").map(|v| PathBuf::from(v).join(".local/state/rsia-checkpoint")))
        .filter(|p| p.is_absolute())
        .ok_or_else(|| fail(1, "no state directory; set RSIA_CHECKPOINT_STATE_DIR"))?;
    // Checked before anything is made: nothing is created inside the worktree.
    let mut existing = root.as_path();
    while !existing.exists() {
        existing = existing
            .parent()
            .ok_or_else(|| fail(1, "no state directory"))?;
    }
    outside(existing, contained)?;
    let dir = root.join(sha256(top.as_os_str().as_bytes()));
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .map_err(io)?;
    // A directory made just now has this user's id.
    let owner = fs::metadata(&Scratch::new(&dir)?.0).map_err(io)?.uid();
    for made in [&root, &dir] {
        let found = fs::symlink_metadata(made).map_err(io)?;
        if !found.is_dir() || found.uid() != owner || found.mode() & 0o077 != 0 {
            return Err(fail(
                1,
                format!(
                    "{} must be a directory of this user, mode 0700",
                    made.display()
                ),
            ));
        }
    }
    outside(&dir, contained)
}

/// Where the temporary directories of one worktree's runs are made: under its
/// state directory, the one place that has to be out of the contained program's
/// reach. What a killed run left there is removed when no run is under way. The
/// lock is to be held for as long as the directory is used.
pub(super) fn temporary_root(state: &Path) -> Result<(PathBuf, fs::File), Failure> {
    let root = state.join("tmp");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&root)
        .map_err(io)?;
    let owner = fs::metadata(state).map_err(io)?.uid();
    let found = fs::symlink_metadata(&root).map_err(io)?;
    if !found.is_dir() || found.uid() != owner || found.mode() & 0o077 != 0 {
        return Err(fail(
            1,
            format!(
                "{} must be a directory of this user, mode 0700",
                root.display()
            ),
        ));
    }
    let lock = fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(root.join("lock"))
        .map_err(io)?;
    // Every run holds the lock shared: taking it alone means none is under way.
    if lock.try_lock().is_ok() {
        for entry in fs::read_dir(&root).map_err(io)? {
            let entry = entry.map_err(io)?;
            let name = entry.file_name();
            let ours = name
                .to_str()
                .and_then(|n| n.strip_prefix(PREFIX))
                .is_some_and(|n| n.len() == 32 && n.bytes().all(|b| b.is_ascii_hexdigit()));
            let found = fs::symlink_metadata(entry.path()).map_err(io)?;
            if ours && found.is_dir() && found.uid() == owner {
                fs::remove_dir_all(entry.path()).map_err(io)?;
            }
        }
        lock.unlock().map_err(io)?;
    }
    lock.lock_shared().map_err(io)?;
    Ok((root, lock))
}

/// Whether the file system of the worktree takes names that differ in case for
/// one, found without writing: `.git` answers to another spelling. A second
/// entry made to answer has a name Git refuses to stage.
fn folds_case(top: &Path) -> bool {
    let id = |name: &str| {
        fs::symlink_metadata(top.join(name))
            .ok()
            .map(|m| (m.dev(), m.ino()))
    };
    id(".git").is_some() && id(".git") == id(".GIT")
}

/// What Git is told about a repository, in place of what `.git` says.
#[derive(Clone)]
pub(super) struct Rules {
    pub(super) format: String,
    /// Settings that describe the file system, as lines of `[core]`.
    pub(super) core: String,
    /// `info/exclude`.
    pub(super) exclude: Vec<u8>,
    /// The excludes file of `core.excludesFile` or its default.
    pub(super) global: Vec<u8>,
}

impl Rules {
    pub(super) fn read(top: &Path) -> Result<Rules, Failure> {
        let real = Git::at(top);
        let value = |kind: &str, key: &str| -> Result<Option<Vec<u8>>, Failure> {
            let output = real.output(&["config", kind, "-z", "--get", key])?;
            Ok(output.status.success().then(|| {
                let mut value = output.stdout;
                value.pop();
                value
            }))
        };
        // Whether executable bits and case count is not the repository's to
        // say: either could hide a change.
        let mut core = format!("\tfilemode = true\n\tignorecase = {}\n", folds_case(top));
        for key in ["symlinks", "precomposeunicode"] {
            if let Some(value) = value("--type=bool", &format!("core.{key}"))? {
                core.push_str(&format!("\t{key} = {}\n", String::from_utf8_lossy(&value)));
            }
        }
        let contents = |path: &Path| match fs::read(path) {
            Ok(bytes) => Ok(bytes),
            Err(error) if matches!(error.kind(), ErrorKind::NotFound) => Ok(Vec::new()),
            Err(error) => Err(io(error)),
        };
        let exclude = real.line(&["rev-parse", "--git-path", "info/exclude"])?;
        let global = match value("--type=path", "core.excludesFile")? {
            Some(path) => Some(PathBuf::from(OsString::from_vec(path))),
            None => std::env::var_os("XDG_CONFIG_HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
                .map(|config| config.join("git/ignore")),
        };
        Ok(Rules {
            format: real.text(&["rev-parse", "--show-object-format"])?,
            core,
            exclude: contents(&top.join(OsString::from_vec(exclude)))?,
            global: match global {
                Some(path) => contents(&top.join(path))?,
                None => Vec::new(),
            },
        })
    }

    /// The empty tree, which holds no attribute file.
    pub(super) fn empty_tree(&self) -> &'static str {
        if self.format == "sha1" {
            "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
        } else {
            "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321"
        }
    }

    pub(super) fn config(&self) -> String {
        let version = u8::from(self.format != "sha1");
        let mut config = format!(
            "[core]\n\trepositoryformatversion = {version}\n{}",
            self.core
        );
        if self.format != "sha1" {
            config.push_str(&format!("[extensions]\n\tobjectformat = {}\n", self.format));
        }
        config
    }
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(value: &Value) -> Option<Vec<u8>> {
    let text = value.as_str()?;
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

/// What `capture-pre` found, which the later steps of the turn go by.
pub(super) struct Record {
    pub(super) tree: String,
    pub(super) rules: Rules,
    /// Every path of the tree.
    pub(super) paths: Vec<Vec<u8>>,
    /// Every path that was on disk and is not in the tree; a repository left
    /// out as a whole ends in `/`.
    pub(super) untracked: Vec<Vec<u8>>,
}

impl Record {
    pub(super) fn path(state: &Path, base: &str) -> PathBuf {
        state.join(format!("pre-{}", sha256(base.as_bytes())))
    }

    /// Writes the record of one turn; an existing one is never replaced.
    pub(super) fn create(&self, path: &Path) -> Result<bool, Failure> {
        let list = |paths: &[Vec<u8>]| paths.iter().map(|p| to_hex(p)).collect::<Vec<_>>();
        let text = json!({
            "tree": self.tree,
            "format": self.rules.format,
            "core": self.rules.core,
            "exclude": to_hex(&self.rules.exclude),
            "global": to_hex(&self.rules.global),
            "paths": list(&self.paths),
            "untracked": list(&self.untracked),
        })
        .to_string();
        let partial = path.with_extension(random_name()?);
        write_new(&partial, text.as_bytes())?;
        let linked = fs::hard_link(&partial, path);
        fs::remove_file(&partial).map_err(io)?;
        match linked {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => Ok(false),
            Err(error) => Err(io(error)),
        }
    }

    pub(super) fn load(path: &Path) -> Result<Option<Record>, Failure> {
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(io(error)),
        };
        let parse = || -> Option<Record> {
            let value: Value = serde_json::from_slice(&bytes).ok()?;
            let text = |name: &str| value[name].as_str().map(str::to_string);
            let list = |name: &str| -> Option<Vec<Vec<u8>>> {
                value[name].as_array()?.iter().map(from_hex).collect()
            };
            Some(Record {
                tree: text("tree")?,
                rules: Rules {
                    format: text("format")?,
                    core: text("core")?,
                    exclude: from_hex(&value["exclude"])?,
                    global: from_hex(&value["global"])?,
                },
                paths: list("paths")?,
                untracked: list("untracked")?,
            })
        };
        parse()
            .map(Some)
            .ok_or_else(|| fail(1, format!("{} cannot be read", path.display())))
    }
}

/// Creates a file that did not exist, following no link, and syncs it.
pub(super) fn write_new(path: &Path, bytes: &[u8]) -> Result<(), Failure> {
    let mut file = fs::File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(io)?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(io)
}

/// Reads every object again and hashes it: a loose object can be rewritten
/// under its name, and Git does not look. `objects` pairs a type with an id.
pub(super) fn verify_objects(
    git: &Git,
    objects: &BTreeSet<(&'static str, String)>,
    scratch: &Path,
) -> Result<(), Failure> {
    let wrong = || fail(14, "an object of the repository is not what its id names");
    let dir = Scratch::new(scratch)?;
    let mut child = git
        .command(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(io)?;
    let mut ids = Vec::new();
    for (_, id) in objects {
        ids.extend_from_slice(id.as_bytes());
        ids.push(b'\n');
    }
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| fail(1, "no standard input"))?;
    let writer = std::thread::spawn(move || stdin.write_all(&ids));
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| fail(1, "no standard output"))?;
    let mut stdout = BufReader::new(stdout);
    let mut files = Vec::new();
    for (number, (kind, id)) in objects.iter().enumerate() {
        let mut header = String::new();
        stdout.read_line(&mut header).map_err(io)?;
        let parts: Vec<&str> = header.trim_end().split(' ').collect();
        let [found, found_kind, size] = parts[..] else {
            return Err(wrong());
        };
        let size: u64 = size.parse().map_err(|_| wrong())?;
        if found != id || found_kind != *kind {
            return Err(wrong());
        }
        let path = dir.0.join(number.to_string());
        let mut file = fs::File::create_new(&path).map_err(io)?;
        std::io::copy(&mut (&mut stdout).take(size), &mut file).map_err(io)?;
        stdout.read_exact(&mut [0]).map_err(io)?;
        files.push((*kind, id.clone(), path));
    }
    writer
        .join()
        .map_err(|_| fail(1, "the writer stopped"))?
        .map_err(io)?;
    child.wait().map_err(io)?;
    for kind in ["blob", "tree"] {
        let of_kind: Vec<_> = files.iter().filter(|f| f.0 == kind).collect();
        for batch in of_kind.chunks(500) {
            let mut args = ["hash-object", "-t", kind, "--no-filters", "--"]
                .map(OsString::from)
                .to_vec();
            args.extend(batch.iter().map(|f| f.2.clone().into_os_string()));
            let output = git.command(args).output().map_err(io)?;
            let ids = String::from_utf8_lossy(&output.stdout);
            let same = ids.lines().eq(batch.iter().map(|f| f.1.as_str()));
            if !output.status.success() || !same {
                return Err(wrong());
            }
        }
    }
    Ok(())
}
