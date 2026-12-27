//! `rollback`: put the worktree back to the `pre` tree of one turn.
//!
//! Only files that differ between the `pre` and `post` trees are touched. The
//! real index, HEAD and refs are never written. The order is:
//!
//! 1. check that HEAD, branch, index and worktree are the ones named, and that
//!    the worktree is the `post` tree;
//! 2. plan, and refuse (20, nothing changed) if any step could lose a file the
//!    two trees do not hold or could write outside the worktree;
//! 3. write every restored file into the Git directory (a full disk stops here);
//! 4. record a journal, then delete and rename.
//!
//! A run that stops after step 4 can be repeated with the same arguments: each
//! planned path is then either still as in `post` or already as in `pre`.
//! Files the `pre` ignore rules cover are never deleted.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::io::{ErrorKind, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Stdio;

use serde_json::{Value, json};

use super::{
    Failure, Git, Options, Report, Scratch, Snapshot, Worktree, fail, io, open_worktree, records,
    snapshot,
};

const JOURNAL: &str = "rsia-rollback.json";
const LOCK: &str = "rsia-rollback.lock";
const STAGING: &str = "rsia-rollback-staging";
const SAVED: &str = "rsia-checkpoint-saved";

/// A tree entry: mode and object id.
type Entry = (String, String);

/// One path that differs: what `pre` holds and what `post` holds.
struct Change {
    pre: Option<Entry>,
    post: Option<Entry>,
}

type Changes = BTreeMap<Vec<u8>, Change>;

fn refuse(message: impl Into<String>) -> Failure {
    fail(20, message)
}

/// Stops the process where a test asks for a kill; absent from release builds.
fn interrupt_point() {
    #[cfg(debug_assertions)]
    {
        use std::sync::atomic::{AtomicU32, Ordering};
        static PASSED: AtomicU32 = AtomicU32::new(0);
        let at = std::env::var("RSIA_CHECKPOINT_ABORT_AT")
            .ok()
            .and_then(|v| v.parse::<u32>().ok());
        if at == Some(PASSED.fetch_add(1, Ordering::Relaxed)) {
            std::process::abort();
        }
    }
}

struct Request<'a> {
    pre_ref: &'a str,
    post_ref: &'a str,
    index: &'a str,
    head: &'a str,
    branch: &'a str,
    state: &'a str,
}

impl<'a> Request<'a> {
    fn parse(options: &'a Options) -> Result<Request<'a>, Failure> {
        let request = Request {
            pre_ref: options.text("--pre-ref")?,
            post_ref: options.text("--expected-post-ref")?,
            index: options.text("--expected-index-sha256")?,
            head: options.object_id("--expected-head")?,
            branch: options.text("--expected-branch")?,
            state: options.text("--expected-worktree-state-sha256")?,
        };
        let digest = |d: &str| d.len() == 64 && d.bytes().all(|b| b"0123456789abcdef".contains(&b));
        if !digest(request.index) || !digest(request.state) {
            return Err(fail(2, "expected digests are 64 lowercase hex digits"));
        }
        if request.branch != "DETACHED" && !request.branch.starts_with("refs/") {
            return Err(fail(2, "--expected-branch is a full ref or DETACHED"));
        }
        let checkpoint = |name: &'a str, phase: &str| -> Option<&'a str> {
            let base = name.strip_suffix(phase)?.strip_suffix('/')?;
            let parts: Vec<&str> = base
                .strip_prefix("refs/rsia/checkpoints/")?
                .split('/')
                .collect();
            (parts.len() == 3 && parts.iter().all(|p| !p.is_empty() && *p != "..")).then_some(base)
        };
        match (
            checkpoint(request.pre_ref, "pre"),
            checkpoint(request.post_ref, "post"),
        ) {
            (Some(pre), Some(post)) if pre == post => Ok(request),
            _ => Err(fail(
                2,
                "the two refs are not the pre and post of one checkpoint",
            )),
        }
    }
}

pub(super) fn rollback(options: &Options) -> Result<Report, Failure> {
    let request = Request::parse(options)?;
    let worktree = open_worktree(options.raw("--worktree")?)?;
    let git = &worktree.git;

    // Held until the process ends, however it ends.
    let lock = fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(worktree.git_dir.join(LOCK))
        .map_err(io)?;
    if lock.try_lock().is_err() {
        return Err(refuse("another rollback is running in this worktree"));
    }

    let tree_of = |name: &str| -> Result<String, Failure> {
        let peeled = format!("{name}^{{tree}}");
        git.ask(&["rev-parse", "-q", "--verify", &peeled])?
            .ok_or_else(|| refuse(format!("{name} does not name a tree")))
    };
    let pre = tree_of(request.pre_ref)?;
    let post = tree_of(request.post_ref)?;

    let journal = worktree.git_dir.join(JOURNAL);
    let record = json!({
        "pre_tree": pre,
        "post_tree": post,
        "index": request.index,
        "head": request.head,
        "branch": request.branch,
        "state": request.state,
    });
    let resuming = match fs::read(&journal) {
        Ok(bytes) => {
            if serde_json::from_slice::<Value>(&bytes).ok() != Some(record.clone()) {
                return Err(refuse(format!(
                    "another rollback is unfinished; see {}",
                    journal.display()
                )));
            }
            true
        }
        Err(error) if error.kind() == ErrorKind::NotFound => false,
        Err(error) => return Err(io(error)),
    };

    let now = snapshot(&worktree)?;
    check_user_state(&request, &now)?;
    let changes = diff_trees(git, &pre, &post)?;
    if resuming {
        // Everything outside the plan is as in post; inside it, pre or post.
        for (path, moved) in diff_trees(git, &post, &now.tree)? {
            let planned = changes.get(&path);
            // `moved` compares post with now: absent now, or back to pre.
            if !planned.is_some_and(|c| moved.post.is_none() || moved.post == c.pre) {
                return Err(refuse(format!(
                    "{} changed after the unfinished rollback",
                    show(&path)
                )));
            }
        }
        // An ignored file is in no tree, so the planned paths are read too.
        for (path, change) in &changes {
            if inside(&worktree.top, path)?.is_some_and(|m| !m.is_dir())
                && !holds(&worktree, path, change.post.as_ref())?
                && !holds(&worktree, path, change.pre.as_ref())?
            {
                return Err(refuse(format!(
                    "{} changed after the unfinished rollback",
                    show(path)
                )));
            }
        }
    } else if now.state_sha256 != request.state || now.tree != post {
        return Err(refuse(
            "the worktree is not the one the post checkpoint recorded",
        ));
    }

    let plan = Plan::new(&worktree, &now, &pre, changes)?;
    let staging = worktree.git_dir.join(STAGING);
    match fs::remove_dir_all(&staging) {
        Err(error) if error.kind() != ErrorKind::NotFound => return Err(io(error)),
        _ => {}
    }
    fs::create_dir(&staging).map_err(io)?;
    let applied = plan
        .stage(&worktree, &now.temporary, &pre, &staging)
        .and_then(|staged| {
            plan.save_unstored_bytes(&worktree, &post)?;
            if !resuming {
                write_durably(&journal, record.to_string().as_bytes())?;
            }
            interrupt_point();
            plan.apply(&worktree, &staged)
        });
    let cleared = fs::remove_dir_all(&staging);
    applied?;
    cleared.map_err(io)?;

    let after = snapshot(&worktree)?;
    let unchanged = after.head == now.head
        && after.branch == now.branch
        && after.index_sha256 == now.index_sha256;
    if !unchanged || after.tree != pre {
        return Err(fail(
            21,
            format!("the worktree did not verify; {} is kept", journal.display()),
        ));
    }
    fs::remove_file(&journal).map_err(io)?;
    Ok(Report {
        json: json!({
            "schema": "rsia.rollback.v1",
            "restored_tree_sha": pre,
            "verified_index_sha256": after.index_sha256,
            "verified_head_sha": after.head,
            "verified_branch_ref": after.branch,
        }),
        code: 0,
    })
}

fn check_user_state(request: &Request<'_>, now: &Snapshot) -> Result<(), Failure> {
    if now.index_sha256 != request.index {
        return Err(refuse("the real index is not the expected one"));
    }
    if now.head.as_deref() != Some(request.head) {
        return Err(refuse("HEAD is not the expected commit"));
    }
    if now.branch.as_bytes() != request.branch.as_bytes() {
        return Err(refuse("the current branch is not the expected one"));
    }
    Ok(())
}

fn show(path: &[u8]) -> String {
    format!("{:?}", OsStr::from_bytes(path))
}

/// The paths whose entries differ; `pre` and `post` of each are the entries of
/// the first and the second tree.
fn diff_trees(git: &Git, first: &str, second: &str) -> Result<Changes, Failure> {
    let out = git.bytes(&[
        "diff-tree",
        "-r",
        "-z",
        "--raw",
        "--no-renames",
        "--full-index",
        "--ignore-submodules=none",
        first,
        second,
    ])?;
    let mut fields = records(&out);
    let mut changes = Changes::new();
    while let Some(meta) = fields.next() {
        let text = std::str::from_utf8(meta).map_err(|_| fail(1, "unreadable tree difference"))?;
        let parts: Vec<&str> = text.trim_start_matches(':').split(' ').collect();
        let (Some(path), [old_mode, new_mode, old, new, ..]) = (fields.next(), parts.as_slice())
        else {
            return Err(fail(1, "unreadable tree difference"));
        };
        let entry = |mode: &str, object: &str| {
            (mode != "000000").then(|| (mode.to_string(), object.to_string()))
        };
        changes.insert(
            path.to_vec(),
            Change {
                pre: entry(old_mode, old),
                post: entry(new_mode, new),
            },
        );
    }
    Ok(changes)
}

/// Every strict prefix directory of a path, outermost first.
fn ancestors(path: &[u8]) -> impl Iterator<Item = &[u8]> {
    path.iter()
        .enumerate()
        .filter(|(_, b)| **b == b'/')
        .map(|(at, _)| &path[..at])
}

fn folded(path: &[u8]) -> String {
    String::from_utf8_lossy(path).to_lowercase()
}

fn metadata(path: &Path) -> Result<Option<fs::Metadata>, Failure> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            Ok(None)
        }
        Err(error) => Err(io(error)),
    }
}

/// The entry at a worktree path, never looking through a link: `None` when the
/// path or one of its parent directories is not there as a real directory.
fn inside(top: &Path, path: &[u8]) -> Result<Option<fs::Metadata>, Failure> {
    for directory in ancestors(path) {
        if !metadata(&top.join(OsStr::from_bytes(directory)))?.is_some_and(|m| m.is_dir()) {
            return Ok(None);
        }
    }
    metadata(&top.join(OsStr::from_bytes(path)))
}

/// Whether the file or link at a path is what the tree entry records.
fn holds(worktree: &Worktree, path: &[u8], entry: Option<&Entry>) -> Result<bool, Failure> {
    let Some((mode, object)) = entry else {
        return Ok(false);
    };
    let file = worktree.top.join(OsStr::from_bytes(path));
    let Some(meta) = inside(&worktree.top, path)? else {
        return Ok(false);
    };
    if mode == "120000" || !meta.is_file() {
        return Ok(mode == "120000"
            && meta.is_symlink()
            && fs::read_link(&file).map_err(io)?.as_os_str().as_bytes()
                == worktree.git.bytes(&["cat-file", "blob", object])?);
    }
    Ok(hash_file(&worktree.git, path, &file, false)? == *object
        || hash_file(&worktree.git, path, &file, true)? == *object)
}

/// What to delete and what to write, checked against the files on disk.
struct Plan {
    deletes: Vec<Vec<u8>>,
    writes: Vec<(Vec<u8>, Entry)>,
    changes: Changes,
}

impl Plan {
    fn new(
        worktree: &Worktree,
        now: &Snapshot,
        pre: &str,
        changes: Changes,
    ) -> Result<Plan, Failure> {
        for (path, change) in &changes {
            let bad = |part: &[u8]| {
                part.is_empty()
                    || part == b"."
                    || part == b".."
                    || part.eq_ignore_ascii_case(b".git")
            };
            if path.split(|b| *b == b'/').any(bad) {
                return Err(refuse(format!("{} is not a safe path", show(path))));
            }
            let gitlink = |e: &Option<Entry>| e.as_ref().is_some_and(|(mode, _)| mode == "160000");
            if gitlink(&change.pre) || gitlink(&change.post) {
                return Err(refuse(format!("{}: a submodule moved", show(path))));
            }
        }
        // Every name the restore needs, directories included, has one spelling.
        let mut folds = BTreeMap::new();
        for (path, _) in changes.iter().filter(|(_, c)| c.pre.is_some()) {
            for name in ancestors(path).chain([path.as_slice()]) {
                if folds
                    .insert(folded(name), name)
                    .is_some_and(|other| other != name)
                {
                    return Err(refuse(format!("{}: names differ only in case", show(name))));
                }
            }
        }

        let skipped: BTreeSet<Vec<u8>> = records(&worktree.git.bytes(&["ls-files", "-v", "-z"])?)
            .filter(|r| r[0].eq_ignore_ascii_case(&b'S'))
            .map(|r| r[2..].to_vec())
            .collect();
        if changes.keys().any(|p| skipped.contains(p)) {
            return Err(refuse("a changed path is outside the sparse checkout"));
        }

        let added: Vec<&Vec<u8>> = changes
            .iter()
            .filter(|(_, c)| c.pre.is_none())
            .map(|(p, _)| p)
            .collect();
        let ignored = ignored_under(worktree, pre, &added)?;
        // Kept on disk and, unless staged, outside the tree once pre is back.
        let staged: BTreeSet<Vec<u8>> = records(&worktree.git.bytes(&["ls-files", "-z"])?)
            .map(<[u8]>::to_vec)
            .collect();
        let kept: Vec<Vec<u8>> = ignored.difference(&staged).cloned().collect();
        let deletes: Vec<Vec<u8>> = added
            .into_iter()
            .filter(|p| !ignored.contains(*p))
            .cloned()
            .collect();
        let writes: Vec<(Vec<u8>, Entry)> = changes
            .iter()
            .filter_map(|(p, c)| c.pre.clone().map(|e| (p.clone(), e)))
            .collect();

        let plan = Plan {
            deletes,
            writes,
            changes,
        };
        plan.predict(&now.temporary, pre, &kept)?;
        plan.check_disk(worktree)?;
        Ok(plan)
    }

    /// The staged worktree with the plan applied must be the `pre` tree. It is
    /// not when the index holds a file the old rules ignore.
    fn predict(&self, temporary: &Git, pre: &str, kept: &[Vec<u8>]) -> Result<(), Failure> {
        let mut input = Vec::new();
        for path in self.deletes.iter().chain(kept) {
            input.extend_from_slice(format!("0 {}\t", "0".repeat(pre.len())).as_bytes());
            input.extend_from_slice(path);
            input.push(0);
        }
        for (path, (mode, object)) in &self.writes {
            input.extend_from_slice(format!("{mode} {object}\t").as_bytes());
            input.extend_from_slice(path);
            input.push(0);
        }
        if !temporary.feed(&["update-index", "-z", "--index-info"], &input)?
            || temporary.text(&["write-tree"])? != pre
        {
            return Err(refuse(
                "deleting and restoring would not give the pre tree (an ignored file is staged)",
            ));
        }
        Ok(())
    }

    /// Nothing may be written through a link, over a file neither tree holds,
    /// or beside a name that differs only in case.
    fn check_disk(&self, worktree: &Worktree) -> Result<(), Failure> {
        let deleted: BTreeSet<&[u8]> = self.deletes.iter().map(Vec::as_slice).collect();
        let at = |path: &[u8]| worktree.top.join(OsStr::from_bytes(path));
        let device = fs::metadata(&worktree.git_dir).map_err(io)?.dev();

        for path in &self.deletes {
            for directory in ancestors(path) {
                if metadata(&at(directory))?.is_some_and(|m| !m.is_dir())
                    && !self.changes.contains_key(directory)
                {
                    return Err(refuse(format!("{} is not a directory", show(directory))));
                }
            }
        }
        for (path, _) in &self.writes {
            let mut parent: &[u8] = b"";
            let mut present = true;
            for prefix in ancestors(path).chain([path.as_slice()]) {
                let name = &prefix[if parent.is_empty() {
                    0
                } else {
                    parent.len() + 1
                }..];
                if present {
                    for entry in fs::read_dir(at(parent)).map_err(io)? {
                        let other = entry.map_err(io)?.file_name();
                        let mut full = parent.to_vec();
                        if !full.is_empty() {
                            full.push(b'/');
                        }
                        full.extend_from_slice(other.as_bytes());
                        if other.as_bytes() != name
                            && folded(other.as_bytes()) == folded(name)
                            && !deleted.contains(full.as_slice())
                        {
                            return Err(refuse(format!(
                                "{} and {} differ only in case",
                                show(prefix),
                                show(&full)
                            )));
                        }
                    }
                }
                // Git would not see what is written inside another repository.
                if present && prefix.len() < path.len() && at(prefix).join(".git").exists() {
                    return Err(refuse(format!("{} is a repository", show(prefix))));
                }
                let found = if present {
                    metadata(&at(prefix))?
                } else {
                    None
                };
                let directory = prefix.len() < path.len();
                match &found {
                    Some(meta) if meta.dev() != device => {
                        return Err(refuse(format!(
                            "{} is on another file system",
                            show(prefix)
                        )));
                    }
                    Some(meta) if directory && !meta.is_dir() && !deleted.contains(prefix) => {
                        return Err(refuse(format!("{} stands in the way", show(prefix))));
                    }
                    Some(meta) if !directory && meta.is_dir() => {
                        if !self.empties(worktree, path, &deleted)? {
                            return Err(refuse(format!("{} holds other files", show(path))));
                        }
                    }
                    // A file that post does not have here is one Git ignores.
                    Some(_)
                        if !directory
                            && self.changes[path.as_slice()].post.is_none()
                            && !self.holds_pre(worktree, path)? =>
                    {
                        return Err(refuse(format!("{} holds an ignored file", show(path))));
                    }
                    _ => {}
                }
                present = found.is_some_and(|m| m.is_dir());
                parent = prefix;
            }
        }
        Ok(())
    }

    /// Whether the deletions leave nothing under this directory.
    fn empties(
        &self,
        worktree: &Worktree,
        directory: &[u8],
        deleted: &BTreeSet<&[u8]>,
    ) -> Result<bool, Failure> {
        let mut any = false;
        for entry in fs::read_dir(worktree.top.join(OsStr::from_bytes(directory))).map_err(io)? {
            let entry = entry.map_err(io)?;
            let mut path = directory.to_vec();
            path.push(b'/');
            path.extend_from_slice(entry.file_name().as_bytes());
            let gone = if entry.file_type().map_err(io)?.is_dir() {
                self.empties(worktree, &path, deleted)?
            } else {
                deleted.contains(path.as_slice())
            };
            if !gone {
                return Ok(false);
            }
            any = true;
        }
        // An empty directory is the user's, unless a deletion of this plan made
        // it so before a kill.
        let mut prefix = directory.to_vec();
        prefix.push(b'/');
        Ok(any || self.deletes.iter().any(|p| p.starts_with(&prefix)))
    }

    /// Whether the file on disk is already what `pre` holds, as after a kill.
    fn holds_pre(&self, worktree: &Worktree, path: &[u8]) -> Result<bool, Failure> {
        holds(worktree, path, self.changes[path].pre.as_ref())
    }

    /// Writes every restored file into the staging directory, in checkout form.
    fn stage(
        &self,
        worktree: &Worktree,
        isolated: &Git,
        pre: &str,
        staging: &Path,
    ) -> Result<Vec<PathBuf>, Failure> {
        let source = format!("--attr-source={pre}");
        let mut staged = Vec::new();
        for (number, (path, (mode, object))) in self.writes.iter().enumerate() {
            let target = staging.join(number.to_string());
            if mode == "120000" {
                let link = worktree.git.bytes(&["cat-file", "blob", object])?;
                symlink(OsStr::from_bytes(&link), &target).map_err(io)?;
            } else {
                let mut name = std::ffi::OsString::from("--path=");
                name.push(OsStr::from_bytes(path));
                // Conversion as capture applied it: the repository's
                // configuration is not read, so no filter is defined.
                let mut command = isolated.command([
                    OsStr::new(&source),
                    OsStr::new("cat-file"),
                    OsStr::new("--filters"),
                    &name,
                    OsStr::new(object),
                ]);
                let output = command.stdout(Stdio::piped()).output().map_err(io)?;
                if !output.status.success() {
                    return Err(fail(
                        1,
                        format!("cannot read {} from the pre tree", show(path)),
                    ));
                }
                // An existing file keeps its permissions, apart from the
                // executable bits the tree records.
                let existing = inside(&worktree.top, path)?
                    .filter(fs::Metadata::is_file)
                    .map(|m| m.permissions().mode() & 0o777);
                let executable = mode == "100755";
                let mut file = fs::File::options()
                    .write(true)
                    .create_new(true)
                    .mode(if executable { 0o777 } else { 0o666 })
                    .open(&target)
                    .map_err(io)?;
                file.write_all(&output.stdout).map_err(io)?;
                if let Some(mut bits) = existing {
                    bits = if executable {
                        bits | ((bits & 0o444) >> 2)
                    } else {
                        bits & !0o111
                    };
                    file.set_permissions(fs::Permissions::from_mode(bits))
                        .map_err(io)?;
                }
                file.sync_all().map_err(io)?;
            }
            staged.push(target);
        }
        Ok(staged)
    }

    /// Filters and line-ending conversion can leave bytes in the worktree that
    /// the `post` tree does not hold; those are copied aside before they go.
    fn save_unstored_bytes(&self, worktree: &Worktree, post: &str) -> Result<(), Failure> {
        let directory = worktree.git_dir.join(SAVED).join(post);
        for (path, change) in &self.changes {
            let Some((mode, object)) = &change.post else {
                continue;
            };
            let file = worktree.top.join(OsStr::from_bytes(path));
            if mode == "120000" || !inside(&worktree.top, path)?.is_some_and(|m| m.is_file()) {
                continue;
            }
            let raw = hash_file(&worktree.git, path, &file, false)?;
            let restored = change.pre.as_ref().is_some_and(|(_, pre)| *pre == raw);
            if raw != *object && !restored {
                fs::create_dir_all(&directory).map_err(io)?;
                write_durably(&directory.join(raw), &fs::read(&file).map_err(io)?)?;
            }
        }
        Ok(())
    }

    fn apply(&self, worktree: &Worktree, staged: &[PathBuf]) -> Result<(), Failure> {
        let at = |path: &[u8]| worktree.top.join(OsStr::from_bytes(path));
        for path in self.deletes.iter().rev() {
            // It may be gone already, or its place taken back by the pre tree;
            // the directories it emptied may still be there after a kill.
            if inside(&worktree.top, path)?.is_some_and(|m| !m.is_dir()) {
                fs::remove_file(at(path)).map_err(io)?;
                interrupt_point();
            }
            let parents: Vec<&[u8]> = ancestors(path).collect();
            for directory in parents.into_iter().rev() {
                match inside(&worktree.top, directory)? {
                    // Removed before a kill; its parent may still be left.
                    None => continue,
                    Some(meta) if meta.is_dir() && fs::remove_dir(at(directory)).is_ok() => {
                        interrupt_point();
                    }
                    Some(_) => break,
                }
            }
        }
        for ((path, _), source) in self.writes.iter().zip(staged) {
            for directory in ancestors(path) {
                match fs::create_dir(at(directory)) {
                    Err(error) if error.kind() != ErrorKind::AlreadyExists => {
                        return Err(io(error));
                    }
                    _ => {}
                }
            }
            // Checked again here: every parent must be a real directory.
            for directory in ancestors(path) {
                if !metadata(&at(directory))?.is_some_and(|m| m.is_dir()) {
                    // Files have changed by now: 20 would claim they had not.
                    let message = format!("{} is not a directory", show(directory));
                    return Err(fail(21, message));
                }
            }
            let target = at(path);
            if metadata(&target)?.is_some_and(|m| m.is_dir()) {
                remove_empty_tree(&target)?;
            }
            fs::rename(source, &target).map_err(io)?;
            if let Some(parent) = target.parent() {
                fs::File::open(parent)
                    .and_then(|d| d.sync_all())
                    .map_err(io)?;
            }
            interrupt_point();
        }
        Ok(())
    }
}

/// Removes a directory that holds only directories; fails on any file.
fn remove_empty_tree(directory: &Path) -> Result<(), Failure> {
    for entry in fs::read_dir(directory).map_err(io)? {
        remove_empty_tree(&entry.map_err(io)?.path())?;
    }
    fs::remove_dir(directory).map_err(io)
}

fn hash_file(git: &Git, path: &[u8], file: &Path, filtered: bool) -> Result<String, Failure> {
    let mut args = vec![std::ffi::OsString::from("hash-object")];
    if filtered {
        let mut name = std::ffi::OsString::from("--path=");
        name.push(OsStr::from_bytes(path));
        args.push(name);
    } else {
        args.push("--no-filters".into());
    }
    args.push("--".into());
    args.push(file.into());
    let output = git.command(args).output().map_err(io)?;
    if !output.status.success() {
        return Err(fail(1, format!("cannot hash {}", show(path))));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn write_durably(path: &Path, bytes: &[u8]) -> Result<(), Failure> {
    let partial = path.with_extension("partial");
    let mut file = fs::File::create(&partial).map_err(io)?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(io)?;
    fs::rename(&partial, path).map_err(io)?;
    if let Some(parent) = path.parent() {
        fs::File::open(parent)
            .and_then(|d| d.sync_all())
            .map_err(io)?;
    }
    Ok(())
}

/// Which of the paths the ignore rules of the `pre` tree cover.
fn ignored_under(
    worktree: &Worktree,
    pre: &str,
    paths: &[&Vec<u8>],
) -> Result<BTreeSet<Vec<u8>>, Failure> {
    if paths.is_empty() {
        return Ok(BTreeSet::new());
    }
    // A stand-in worktree that holds only the .gitignore files of pre.
    let stand_in = Scratch::new(&worktree.git_dir)?;
    let listing = worktree
        .git
        .bytes(&["ls-tree", "-r", "-z", "--full-tree", pre])?;
    for record in records(&listing) {
        let Some(tab) = record.iter().position(|b| *b == b'\t') else {
            continue;
        };
        let path = &record[tab + 1..];
        let regular = record.starts_with(b"100");
        if regular && path.split(|b| *b == b'/').next_back() == Some(b".gitignore") {
            let object = String::from_utf8_lossy(&record[..tab]);
            let object = object.rsplit(' ').next().unwrap_or_default();
            let target = stand_in.0.join(OsStr::from_bytes(path));
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(io)?;
            }
            fs::write(target, worktree.git.bytes(&["cat-file", "blob", object])?).map_err(io)?;
        }
    }
    let mut input = Vec::new();
    for path in paths {
        input.extend_from_slice(path);
        input.push(0);
    }
    let mut git_dir = std::ffi::OsString::from("--git-dir=");
    git_dir.push(&worktree.git_dir);
    let mut work_tree = std::ffi::OsString::from("--work-tree=");
    work_tree.push(&stand_in.0);
    let mut child = Git::at(&stand_in.0)
        .command([
            git_dir.as_os_str(),
            work_tree.as_os_str(),
            OsStr::new("check-ignore"),
            OsStr::new("--no-index"),
            OsStr::new("-z"),
            OsStr::new("--stdin"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(io)?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| fail(1, "no standard input"))?;
    // Fed from another thread: check-ignore answers while it reads.
    let writer = std::thread::spawn(move || stdin.write_all(&input));
    let output = child.wait_with_output().map_err(io)?;
    writer
        .join()
        .map_err(|_| fail(1, "the writer stopped"))?
        .map_err(io)?;
    // 1 means that no path is ignored.
    if !matches!(output.status.code(), Some(0 | 1)) {
        return Err(fail(1, "git check-ignore failed"));
    }
    Ok(records(&output.stdout).map(<[u8]>::to_vec).collect())
}
