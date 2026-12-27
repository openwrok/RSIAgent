//! `rollback`: put the worktree back to the `pre` tree of one turn.
//!
//! Only files that differ between the `pre` and `post` trees are touched. The
//! real index, HEAD and refs are never written. The order is:
//!
//! 1. check that the `pre` ref is the one `capture-pre` recorded, that HEAD,
//!    branch, index and worktree are the ones named, that the worktree is the
//!    `post` tree and that no submodule or nested repository holds changes;
//! 2. plan, and refuse (20, nothing changed) if any step could lose a file the
//!    two trees do not hold or could write outside the worktree;
//! 3. write every restored file into a directory outside the repository and
//!    hash it (a full disk or a rewritten object stops here);
//! 4. record a journal, then delete and move into place, looking at each path
//!    again right before it is replaced.
//!
//! A run that stops after step 4 can be repeated with the same arguments: each
//! planned path is then either still as in `post` or already as in `pre`.
//! Files that were on disk before the turn without being in its tree, and files
//! the `pre` ignore rules cover, are never deleted. The journal and the lock are
//! in the state directory, outside the repository.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::io::{ErrorKind, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Stdio;

use serde_json::{Value, json};

use super::private::{Record, Scratch, outside, verify_objects, write_new};
use super::{
    Failure, Git, Options, Report, Snapshot, Worktree, borrowed, differing_objects, fail, folded,
    io, open_worktree, records, respelled, snapshot,
};

const JOURNAL: &str = "rollback.json";
const LOCK: &str = "rollback.lock";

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
    require_held_directories(&worktree.top)?;
    let git = &worktree.git;
    let state = &worktree.state;

    // Held until the process ends, however it ends.
    let lock = fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(state.join(LOCK))
        .map_err(io)?;
    if lock.try_lock().is_err() {
        return Err(refuse("another rollback is running in this worktree"));
    }

    let base = request.pre_ref.trim_end_matches("/pre");
    let recorded = Record::path(state, base);
    let record = Record::load(&recorded)?
        .ok_or_else(|| refuse(format!("there is no record of {base}/pre")))?;
    let tree_of = |name: &str| -> Result<String, Failure> {
        let peeled = format!("{name}^{{tree}}");
        git.ask(&["rev-parse", "-q", "--verify", &peeled])?
            .ok_or_else(|| refuse(format!("{name} does not name a tree")))
    };
    let pre = tree_of(request.pre_ref)?;
    if pre != record.tree {
        return Err(refuse(format!(
            "{} is not the tree capture-pre recorded",
            request.pre_ref
        )));
    }
    let post = tree_of(request.post_ref)?;

    let journal = state.join(JOURNAL);
    let run = json!({
        "pre_tree": pre,
        "post_tree": post,
        "index": request.index,
        "head": request.head,
        "branch": request.branch,
        "state": request.state,
    });
    let unfinished = match fs::read(&journal) {
        Ok(bytes) => {
            let found: Value = serde_json::from_slice(&bytes).unwrap_or_default();
            if found["run"] != run {
                return Err(refuse(format!(
                    "another rollback is unfinished; see {}",
                    journal.display()
                )));
            }
            found["staging"].as_str().map(PathBuf::from)
        }
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(error) => return Err(io(error)),
    };
    let resuming = unfinished.is_some();
    // What a killed run left behind.
    if let Some(left) = unfinished {
        match fs::remove_dir_all(left) {
            Err(error) if error.kind() != ErrorKind::NotFound => return Err(io(error)),
            _ => {}
        }
    }

    let now = snapshot(&worktree, &record.rules, &record.paths)?;
    check_user_state(&request, &now)?;
    if now.unclean > 0 {
        return Err(refuse(
            "a submodule or nested repository holds changes that cannot be undone",
        ));
    }
    // Git over the tool's own directory, from here on.
    let own = &now.temporary;
    let objects = differing_objects(own, &pre, &post)?;
    verify_objects(own, &objects, &worktree.scratch_root)?;
    let changes = diff_trees(own, &pre, &post)?;
    if resuming {
        // Everything outside the plan is as in post; inside it, pre or post.
        for (path, moved) in diff_trees(own, &post, &now.tree)? {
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
                && !holds(&worktree, own, path, change.post.as_ref())?
                && !holds(&worktree, own, path, change.pre.as_ref())?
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

    let plan = Plan::new(&worktree, &now, &record, &pre, changes)?;
    let staging = staging_directory(&worktree)?;
    let applied = plan.stage(&worktree, own, &staging.0).and_then(|staged| {
        if !resuming {
            let entry = json!({ "run": run, "staging": staging.0.to_str() });
            write_durably(&journal, entry.to_string().as_bytes())?;
        }
        interrupt_point();
        plan.apply(&worktree, &staged)
    });
    drop(staging);
    applied?;

    let after = snapshot(&worktree, &record.rules, &record.paths)?;
    let unchanged = after.head == now.head
        && after.branch == now.branch
        && after.index_sha256 == now.index_sha256;
    // What was left on disk on purpose is not part of the comparison.
    if !unchanged || !plan.restored(&after, &pre)? {
        return Err(fail(
            21,
            format!("the worktree did not verify; {} is kept", journal.display()),
        ));
    }
    fs::remove_file(&journal).map_err(io)?;
    fs::remove_file(&recorded).map_err(io)?;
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

/// A private directory on the worktree's file system, so that what is in it can
/// be moved into place: under the state directory, or else beside the worktree.
fn staging_directory(worktree: &Worktree) -> Result<Scratch, Failure> {
    let device = |path: &Path| fs::metadata(path).map(|m| m.dev()).map_err(io);
    let top = device(&worktree.top)?;
    if device(&worktree.scratch_root)? == top {
        return Scratch::new(&worktree.scratch_root);
    }
    let beside = worktree
        .top
        .parent()
        .ok_or_else(|| fail(1, "the worktree has no parent directory"))?;
    let beside = outside(beside, &borrowed(&worktree.contained))?;
    if device(&beside)? != top {
        return Err(fail(
            1,
            "no directory outside the repository is on the worktree's file system; \
             set RSIA_CHECKPOINT_STATE_DIR to one",
        ));
    }
    Scratch::new(&beside)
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

/// Whether the file or link at a path is what the tree entry records. `git`
/// is one over the tool's own directory.
fn holds(
    worktree: &Worktree,
    git: &Git,
    path: &[u8],
    entry: Option<&Entry>,
) -> Result<bool, Failure> {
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
                == git.bytes(&["cat-file", "blob", object])?);
    }
    Ok(hash_files(git, std::slice::from_ref(&file))?[0] == *object)
}

/// The blob id of each file's bytes.
fn hash_files(git: &Git, files: &[PathBuf]) -> Result<Vec<String>, Failure> {
    let mut ids = Vec::new();
    for batch in files.chunks(500) {
        let mut args = ["hash-object", "--no-filters", "--"]
            .map(std::ffi::OsString::from)
            .to_vec();
        args.extend(batch.iter().map(|f| f.clone().into_os_string()));
        let output = git.command(args).output().map_err(io)?;
        if !output.status.success() {
            return Err(fail(1, "git hash-object failed"));
        }
        let text = String::from_utf8_lossy(&output.stdout);
        ids.extend(text.lines().map(str::to_string));
    }
    if ids.len() != files.len() {
        return Err(fail(1, "git hash-object answered too little"));
    }
    Ok(ids)
}

/// What a path holds: whether it is a link, whether it can be executed, and its
/// bytes or target.
fn content(path: &Path) -> Result<Option<(bool, bool, Vec<u8>)>, Failure> {
    let Some(meta) = metadata(path)? else {
        return Ok(None);
    };
    if meta.is_symlink() {
        let target = fs::read_link(path).map_err(io)?;
        return Ok(Some((
            true,
            false,
            target.into_os_string().into_encoded_bytes(),
        )));
    }
    let executable = meta.permissions().mode() & 0o100 != 0;
    Ok(Some((false, executable, fs::read(path).map_err(io)?)))
}

/// Copies of one planned path, in the staging directory.
struct Staged {
    /// What goes there.
    pre: Option<PathBuf>,
    /// What has to be there now for it to be replaced.
    post: Option<PathBuf>,
}

/// What to delete and what to write, checked against the files on disk.
struct Plan {
    deletes: Vec<Vec<u8>>,
    writes: Vec<(Vec<u8>, Entry)>,
    /// Paths that stay on disk although `pre` does not hold them.
    kept: Vec<Vec<u8>>,
    changes: Changes,
}

impl Plan {
    fn new(
        worktree: &Worktree,
        now: &Snapshot,
        record: &Record,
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
        let mut ignored = ignored_under(worktree, &now.temporary, pre, &added)?;
        // There before the turn, so not the turn's to take away.
        let before = |path: &[u8]| {
            record
                .untracked
                .iter()
                .any(|u| u == path || (u.ends_with(b"/") && path.starts_with(u)))
        };
        ignored.extend(added.iter().filter(|p| before(p)).map(|p| (*p).clone()));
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
        // A file from before the turn, in no tree, under another spelling.
        let mut there = Vec::new();
        for path in &deletes {
            if inside(&worktree.top, path)?.is_some() {
                there.push(path.as_slice());
            }
        }
        if let Some((new, old)) =
            respelled(&worktree.top, &record.paths, &record.untracked, &there)?
        {
            return Err(refuse(format!(
                "{} may be {}, which was there before the turn and is in no tree",
                show(new),
                show(old)
            )));
        }
        let writes: Vec<(Vec<u8>, Entry)> = changes
            .iter()
            .filter_map(|(p, c)| c.pre.clone().map(|e| (p.clone(), e)))
            .collect();

        let plan = Plan {
            deletes,
            writes,
            kept,
            changes,
        };
        plan.predict(&now.temporary, pre)?;
        plan.check_disk(worktree, &now.temporary)?;
        Ok(plan)
    }

    /// Whether the worktree, without the paths left on purpose, is `pre`.
    fn restored(&self, after: &Snapshot, pre: &str) -> Result<bool, Failure> {
        let listed = after.temporary.bytes(&["ls-files", "-z"])?;
        let listed: BTreeSet<&[u8]> = records(&listed).collect();
        let mut input = Vec::new();
        for path in self.kept.iter().filter(|p| listed.contains(p.as_slice())) {
            input.extend_from_slice(format!("0 {}\t", "0".repeat(pre.len())).as_bytes());
            input.extend_from_slice(path);
            input.push(0);
        }
        Ok(after
            .temporary
            .feed(&["update-index", "-z", "--index-info"], &input)?
            && after.temporary.text(&["write-tree"])? == pre)
    }

    /// The staged worktree with the plan applied must be the `pre` tree. It is
    /// not when the index holds a file the old rules ignore.
    fn predict(&self, temporary: &Git, pre: &str) -> Result<(), Failure> {
        let mut input = Vec::new();
        for path in self.deletes.iter().chain(&self.kept) {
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
    fn check_disk(&self, worktree: &Worktree, git: &Git) -> Result<(), Failure> {
        let deleted: BTreeSet<&[u8]> = self.deletes.iter().map(Vec::as_slice).collect();
        let at = |path: &[u8]| worktree.top.join(OsStr::from_bytes(path));
        let device = fs::metadata(&worktree.top).map_err(io)?.dev();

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
                            && !holds(
                                worktree,
                                git,
                                path,
                                self.changes[path.as_slice()].pre.as_ref(),
                            )? =>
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

    /// Writes what each path is to hold, and what it has to hold until then,
    /// into the staging directory; every file is hashed against its object.
    fn stage(
        &self,
        worktree: &Worktree,
        git: &Git,
        staging: &Path,
    ) -> Result<BTreeMap<Vec<u8>, Staged>, Failure> {
        let mut files = Vec::new();
        let mut ids = Vec::new();
        let mut number = 0;
        let mut copy = |path: &[u8], entry: &Entry| -> Result<PathBuf, Failure> {
            let (mode, object) = entry;
            number += 1;
            let target = staging.join(number.to_string());
            let bytes = git.bytes(&["cat-file", "blob", object])?;
            if mode == "120000" {
                symlink(OsStr::from_bytes(&bytes), &target).map_err(io)?;
                return Ok(target);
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
            file.write_all(&bytes).map_err(io)?;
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
            files.push(target.clone());
            ids.push(object.clone());
            Ok(target)
        };
        let mut staged = BTreeMap::new();
        for (path, change) in &self.changes {
            let written = self.writes.iter().any(|(p, _)| p == path);
            if !written && !self.deletes.contains(path) {
                continue;
            }
            let mut side = |entry: &Option<Entry>| entry.as_ref().map(|e| copy(path, e));
            let pre = side(&change.pre).transpose()?;
            let post = side(&change.post).transpose()?;
            staged.insert(path.clone(), Staged { pre, post });
        }
        if hash_files(git, &files)? != ids {
            return Err(fail(
                14,
                "an object of the repository is not what its id names",
            ));
        }
        Ok(staged)
    }

    fn apply(
        &self,
        worktree: &Worktree,
        staged: &BTreeMap<Vec<u8>, Staged>,
    ) -> Result<(), Failure> {
        let at = |path: &[u8]| worktree.top.join(OsStr::from_bytes(path));
        // Someone saved over a path after it was checked: theirs stays.
        let moved = |path: &[u8]| {
            fail(
                21,
                format!("{} changed while rollback was running", show(path)),
            )
        };
        let expected = |copy: &Option<PathBuf>| match copy {
            Some(copy) => content(copy),
            None => Ok(None),
        };
        for path in self.deletes.iter().rev() {
            // It may be gone already, or its place taken back by the pre tree;
            // the directories it emptied may still be there after a kill.
            if inside(&worktree.top, path)?.is_some_and(|m| !m.is_dir()) {
                let post = expected(&staged[path].post)?;
                if content(&at(path))? != post {
                    return Err(moved(path));
                }
                fs::remove_file(at(path)).map_err(io)?;
                interrupt_point();
            }
            let parents: Vec<&[u8]> = ancestors(path).collect();
            for directory in parents.into_iter().rev() {
                match inside(&worktree.top, directory)? {
                    // Removed before a kill; its parent may still be left.
                    None => continue,
                    Some(meta)
                        if meta.is_dir() && remove_empty_parent(&worktree.top, directory)? =>
                    {
                        interrupt_point();
                    }
                    Some(_) => break,
                }
            }
        }
        for (path, _) in &self.writes {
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
                remove_empty_directories(&worktree.top, path)?;
            }
            let copies = &staged[path];
            let Some(source) = &copies.pre else {
                return Err(fail(1, "nothing was staged"));
            };
            let (pre, post) = (content(source)?, expected(&copies.post)?);
            let found = content(&target)?;
            if found.is_some() && found == pre {
                continue;
            }
            if found != post {
                return Err(moved(path));
            }
            if found.is_some() {
                fs::rename(source, &target).map_err(io)?;
            } else {
                // A link, unlike a rename, does not replace what has appeared.
                match fs::hard_link(source, &target) {
                    Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                        return Err(moved(path));
                    }
                    other => other.map_err(io)?,
                }
            }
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

/// Where an open directory is reached by its descriptor.
fn fd_directory() -> PathBuf {
    // A test stands in a system without it; absent from release builds.
    #[cfg(debug_assertions)]
    if let Some(other) = std::env::var_os("RSIA_CHECKPOINT_FD_DIR") {
        return PathBuf::from(other);
    }
    PathBuf::from("/proc/self/fd")
}

/// Fails unless rollback can hold directories open here. Without that it
/// would stop halfway, or leave directories behind.
fn require_held_directories(top: &Path) -> Result<(), Failure> {
    let held = Held::top(top)?;
    let id = |path: PathBuf| fs::metadata(path).ok().map(|m| (m.dev(), m.ino()));
    if cfg!(target_os = "linux") && id(held.at(OsStr::new("."))) == id(top.to_path_buf()) {
        return Ok(());
    }
    Err(fail(
        1,
        "rollback needs Linux with /proc/self/fd readable; nothing was changed",
    ))
}

/// A directory of the worktree, held open. A name under `at` is looked up in
/// that very directory, whatever has since become of the path that led to it.
struct Held(fs::File);

impl Held {
    fn top(top: &Path) -> Result<Held, Failure> {
        fs::File::open(top).map(Held).map_err(io)
    }

    fn at(&self, name: &OsStr) -> PathBuf {
        fd_directory()
            .join(self.0.as_raw_fd().to_string())
            .join(name)
    }

    /// Opens `name` here; `None` when it is not a real directory.
    fn open(&self, name: &OsStr) -> Result<Option<Held>, Failure> {
        let path = self.at(name);
        let Some(seen) = metadata(&path)?.filter(|m| m.is_dir()) else {
            return Ok(None);
        };
        // Not to wait on a pipe put there in between (`O_NONBLOCK`).
        let file = fs::File::options()
            .read(true)
            .custom_flags(0o4000)
            .open(&path)
            .map_err(io)?;
        // Opening follows a link put there in between: the inode tells.
        let held = file.metadata().map_err(io)?;
        Ok(((held.dev(), held.ino()) == (seen.dev(), seen.ino())).then_some(Held(file)))
    }

    /// The directory that holds `path`, reached through real directories only,
    /// and the last name of `path`.
    fn parent<'a>(top: &Path, path: &'a [u8]) -> Result<Option<(Held, &'a OsStr)>, Failure> {
        let mut held = Held::top(top)?;
        let mut names = path.split(|b| *b == b'/').map(OsStr::from_bytes);
        let mut name = names.next().unwrap_or_default();
        for next in names {
            let Some(inner) = held.open(name)? else {
                return Ok(None);
            };
            held = inner;
            name = next;
        }
        Ok(Some((held, name)))
    }
}

/// Removes the directory at `path` if it is empty.
fn remove_empty_parent(top: &Path, path: &[u8]) -> Result<bool, Failure> {
    let parent = Held::parent(top, path)?;
    Ok(parent.is_some_and(|(held, name)| fs::remove_dir(held.at(name)).is_ok()))
}

/// Removes the directory at `path` that holds only directories, following no
/// link. Files have changed by now, so whatever stands in the way is exit 21.
fn remove_empty_directories(top: &Path, path: &[u8]) -> Result<(), Failure> {
    fn empty(parent: &Held, name: &OsStr) -> Option<()> {
        let held = parent.open(name).ok()??;
        for entry in fs::read_dir(held.at(OsStr::new("."))).ok()? {
            empty(&held, &entry.ok()?.file_name())?;
        }
        fs::remove_dir(parent.at(name)).ok()
    }
    Held::parent(top, path)?
        .and_then(|(parent, name)| empty(&parent, name))
        .ok_or_else(|| {
            let message = format!("{} changed while rollback was running", show(path));
            fail(21, message)
        })
}

/// Replaces a file in the state directory.
fn write_durably(path: &Path, bytes: &[u8]) -> Result<(), Failure> {
    let partial = path.with_extension("partial");
    match fs::remove_file(&partial) {
        Err(error) if error.kind() != ErrorKind::NotFound => return Err(io(error)),
        _ => {}
    }
    write_new(&partial, bytes)?;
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
    git: &Git,
    pre: &str,
    paths: &[&Vec<u8>],
) -> Result<BTreeSet<Vec<u8>>, Failure> {
    if paths.is_empty() {
        return Ok(BTreeSet::new());
    }
    // A stand-in worktree that holds only the .gitignore files of pre.
    let stand_in = Scratch::new(&worktree.scratch_root)?;
    let listing = git.bytes(&["ls-tree", "-r", "-z", "--full-tree", pre])?;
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
            fs::write(target, git.bytes(&["cat-file", "blob", object])?).map_err(io)?;
        }
    }
    let mut input = Vec::new();
    for path in paths {
        input.extend_from_slice(path);
        input.push(0);
    }
    let mut rules = git.clone();
    rules.dir = stand_in.0.clone();
    let mut child = rules
        .command(["check-ignore", "--no-index", "-z", "--stdin"])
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
