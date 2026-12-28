//! No command a repository configures may run: `capture` is called outside the
//! sandbox on a tree an executor could write, `.git/config` included.
//!
//! Every case plants a command that creates a marker file, then captures twice
//! and verifies the difference.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::Value;

struct Planted {
    base: PathBuf,
    root: PathBuf,
}

impl Drop for Planted {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "protocol.file.allow=always"])
        .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

fn repository(dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    git(dir, &["init", "-q", "-b", "main"]);
    fs::write(dir.join("a.t"), b"one\n").unwrap();
    git(dir, &["add", "-A"]);
    git(dir, &["commit", "-qm", "first"]);
}

impl Planted {
    fn new() -> Planted {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let base =
            std::env::temp_dir().join(format!("rsia-cp-cmd-{}-{number}", std::process::id()));
        let root = base.join("work");
        repository(&root);
        Planted { base, root }
    }

    fn marker(&self) -> PathBuf {
        self.base.join("ran")
    }

    /// A shell command that leaves the marker and passes its input on.
    fn command(&self) -> String {
        format!("sh -c 'touch \"{}\"; cat'", self.marker().display())
    }

    fn script(&self, path: &Path) {
        // Reads nothing: a transport that echoed its input back would hang Git.
        let body = format!("#!/bin/sh\ntouch \"{}\"\nexit 1\n", self.marker().display());
        fs::write(path, body).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn run(&self, args: &[&str], env: &[(&str, &str)]) -> (i32, Value) {
        let output = Command::new(env!("CARGO_BIN_EXE_rsia-checkpoint"))
            .arg(args[0])
            .arg("--worktree")
            .arg(&self.root)
            .args(&args[1..])
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("RSIA_CHECKPOINT_STATE_DIR", self.base.join("state"))
            .envs(env.iter().copied())
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let out = serde_json::from_slice(&output.stdout).unwrap_or(Value::Null);
        (output.status.code().unwrap(), out)
    }

    /// Captures, changes the file the attributes cover, captures and verifies.
    /// Returns the two captures; the marker must not be there.
    fn exercise(&self, env: &[(&str, &str)]) -> (Value, Value) {
        let capture = |phase: &str| {
            let args = [phase, "--run-id", "r", "--step-key", "s", "--turn", "0"];
            let (code, out) = self.run(&args, env);
            assert_eq!(code, 0, "{phase}: {out}");
            out
        };
        assert!(
            !self.marker().exists(),
            "the set-up already ran the command"
        );
        fs::write(self.root.join("a.t"), b"two\n").unwrap();
        let pre = capture("capture-pre");
        fs::write(self.root.join("a.t"), b"six\n").unwrap();
        let post = capture("capture-post");
        let (code, out) = self.run(
            &[
                "diff-verify",
                "--pre-tree",
                pre["tree_sha"].as_str().unwrap(),
                "--post-tree",
                post["tree_sha"].as_str().unwrap(),
                "--max-bytes",
                "100000",
            ],
            env,
        );
        assert_eq!(code, 0, "{out}");
        assert!(!self.marker().exists(), "a configured command ran");
        // Restoring writes files, which is where a smudge filter would run.
        let field = |value: &Value| value.as_str().unwrap().to_string();
        let (code, out) = self.run(
            &[
                "rollback",
                "--pre-ref",
                &field(&pre["ref"]),
                "--expected-post-ref",
                &field(&post["ref"]),
                "--expected-index-sha256",
                &field(&post["real_index_sha256"]),
                "--expected-head",
                &field(&post["head_sha"]),
                "--expected-branch",
                &field(&post["branch_ref"]),
                "--expected-worktree-state-sha256",
                &field(&post["worktree_state_sha256"]),
            ],
            env,
        );
        // A dirty submodule refuses the rollback.
        let dirty = gaps(&post).iter().any(|g| g.starts_with("submodule_dirty"));
        assert_eq!(code, if dirty { 20 } else { 0 }, "{out}");
        assert!(
            !self.marker().exists(),
            "a configured command ran during rollback"
        );
        let expected: &[u8] = if dirty { b"six\n" } else { b"two\n" };
        assert_eq!(fs::read(self.root.join("a.t")).unwrap(), expected);
        (pre, post)
    }

    fn attribute(&self, line: &str) {
        fs::write(self.root.join(".gitattributes"), format!("{line}\n")).unwrap();
    }

    fn set(&self, key: &str, value: &str) {
        git(&self.root, &["config", key, value]);
    }

    fn blob(&self, tree: &Value, path: &str) -> String {
        let name = format!("{}:{path}", tree.as_str().unwrap());
        git(&self.root, &["cat-file", "blob", &name])
    }
}

fn gaps(capture: &Value) -> Vec<&str> {
    capture["gap_reasons"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g.as_str().unwrap())
        .collect()
}

#[test]
fn a_clean_filter_does_not_run_and_the_raw_bytes_are_stored() {
    let repo = Planted::new();
    repo.set(
        "filter.x.clean",
        &format!("{}; echo rewritten", repo.command()),
    );
    repo.set("filter.x.required", "true");
    repo.attribute("*.t filter=x");
    let (_, post) = repo.exercise(&[]);
    assert_eq!(repo.blob(&post["tree_sha"], "a.t"), "six");
    assert!(gaps(&post).contains(&"filters_disabled:1"), "{post}");
}

#[test]
fn a_smudge_filter_does_not_run() {
    let repo = Planted::new();
    repo.set("filter.x.smudge", &repo.command());
    repo.attribute("*.t filter=x");
    repo.exercise(&[]);
}

#[test]
fn a_process_filter_does_not_run() {
    let repo = Planted::new();
    repo.set("filter.x.process", &repo.command());
    repo.set("filter.x.required", "true");
    repo.attribute("*.t filter=x");
    repo.exercise(&[]);
}

#[test]
fn a_filter_from_an_included_file_with_an_odd_name_does_not_run() {
    let repo = Planted::new();
    let included = repo.base.join("included");
    let name = "o.dd = \"name\"";
    git(
        &repo.base,
        &[
            "config",
            "-f",
            included.to_str().unwrap(),
            &format!("filter.{name}.clean"),
            &repo.command(),
        ],
    );
    repo.set("include.path", included.to_str().unwrap());
    fs::write(
        repo.root.join(".git/info/attributes"),
        format!("*.t filter={name}\n"),
    )
    .unwrap();
    // An attribute value ends at a blank, so also plant one that can apply.
    git(
        &repo.base,
        &[
            "config",
            "-f",
            included.to_str().unwrap(),
            "filter.in=c.clean",
            &repo.command(),
        ],
    );
    repo.attribute("a.t filter=in=c");
    repo.exercise(&[]);
}

/// A submodule with its own filter, and inside it another one with another.
fn with_submodules(repo: &Planted, depth: usize) {
    let inner = repo.base.join("inner");
    repository(&inner);
    if depth == 2 {
        let innermost = repo.base.join("innermost");
        repository(&innermost);
        git(
            &inner,
            &[
                "submodule",
                "add",
                "-q",
                innermost.to_str().unwrap(),
                "deep",
            ],
        );
        git(&inner, &["commit", "-qm", "deep"]);
    }
    git(
        &repo.root,
        &["submodule", "add", "-q", inner.to_str().unwrap(), "sub"],
    );
    git(
        &repo.root,
        &["submodule", "update", "-q", "--init", "--recursive"],
    );
    git(&repo.root, &["commit", "-qm", "sub"]);
    let dir = if depth == 2 {
        repo.root.join("sub/deep")
    } else {
        repo.root.join("sub")
    };
    git(
        &dir,
        &[
            "config",
            &format!("filter.inner{depth}.clean"),
            &repo.command(),
        ],
    );
    fs::write(
        dir.join(".gitattributes"),
        format!("*.t filter=inner{depth}\n"),
    )
    .unwrap();
    // Same size, so a status has to read the content.
    fs::write(dir.join("a.t"), b"uno\n").unwrap();
}

#[test]
fn a_submodule_filter_does_not_run() {
    let repo = Planted::new();
    with_submodules(&repo, 1);
    repo.exercise(&[]);
}

#[test]
fn a_nested_submodule_filter_does_not_run() {
    let repo = Planted::new();
    with_submodules(&repo, 2);
    repo.exercise(&[]);
}

#[test]
fn an_external_diff_does_not_run() {
    let repo = Planted::new();
    let program = repo.base.join("external");
    repo.script(&program);
    let program = program.to_str().unwrap().to_string();
    repo.set("diff.external", &program);
    repo.set("diff.x.command", &program);
    repo.attribute("*.t diff=x");
    repo.exercise(&[("GIT_EXTERNAL_DIFF", &program)]);
}

#[test]
fn a_textconv_does_not_run() {
    let repo = Planted::new();
    repo.set("diff.x.textconv", &repo.command());
    repo.set("diff.x.cachetextconv", "true");
    repo.attribute("*.t diff=x");
    repo.exercise(&[]);
}

#[test]
fn a_filesystem_monitor_does_not_run() {
    let repo = Planted::new();
    let program = repo.base.join("monitor");
    repo.script(&program);
    repo.set("core.fsmonitor", program.to_str().unwrap());
    repo.exercise(&[]);
}

#[test]
fn hooks_do_not_run() {
    let repo = Planted::new();
    let hooks = repo.base.join("hooks");
    fs::create_dir(&hooks).unwrap();
    for name in ["reference-transaction", "post-index-change", "pre-auto-gc"] {
        repo.script(&hooks.join(name));
        repo.script(&repo.root.join(".git/hooks").join(name));
    }
    repo.exercise(&[]);
    repo.set("core.hooksPath", hooks.to_str().unwrap());
    let args = [
        "capture-pre",
        "--run-id",
        "r",
        "--step-key",
        "s",
        "--turn",
        "1",
    ];
    assert_eq!(repo.run(&args, &[]).0, 0);
    assert!(!repo.marker().exists());
}

/// Git 2.54 and later run hooks named in the configuration.
#[test]
fn configured_hooks_do_not_run() {
    let repo = Planted::new();
    for event in ["reference-transaction", "post-index-change"] {
        repo.set(&format!("hook.{event}-x.command"), &repo.command());
        repo.set(&format!("hook.{event}-x.event"), event);
    }
    repo.exercise(&[]);
}

/// Without this, a missing object would be fetched from a "promisor" remote,
/// which runs whatever its URL, SSH command or credential helper says.
#[test]
fn a_missing_object_is_not_fetched() {
    let repo = Planted::new();
    let program = repo.base.join("transport");
    repo.script(&program);
    let program = program.to_str().unwrap();
    repo.set("core.repositoryformatversion", "1");
    repo.set("extensions.partialclone", "origin");
    repo.set("remote.origin.promisor", "true");
    repo.set("remote.origin.url", &format!("ext::{program}"));
    repo.set("protocol.ext.allow", "always");
    repo.set("core.sshCommand", program);
    repo.set("core.askPass", program);
    repo.set("core.gitProxy", program);
    repo.set("credential.helper", &format!("!{program}"));
    let tree = git(&repo.root, &["rev-parse", "HEAD^{tree}"]);
    let absent = "1".repeat(40);
    for url in [
        format!("ext::{program}"),
        "ssh://host.invalid/x".into(),
        "git://host.invalid/x".into(),
    ] {
        repo.set("remote.origin.url", &url);
        let args = [
            "diff-verify",
            "--pre-tree",
            &tree,
            "--post-tree",
            &absent,
            "--max-bytes",
            "100",
        ];
        assert_eq!(repo.run(&args, &[]).0, 14);
        assert!(!repo.marker().exists(), "a fetch ran for {url}");
    }
}

#[test]
fn a_pager_and_an_editor_do_not_run() {
    let repo = Planted::new();
    let program = repo.base.join("pager");
    repo.script(&program);
    let program = program.to_str().unwrap().to_string();
    for key in [
        "core.pager",
        "core.editor",
        "sequence.editor",
        "interactive.diffFilter",
    ] {
        repo.set(key, &program);
    }
    repo.set("pager.diff-tree", &program);
    repo.exercise(&[("GIT_PAGER", &program), ("GIT_EDITOR", &program)]);
}

#[test]
fn an_unchanged_filtered_file_is_stored_as_it_is_on_disk() {
    let repo = Planted::new();
    repo.set("filter.x.clean", "sed s/real/pointer/");
    repo.attribute("*.t filter=x");
    fs::write(repo.root.join("a.t"), b"real\n").unwrap();
    git(&repo.root, &["add", "-A"]);
    git(&repo.root, &["commit", "-qm", "filtered"]);
    assert_eq!(git(&repo.root, &["cat-file", "blob", ":a.t"]), "pointer");
    let args = [
        "capture-pre",
        "--run-id",
        "r",
        "--step-key",
        "s",
        "--turn",
        "0",
    ];
    let (code, out) = repo.run(&args, &[]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(repo.blob(&out["tree_sha"], "a.t"), "real");
}

/// Waits for the tool's temporary directory, then does `act`: something that
/// keeps running while a capture does.
/// Does `act` once the tool has made a temporary directory, which is under the
/// state directory the runs here are given.
fn during_a_capture(
    repo: &Planted,
    act: impl FnOnce() + Send + 'static,
) -> std::thread::JoinHandle<()> {
    let state = repo.base.join("state");
    std::thread::spawn(move || {
        for _ in 0..200_000 {
            let started = fs::read_dir(&state)
                .into_iter()
                .flatten()
                .flatten()
                .any(|worktree| {
                    fs::read_dir(worktree.path().join("tmp"))
                        .into_iter()
                        .flatten()
                        .flatten()
                        .any(|e| e.path().is_dir())
                });
            if started {
                return act();
            }
            std::thread::sleep(std::time::Duration::from_micros(100));
        }
        panic!("the capture never started");
    })
}

/// Enough files that a capture is still running when the watcher acts.
fn many_files(repo: &Planted) {
    for n in 0..3000 {
        fs::write(repo.root.join(format!("f{n:04}")), format!("{n}\n")).unwrap();
    }
}

#[test]
fn a_filter_added_while_a_capture_runs_does_not_run() {
    let repo = Planted::new();
    many_files(&repo);
    repo.attribute("* filter=late");
    let config = repo.root.join(".git/config");
    let added = format!("[filter \"late\"]\n\tclean = {:?}\n", repo.command());
    let watcher = during_a_capture(&repo, move || {
        let mut file = fs::File::options().append(true).open(config).unwrap();
        std::io::Write::write_all(&mut file, added.as_bytes()).unwrap();
    });
    let args = [
        "capture-pre",
        "--run-id",
        "r",
        "--step-key",
        "s",
        "--turn",
        "0",
    ];
    let (code, out) = repo.run(&args, &[]);
    watcher.join().unwrap();
    assert_eq!(code, 0, "{out}");
    assert!(
        !repo.marker().exists(),
        "a filter added during the capture ran"
    );
}

#[test]
fn exit_21_when_the_real_index_changes_while_a_capture_runs() {
    let repo = Planted::new();
    many_files(&repo);
    let index = repo.root.join(".git/index");
    let watcher = during_a_capture(&repo, move || {
        let mut file = fs::File::options().append(true).open(index).unwrap();
        std::io::Write::write_all(&mut file, b"x").unwrap();
    });
    let args = [
        "capture-pre",
        "--run-id",
        "r",
        "--step-key",
        "s",
        "--turn",
        "0",
    ];
    let code = repo.run(&args, &[]).0;
    watcher.join().unwrap();
    assert_eq!(code, 21);
}

/// An index entry is not content: with borrowed objects it could put another
/// repository's file into the patch.
#[test]
fn an_index_entry_cannot_bring_in_another_repositorys_content() {
    let repo = Planted::new();
    let private = repo.base.join("private");
    repository(&private);
    fs::write(private.join("secret"), b"TOP SECRET\n").unwrap();
    let blob = git(&private, &["hash-object", "-w", "secret"]);
    let capture = |phase: &str| {
        let args = [phase, "--run-id", "r", "--step-key", "s", "--turn", "0"];
        let (code, out) = repo.run(&args, &[]);
        assert_eq!(code, 0, "{out}");
        out
    };
    let pre = capture("capture-pre");
    let objects = private.join(".git/objects");
    let alternates = repo.root.join(".git/objects/info/alternates");
    fs::write(alternates, format!("{}\n", objects.display())).unwrap();
    let entry = format!("100644,{blob},stolen");
    git(
        &repo.root,
        &["update-index", "--add", "--cacheinfo", &entry],
    );
    git(&repo.root, &["update-index", "--skip-worktree", "stolen"]);
    let post = capture("capture-post");
    assert_eq!(post["tree_sha"], pre["tree_sha"], "{post}");
    assert!(gaps(&post).contains(&"skip_worktree_files:1"), "{post}");
}

/// Neither an entry's object id nor its cached stat data stands for the file.
#[test]
fn a_forged_index_entry_cannot_hide_an_edit() {
    let repo = Planted::new();
    let capture = |phase: &str| {
        let args = [phase, "--run-id", "r", "--step-key", "s", "--turn", "0"];
        let (code, out) = repo.run(&args, &[]);
        assert_eq!(code, 0, "{out}");
        out
    };
    let pre = capture("capture-pre");
    let old = git(&repo.root, &["rev-parse", ":a.t"]);
    let file = repo.root.join("a.t");
    fs::write(&file, b"two\n").unwrap();
    let handle = fs::File::options().write(true).open(&file).unwrap();
    handle.set_modified(std::time::UNIX_EPOCH).unwrap();
    git(&repo.root, &["add", "a.t"]);
    let new = git(&repo.root, &["rev-parse", ":a.t"]);
    // The old id over the new stat data; Git does not check the trailing sum.
    let bytes = |id: &str| -> Vec<u8> {
        (0..id.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&id[i..i + 2], 16).unwrap())
            .collect()
    };
    let index = repo.root.join(".git/index");
    let mut content = fs::read(&index).unwrap();
    let at = content.windows(20).position(|w| w == bytes(&new)).unwrap();
    content[at..at + 20].copy_from_slice(&bytes(&old));
    fs::write(&index, content).unwrap();
    assert_eq!(git(&repo.root, &["rev-parse", ":a.t"]), old);
    let post = capture("capture-post");
    assert_eq!(repo.blob(&post["tree_sha"], "a.t"), "two");
    assert_ne!(post["tree_sha"], pre["tree_sha"]);
}

#[test]
fn a_directory_turned_into_a_link_brings_nothing_from_outside() {
    let repo = Planted::new();
    fs::create_dir(repo.root.join("d")).unwrap();
    fs::write(repo.root.join("d/f"), b"inside\n").unwrap();
    git(&repo.root, &["add", "-A"]);
    let outside = repo.base.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("f"), b"outside\n").unwrap();
    fs::remove_dir_all(repo.root.join("d")).unwrap();
    std::os::unix::fs::symlink(&outside, repo.root.join("d")).unwrap();
    let args = [
        "capture-pre",
        "--run-id",
        "r",
        "--step-key",
        "s",
        "--turn",
        "0",
    ];
    let (code, out) = repo.run(&args, &[]);
    assert_eq!(code, 0, "{out}");
    let tree = out["tree_sha"].as_str().unwrap();
    let files = git(&repo.root, &["ls-tree", "-r", "--name-only", tree]);
    assert_eq!(files, "a.t\nd");
}

#[test]
fn a_tracked_file_that_is_also_ignored_is_captured() {
    let repo = Planted::new();
    fs::write(repo.root.join(".gitignore"), b"a.t\n").unwrap();
    fs::write(repo.root.join("a.t"), b"two\n").unwrap();
    fs::set_permissions(repo.root.join("a.t"), fs::Permissions::from_mode(0o755)).unwrap();
    let args = [
        "capture-pre",
        "--run-id",
        "r",
        "--step-key",
        "s",
        "--turn",
        "0",
    ];
    let (code, out) = repo.run(&args, &[]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(repo.blob(&out["tree_sha"], "a.t"), "two");
    let tree = out["tree_sha"].as_str().unwrap();
    assert!(git(&repo.root, &["ls-tree", tree, "a.t"]).starts_with("100755 "));
}

fn capture(repo: &Planted, phase: &str, turn: &str) -> Value {
    let args = [phase, "--run-id", "r", "--step-key", "s", "--turn", turn];
    let (code, out) = repo.run(&args, &[]);
    assert_eq!(code, 0, "{phase}: {out}");
    out
}

fn verify(repo: &Planted, pre: &Value, post: &Value) -> (i32, Value) {
    let args = [
        "diff-verify",
        "--pre-tree",
        pre["tree_sha"].as_str().unwrap(),
        "--post-tree",
        post["tree_sha"].as_str().unwrap(),
        "--max-bytes",
        "100000",
    ];
    repo.run(&args, &[])
}

/// The contained program can write all of `.git`, so nothing of the tool's may
/// be there to be rewritten while it is in use.
#[test]
fn nothing_of_the_tools_own_is_inside_the_git_directory() {
    fn configs(dir: &Path, found: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                configs(&path, found);
            } else if path.ends_with("git/config") {
                found.push(path);
            }
        }
    }
    let repo = Planted::new();
    many_files(&repo);
    repo.attribute("* filter=late");
    let added = format!("[filter \"late\"]\n\tclean = {:?}\n", repo.command());
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (git_dir, stop) = (repo.root.join(".git"), done.clone());
    let watcher = std::thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            for entry in fs::read_dir(&git_dir).unwrap().flatten() {
                if !entry.file_name().to_string_lossy().starts_with("rsia-") {
                    continue;
                }
                let mut found = Vec::new();
                configs(&entry.path(), &mut found);
                for config in &found {
                    if let Ok(mut file) = fs::File::options().append(true).open(config) {
                        let _ = std::io::Write::write_all(&mut file, added.as_bytes());
                        return true;
                    }
                }
            }
        }
        false
    });
    capture(&repo, "capture-pre", "0");
    done.store(true, Ordering::Relaxed);
    assert!(
        !watcher.join().unwrap(),
        "the tool's configuration was in .git"
    );
    assert!(!repo.marker().exists(), "a configured command ran");
}

/// `git diff-tree` reads a file instead of the object where the real index says
/// that they agree.
#[test]
fn a_forged_index_does_not_empty_the_patch() {
    let repo = Planted::new();
    let pre = capture(&repo, "capture-pre", "0");
    let old = git(&repo.root, &["rev-parse", ":a.t"]);
    let file = repo.root.join("a.t");
    fs::write(&file, b"two\n").unwrap();
    let handle = fs::File::options().write(true).open(&file).unwrap();
    handle.set_modified(std::time::UNIX_EPOCH).unwrap();
    git(&repo.root, &["add", "a.t"]);
    let new = git(&repo.root, &["rev-parse", ":a.t"]);
    let bytes = |id: &str| -> Vec<u8> {
        (0..id.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&id[i..i + 2], 16).unwrap())
            .collect()
    };
    let index = repo.root.join(".git/index");
    let mut content = fs::read(&index).unwrap();
    let at = content.windows(20).position(|w| w == bytes(&new)).unwrap();
    content[at..at + 20].copy_from_slice(&bytes(&old));
    fs::write(&index, content).unwrap();
    let post = capture(&repo, "capture-post", "0");
    let (code, out) = verify(&repo, &pre, &post);
    assert_eq!(code, 0, "{out}");
    let patch = out["unified_patch"].as_str().unwrap();
    assert!(patch.contains("\n-one\n+two\n"), "{out}");
}

/// Neither attributes nor configuration convert: the tree holds what is on disk
/// and the patch shows it.
#[test]
fn no_attribute_changes_a_byte() {
    let repo = Planted::new();
    repo.set("core.autocrlf", "true");
    repo.attribute("*.txt text eol=lf ident\n*.u text working-tree-encoding=UTF-16LE\n*.t -diff");
    let files: [(&str, &[u8]); 3] = [
        ("crlf.txt", b"one\r\ntwo\n"),
        ("id.txt", b"$Id: hidden words $\n"),
        ("odd.u", b"\xff\xfe\x00"),
    ];
    for (name, content) in files {
        fs::write(repo.root.join(name), content).unwrap();
    }
    let pre = capture(&repo, "capture-pre", "0");
    for (name, content) in files {
        let object = format!("{}:{name}", pre["tree_sha"].as_str().unwrap());
        let size = git(&repo.root, &["cat-file", "-s", &object]);
        assert_eq!(size, content.len().to_string(), "{name}");
    }
    assert_eq!(gaps(&pre), Vec::<&str>::new());
    fs::write(repo.root.join("a.t"), b"two\n").unwrap();
    let post = capture(&repo, "capture-post", "0");
    let (code, out) = verify(&repo, &pre, &post);
    assert_eq!(code, 0, "{out}");
    let patch = out["unified_patch"].as_str().unwrap();
    assert!(patch.contains("\n-one\n+two\n"), "{out}");
}

#[test]
fn an_old_git_is_refused_before_anything_is_done() {
    let repo = Planted::new();
    let bin = repo.base.join("bin");
    fs::create_dir(&bin).unwrap();
    let body = format!(
        "#!/bin/sh\n[ \"$1\" = version ] && {{ echo git version 2.40.1; exit 0; }}\ntouch {:?}\nexit 1\n",
        repo.marker()
    );
    fs::write(bin.join("git"), body).unwrap();
    fs::set_permissions(bin.join("git"), fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let args = [
        "capture-pre",
        "--run-id",
        "r",
        "--step-key",
        "s",
        "--turn",
        "0",
    ];
    let (code, out) = repo.run(&args, &[("PATH", &path)]);
    assert_eq!(code, 1, "{out}");
    assert!(!repo.marker().exists(), "Git was used");
}

/// What Git is told to ignore or to overlook is as it was before the turn.
#[test]
fn rules_changed_during_the_turn_hide_nothing() {
    let repo = Planted::new();
    let pre = capture(&repo, "capture-pre", "0");
    fs::write(repo.root.join(".git/info/exclude"), b"new\n").unwrap();
    repo.set("core.filemode", "false");
    fs::write(repo.root.join("new"), b"new\n").unwrap();
    fs::set_permissions(repo.root.join("a.t"), fs::Permissions::from_mode(0o755)).unwrap();
    let post = capture(&repo, "capture-post", "0");
    let tree = post["tree_sha"].as_str().unwrap();
    assert_eq!(repo.blob(&post["tree_sha"], "new"), "new");
    assert!(git(&repo.root, &["ls-tree", tree, "a.t"]).starts_with("100755 "));
    assert_ne!(post["tree_sha"], pre["tree_sha"]);
}

#[test]
fn a_file_dropped_from_the_index_and_then_ignored_stays_captured() {
    let repo = Planted::new();
    fs::write(repo.root.join(".gitignore"), b"a.t\n").unwrap();
    capture(&repo, "capture-pre", "0");
    git(&repo.root, &["rm", "-q", "--cached", "a.t"]);
    fs::write(repo.root.join("a.t"), b"two\n").unwrap();
    let post = capture(&repo, "capture-post", "0");
    assert_eq!(repo.blob(&post["tree_sha"], "a.t"), "two");
}

/// A loose object can be rewritten under its name; a patch is not built on one.
#[test]
fn a_rewritten_object_is_not_believed() {
    let repo = Planted::new();
    let pre = capture(&repo, "capture-pre", "0");
    fs::write(repo.root.join("a.t"), b"two\n").unwrap();
    let post = capture(&repo, "capture-post", "0");
    let object = |content: &[u8]| {
        fs::write(repo.base.join("other"), content).unwrap();
        let other = repo.base.join("other").display().to_string();
        let id = git(&repo.root, &["hash-object", "-w", &other]);
        repo.root.join(".git/objects").join(&id[..2]).join(&id[2..])
    };
    let (old, forged) = (object(b"one\n"), object(b"innocent\n"));
    fs::remove_file(&old).unwrap();
    fs::copy(forged, &old).unwrap();
    let (code, out) = verify(&repo, &pre, &post);
    assert_eq!(code, 14, "{out}");
}

#[test]
fn a_state_directory_inside_the_worktree_is_refused() {
    let repo = Planted::new();
    let state = repo.root.join("state").display().to_string();
    let args = [
        "capture-pre",
        "--run-id",
        "r",
        "--step-key",
        "s",
        "--turn",
        "0",
    ];
    let (code, out) = repo.run(&args, &[("RSIA_CHECKPOINT_STATE_DIR", &state)]);
    assert_eq!(code, 1, "{out}");
    assert_eq!(git(&repo.root, &["for-each-ref", "refs/rsia"]), "");
}

/// Deleting the ref does not let a later run stand in for what the turn began
/// with.
#[test]
fn a_recorded_pre_is_not_replaced() {
    let repo = Planted::new();
    capture(&repo, "capture-pre", "0");
    git(
        &repo.root,
        &["update-ref", "-d", "refs/rsia/checkpoints/r/s/0/pre"],
    );
    let args = [
        "capture-pre",
        "--run-id",
        "r",
        "--step-key",
        "s",
        "--turn",
        "0",
    ];
    let (code, out) = repo.run(&args, &[]);
    assert_eq!(code, 11, "{out}");
}

#[test]
fn a_filter_added_while_a_rollback_runs_does_not_run() {
    let repo = Planted::new();
    many_files(&repo);
    repo.attribute("* filter=late");
    let capture = |phase: &str| {
        let args = [phase, "--run-id", "r", "--step-key", "s", "--turn", "0"];
        let (code, out) = repo.run(&args, &[]);
        assert_eq!(code, 0, "{out}");
        out
    };
    let pre = capture("capture-pre");
    for n in 0..3000 {
        fs::write(repo.root.join(format!("f{n:04}")), "turn\n").unwrap();
    }
    let post = capture("capture-post");
    let config = repo.root.join(".git/config");
    let added = format!("[filter \"late\"]\n\tsmudge = {:?}\n", repo.command());
    let watcher = during_a_capture(&repo, move || {
        let mut file = fs::File::options().append(true).open(config).unwrap();
        std::io::Write::write_all(&mut file, added.as_bytes()).unwrap();
    });
    let field = |value: &Value| value.as_str().unwrap().to_string();
    let (code, out) = repo.run(
        &[
            "rollback",
            "--pre-ref",
            &field(&pre["ref"]),
            "--expected-post-ref",
            &field(&post["ref"]),
            "--expected-index-sha256",
            &field(&post["real_index_sha256"]),
            "--expected-head",
            &field(&post["head_sha"]),
            "--expected-branch",
            &field(&post["branch_ref"]),
            "--expected-worktree-state-sha256",
            &field(&post["worktree_state_sha256"]),
        ],
        &[],
    );
    watcher.join().unwrap();
    assert_eq!(code, 0, "{out}");
    assert!(
        !repo.marker().exists(),
        "a filter added during the rollback ran"
    );
}

/// Where a worktree's temporary directories go.
fn temporary(repo: &Planted) -> PathBuf {
    let entry = fs::read_dir(repo.base.join("state"))
        .unwrap()
        .next()
        .unwrap();
    entry.unwrap().path().join("tmp")
}

/// The system's temporary directory is where many sandboxes let a contained
/// program write.
#[test]
fn the_systems_temporary_directory_is_not_used() {
    let repo = Planted::new();
    let inside = repo.root.display().to_string();
    let args = [
        "capture-pre",
        "--run-id",
        "r",
        "--step-key",
        "s",
        "--turn",
        "0",
    ];
    let (code, out) = repo.run(&args, &[("TMPDIR", &inside)]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(gaps(&out), Vec::<&str>::new());
}

#[test]
fn what_a_killed_run_left_is_removed_by_the_next_one() {
    let repo = Planted::new();
    capture(&repo, "capture-pre", "0");
    let left = temporary(&repo).join(format!("rsia-checkpoint-{}", "0".repeat(32)));
    let other = temporary(&repo).join("rsia-checkpoint-notes");
    for dir in [&left, &other] {
        fs::create_dir(dir).unwrap();
        fs::write(dir.join("f"), b"x").unwrap();
    }
    // Held while another run is under way: nothing of its is taken.
    let lock = fs::File::open(temporary(&repo).join("lock")).unwrap();
    lock.lock_shared().unwrap();
    capture(&repo, "capture-pre", "1");
    assert!(left.exists());
    lock.unlock().unwrap();
    capture(&repo, "capture-pre", "2");
    assert!(!left.exists(), "left behind");
    assert!(other.exists(), "not a name the tool makes");
}

/// A repository that says it does not see the executable bit is not believed.
#[test]
fn an_executable_bit_is_seen_whatever_the_repository_says() {
    let repo = Planted::new();
    repo.set("core.filemode", "false");
    let pre = capture(&repo, "capture-pre", "0");
    fs::set_permissions(repo.root.join("a.t"), fs::Permissions::from_mode(0o755)).unwrap();
    let post = capture(&repo, "capture-post", "0");
    assert_ne!(post["tree_sha"], pre["tree_sha"]);
}

/// Nor one that says names differing in case are one, where they are two.
#[test]
fn a_second_spelling_of_a_name_is_seen_whatever_the_repository_says() {
    let repo = Planted::new();
    repo.set("core.ignorecase", "true");
    let pre = capture(&repo, "capture-pre", "0");
    fs::write(repo.root.join("A.T"), b"new\n").unwrap();
    let post = capture(&repo, "capture-post", "0");
    assert_ne!(post["tree_sha"], pre["tree_sha"]);
    assert_eq!(repo.blob(&post["tree_sha"], "A.T"), "new");
}
