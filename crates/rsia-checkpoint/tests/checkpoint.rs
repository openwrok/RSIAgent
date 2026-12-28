//! The `rsia-checkpoint` binary against real Git repositories (A1-04, this crate's part).

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::SystemTime;

use serde_json::Value;
use sha2::{Digest, Sha256};

struct Repo {
    base: PathBuf,
    root: PathBuf,
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn scratch() -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let number = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("rsia-cp-test-{}-{number}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn git_in(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "protocol.file.allow=always"])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@example.invalid")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@example.invalid")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

fn sha(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

impl Repo {
    /// A repository with one commit holding `a.txt`.
    fn new() -> Repo {
        let base = scratch();
        let root = base.join("work");
        fs::create_dir(&root).unwrap();
        let repo = Repo { base, root };
        repo.git(&["init", "-q", "-b", "main"]);
        repo.write("a.txt", b"one\n");
        repo.git(&["add", "a.txt"]);
        repo.git(&["commit", "-qm", "first"]);
        repo
    }

    fn git(&self, args: &[&str]) -> String {
        git_in(&self.root, args)
    }

    fn write(&self, name: &str, bytes: &[u8]) {
        let path = self.root.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    /// Everything capture must not change: files, index bytes, HEAD and refs.
    fn untouched(&self) -> Vec<String> {
        let mut state = Vec::new();
        walk(&self.root, &mut state);
        state.push(sha(
            &fs::read(self.root.join(".git/index")).unwrap_or_default()
        ));
        state.push(fs::read_to_string(self.root.join(".git/HEAD")).unwrap());
        state.push(self.git(&[
            "for-each-ref",
            "--exclude=refs/rsia",
            "--format=%(refname) %(objectname)",
        ]));
        state
    }

    fn run(&self, args: &[&str]) -> (i32, Value) {
        run_at(&self.root, args, &[])
    }

    fn capture(&self, phase: &str, turn: &str) -> (i32, Value) {
        self.run(&[
            phase,
            "--run-id",
            "run-1",
            "--step-key",
            "step",
            "--turn",
            turn,
        ])
    }

    fn captured(&self, phase: &str, turn: &str) -> Value {
        let (code, out) = self.capture(phase, turn);
        assert_eq!(code, 0, "{out}");
        out
    }

    fn files(&self, tree: &Value) -> String {
        self.git(&["ls-tree", "-r", "--name-only", tree.as_str().unwrap()])
    }

    fn diff(&self, pre: &Value, post: &Value, max: &str) -> (i32, Value) {
        self.run(&[
            "diff-verify",
            "--pre-tree",
            pre.as_str().unwrap(),
            "--post-tree",
            post.as_str().unwrap(),
            "--max-bytes",
            max,
        ])
    }
}

fn walk(dir: &Path, state: &mut Vec<String>) {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    entries.sort();
    for path in entries {
        if path.file_name() == Some(OsStr::new(".git")) {
            continue;
        }
        let meta = fs::symlink_metadata(&path).unwrap();
        if meta.is_dir() {
            walk(&path, state);
        } else if meta.is_symlink() {
            state.push(format!("{path:?} -> {:?}", fs::read_link(&path).unwrap()));
        } else {
            state.push(format!(
                "{path:?} {:o} {}",
                meta.permissions().mode(),
                sha(&fs::read(&path).unwrap())
            ));
        }
    }
}

fn run_at(worktree: &Path, args: &[&str], env: &[(&str, &OsStr)]) -> (i32, Value) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rsia-checkpoint"));
    command
        .arg(args[0])
        .arg("--worktree")
        .arg(worktree)
        .args(&args[1..]);
    command
        .env("RSIA_CHECKPOINT_STATE_DIR", worktree.join("../rsia-state"))
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null");
    command.envs(env.iter().copied()).stdin(Stdio::null());
    let output = command.output().unwrap();
    let code = output.status.code().unwrap();
    let out = if output.stdout.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&output.stdout).unwrap()
    };
    (code, out)
}

#[test]
fn capture_records_the_worktree_and_leaves_the_user_state_alone() {
    let repo = Repo::new();
    repo.write("a.txt", b"staged\n");
    repo.git(&["add", "a.txt"]);
    repo.write("a.txt", b"unstaged\n");
    repo.write("dir/new file.txt", b"untracked\n");
    repo.write(".gitignore", b"*.log\n");
    repo.write("x.log", b"ignored\n");
    repo.write("y.log", b"ignored\n");
    let before = repo.untouched();
    let out = repo.captured("capture-pre", "0");
    assert_eq!(repo.untouched(), before);
    assert_eq!(out["schema"], "rsia.checkpoint.v1");
    assert_eq!(out["ref"], "refs/rsia/checkpoints/run-1/step/0/pre");
    assert_eq!(out["branch_ref"], "refs/heads/main");
    assert_eq!(out["head_sha"], repo.git(&["rev-parse", "HEAD"]));
    assert_eq!(
        repo.git(&["rev-parse", out["ref"].as_str().unwrap()]),
        out["tree_sha"]
    );
    assert_eq!(
        repo.files(&out["tree_sha"]),
        ".gitignore\na.txt\ndir/new file.txt"
    );
    let tree = out["tree_sha"].as_str().unwrap();
    assert_eq!(
        repo.git(&["cat-file", "blob", &format!("{tree}:a.txt")]),
        "unstaged"
    );
    assert_eq!(
        out["real_index_sha256"],
        sha(&fs::read(repo.root.join(".git/index")).unwrap())
    );
    assert_eq!(out["gap_reasons"], serde_json::json!(["ignored_files:2"]));
    let leftovers: Vec<_> = fs::read_dir(repo.root.join(".git"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with("rsia-"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[test]
fn the_two_state_digests_follow_what_they_cover() {
    let repo = Repo::new();
    let first = repo.captured("capture-pre", "0");
    repo.write(".git/info/exclude", b"skip\n");
    repo.write("skip", b"ignored files do not count\n");
    let same = repo.captured("capture-pre", "1");
    assert_eq!(
        first["worktree_state_sha256"],
        same["worktree_state_sha256"]
    );
    repo.write("a.txt", b"two\n");
    let edited = repo.captured("capture-pre", "2");
    assert_ne!(
        first["worktree_state_sha256"],
        edited["worktree_state_sha256"]
    );
    assert_eq!(first["staged_state_sha256"], edited["staged_state_sha256"]);
    repo.git(&["add", "a.txt"]);
    let staged = repo.captured("capture-pre", "3");
    assert_ne!(first["staged_state_sha256"], staged["staged_state_sha256"]);
    assert_eq!(
        edited["worktree_state_sha256"],
        staged["worktree_state_sha256"]
    );
}

#[test]
fn modes_and_symlinks_are_recorded_and_links_are_not_followed() {
    let repo = Repo::new();
    fs::write(repo.base.join("outside"), b"secret\n").unwrap();
    symlink("../outside", repo.root.join("link")).unwrap();
    let first = repo.captured("capture-pre", "0");
    let tree = first["tree_sha"].as_str().unwrap();
    assert!(repo.git(&["ls-tree", tree, "link"]).starts_with("120000 "));
    assert_eq!(
        repo.git(&["cat-file", "blob", &format!("{tree}:link")]),
        "../outside"
    );
    fs::write(repo.base.join("outside"), b"changed\n").unwrap();
    let same = repo.captured("capture-pre", "1");
    assert_eq!(
        first["worktree_state_sha256"],
        same["worktree_state_sha256"]
    );
    fs::set_permissions(repo.root.join("a.txt"), fs::Permissions::from_mode(0o755)).unwrap();
    let executable = repo.captured("capture-pre", "2");
    assert_ne!(
        first["worktree_state_sha256"],
        executable["worktree_state_sha256"]
    );
    let tree = executable["tree_sha"].as_str().unwrap();
    assert!(repo.git(&["ls-tree", tree, "a.txt"]).starts_with("100755 "));
}

#[test]
fn odd_file_names_and_a_large_untracked_file_are_captured() {
    let repo = Repo::new();
    for name in ["-rf", "a b", "$(touch pwned)", "quo\"te", "new\nline", "é"] {
        repo.write(name, b"x\n");
    }
    let raw = repo.root.join(OsStr::from_bytes(b"latin\xe9"));
    fs::write(raw, b"x\n").unwrap();
    repo.write("large.bin", &vec![0u8; 8 * 1024 * 1024]);
    let before = repo.untouched();
    let out = repo.captured("capture-pre", "0");
    assert_eq!(repo.untouched(), before);
    assert!(!repo.root.join("pwned").exists());
    let tree = out["tree_sha"].as_str().unwrap();
    assert_eq!(
        repo.git(&["cat-file", "-s", &format!("{tree}:large.bin")]),
        (8 * 1024 * 1024).to_string()
    );
    assert_eq!(repo.files(&out["tree_sha"]).lines().count(), 9);
}

#[test]
fn a_submodule_is_a_gitlink_with_its_dirty_state() {
    let other = Repo::new();
    let repo = Repo::new();
    let url = other.root.to_str().unwrap().to_string();
    repo.git(&["submodule", "add", "-q", &url, "sub"]);
    repo.git(&["commit", "-qm", "sub"]);
    let clean = repo.captured("capture-pre", "0");
    let tree = clean["tree_sha"].as_str().unwrap();
    assert!(repo.git(&["ls-tree", tree, "sub"]).starts_with("160000 "));
    fs::write(repo.root.join("sub/a.txt"), b"dirty\n").unwrap();
    let index = repo.root.join(".git/modules/sub/index");
    let before = fs::read(&index).unwrap();
    let dirty = repo.captured("capture-pre", "1");
    assert_eq!(fs::read(&index).unwrap(), before);
    assert_eq!(dirty["tree_sha"], clean["tree_sha"]);
    assert_ne!(
        dirty["worktree_state_sha256"],
        clean["worktree_state_sha256"]
    );
    assert_eq!(
        dirty["gap_reasons"],
        serde_json::json!(["submodule_dirty:1"])
    );
}

#[test]
fn nested_repositories_do_not_break_a_capture() {
    let repo = Repo::new();
    repo.write("empty/inside.txt", b"x\n");
    git_in(&repo.root.join("empty"), &["init", "-q"]);
    let out = repo.captured("capture-pre", "0");
    assert_eq!(repo.files(&out["tree_sha"]), "a.txt");
    assert_eq!(
        out["gap_reasons"],
        serde_json::json!(["empty_nested_repositories:1"])
    );
}

#[test]
fn assume_unchanged_does_not_hide_an_edit() {
    let repo = Repo::new();
    repo.git(&["update-index", "--assume-unchanged", "a.txt"]);
    repo.write("a.txt", b"hidden edit\n");
    let before = repo.untouched();
    let out = repo.captured("capture-pre", "0");
    assert_eq!(repo.untouched(), before);
    let tree = out["tree_sha"].as_str().unwrap();
    assert_eq!(
        repo.git(&["cat-file", "blob", &format!("{tree}:a.txt")]),
        "hidden edit"
    );
}

#[test]
fn an_edit_in_the_same_instant_as_the_index_is_seen() {
    let repo = Repo::new();
    repo.git(&["config", "core.trustctime", "false"]);
    repo.git(&["config", "core.checkStat", "minimal"]);
    let then = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
    let stamp = |name: &str| {
        let file = fs::File::options()
            .write(true)
            .open(repo.root.join(name))
            .unwrap();
        file.set_modified(then).unwrap();
    };
    stamp("a.txt");
    repo.git(&["update-index", "--refresh"]);
    stamp(".git/index");
    repo.write("a.txt", b"two\n");
    stamp("a.txt");
    let out = repo.captured("capture-pre", "0");
    let tree = out["tree_sha"].as_str().unwrap();
    assert_eq!(
        repo.git(&["cat-file", "blob", &format!("{tree}:a.txt")]),
        "two"
    );
}

#[test]
fn a_linked_worktree_and_a_detached_head_and_an_inherited_index() {
    let repo = Repo::new();
    let linked = repo.base.join("linked");
    repo.git(&[
        "worktree",
        "add",
        "-q",
        "--detach",
        linked.to_str().unwrap(),
    ]);
    fs::write(linked.join("only-here"), b"x\n").unwrap();
    let decoy = repo.base.join("decoy-index");
    let args = [
        "capture-pre",
        "--run-id",
        "r",
        "--step-key",
        "s",
        "--turn",
        "65535",
    ];
    let env: [(&str, &OsStr); 2] = [
        ("GIT_INDEX_FILE", decoy.as_os_str()),
        ("GIT_DIR", OsStr::new("/nonexistent")),
    ];
    let (code, out) = run_at(&linked, &args, &env);
    assert_eq!(code, 0, "{out}");
    assert!(!decoy.exists());
    assert_eq!(out["branch_ref"], "DETACHED");
    assert_eq!(repo.files(&out["tree_sha"]), "a.txt\nonly-here");
}

#[test]
fn a_repository_without_a_commit_or_an_index_is_captured() {
    let repo = Repo::new();
    fs::remove_dir_all(repo.root.join(".git")).unwrap();
    repo.git(&["init", "-q", "-b", "main"]);
    let out = repo.captured("capture-pre", "0");
    assert_eq!(out["head_sha"], Value::Null);
    assert_eq!(out["real_index_sha256"], sha(b""));
    assert!(!repo.root.join(".git/index").exists());
}

#[test]
fn exit_2_for_bad_arguments_with_nothing_changed() {
    let repo = Repo::new();
    let refs = repo.git(&["for-each-ref"]);
    let long = "k".repeat(129);
    for key in [
        "a:b", "a..b", "x.lock", ".x", "x.", "", "a/b", "a b", "é", &long,
    ] {
        let (code, _) = repo.run(&[
            "capture-pre",
            "--run-id",
            "r",
            "--step-key",
            key,
            "--turn",
            "0",
        ]);
        assert_eq!(code, 2, "step key {key:?}");
        let (code, _) = repo.run(&[
            "capture-pre",
            "--run-id",
            key,
            "--step-key",
            "s",
            "--turn",
            "0",
        ]);
        assert_eq!(code, 2, "run id {key:?}");
    }
    for turn in ["65536", "-1", "+1", "", "x"] {
        assert_eq!(repo.capture("capture-pre", turn).0, 2, "turn {turn:?}");
    }
    let (code, _) = repo.run(&["capture-pre", "--run-id", "r", "--turn", "0"]);
    assert_eq!(code, 2);
    let (code, _) = repo.run(&[
        "capture-pre",
        "--run-id",
        "r",
        "--run-id",
        "r",
        "--step-key",
        "s",
        "--turn",
        "0",
    ]);
    assert_eq!(code, 2);
    let (code, _) = repo.run(&["rollback"]);
    assert_eq!(code, 2);
    let (code, _) = run_at(
        &repo.base.join("missing"),
        &[
            "capture-pre",
            "--run-id",
            "r",
            "--step-key",
            "s",
            "--turn",
            "0",
        ],
        &[],
    );
    assert_eq!(code, 2);
    assert_eq!(repo.git(&["for-each-ref"]), refs);
    let longest = "k".repeat(128);
    let (code, _) = repo.run(&[
        "capture-pre",
        "--run-id",
        &longest,
        "--step-key",
        "A-1_b.c",
        "--turn",
        "0",
    ]);
    assert_eq!(code, 0);
}

#[test]
fn exit_10_outside_a_worktree() {
    let repo = Repo::new();
    let plain = repo.base.join("plain");
    fs::create_dir(&plain).unwrap();
    let args = [
        "capture-pre",
        "--run-id",
        "r",
        "--step-key",
        "s",
        "--turn",
        "0",
    ];
    assert_eq!(run_at(&plain, &args, &[]).0, 10);
    assert_eq!(run_at(&repo.root.join(".git"), &args, &[]).0, 10);
}

#[test]
fn exit_11_never_overwrites_and_exit_12_needs_the_pre_ref() {
    let repo = Repo::new();
    assert_eq!(repo.capture("capture-post", "0").0, 12);
    assert_eq!(repo.git(&["for-each-ref", "refs/rsia"]), "");
    let pre = repo.captured("capture-pre", "0");
    repo.write("a.txt", b"two\n");
    assert_eq!(repo.capture("capture-pre", "0").0, 11);
    assert_eq!(
        repo.git(&["rev-parse", pre["ref"].as_str().unwrap()]),
        pre["tree_sha"]
    );
    let post = repo.captured("capture-post", "0");
    assert_eq!(post["ref"], "refs/rsia/checkpoints/run-1/step/0/post");
    assert_eq!(repo.capture("capture-post", "0").0, 11);
}

#[test]
fn hooks_are_not_run() {
    let repo = Repo::new();
    let hook = repo.root.join(".git/hooks/reference-transaction");
    fs::write(
        &hook,
        "#!/bin/sh\ntouch \"$(git rev-parse --show-toplevel)/hooked\"\n",
    )
    .unwrap();
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
    repo.captured("capture-pre", "0");
    assert!(!repo.root.join("hooked").exists());
}

#[test]
fn diff_verify_emits_a_patch_that_replays_to_the_post_tree() {
    let repo = Repo::new();
    repo.write("gone", b"x\n");
    symlink("a.txt", repo.root.join("link")).unwrap();
    let pre = repo.captured("capture-pre", "0");
    fs::remove_file(repo.root.join("gone")).unwrap();
    fs::remove_file(repo.root.join("link")).unwrap();
    repo.write("link", b"now a file\n");
    repo.write("a.txt", b"two, no newline and trailing space \r\n ");
    repo.write("new dir/\"q\" é", b"new\n");
    repo.write("empty", b"");
    fs::set_permissions(repo.root.join("a.txt"), fs::Permissions::from_mode(0o755)).unwrap();
    let post = repo.captured("capture-post", "0");
    repo.git(&["config", "diff.noprefix", "true"]);
    repo.git(&["config", "color.diff", "always"]);
    let before = repo.untouched();
    let (code, out) = repo.diff(&pre["tree_sha"], &post["tree_sha"], "1048576");
    assert_eq!(code, 0, "{out}");
    assert_eq!(repo.untouched(), before);
    assert_eq!(out["schema"], "rsia.diff_verify.v1");
    assert_eq!(out["before_tree_sha"], pre["tree_sha"]);
    assert_eq!(out["after_tree_sha"], post["tree_sha"]);
    assert_eq!(out["binary_present"], false);
    assert_eq!(out["exact_replayable"], true);
    assert_eq!(out["gap_reasons"], serde_json::json!([]));
    let patch = out["unified_patch"].as_str().unwrap();
    assert!(patch.starts_with("diff --git "), "{patch}");
    assert_eq!(out["patch_sha256"], sha(patch.as_bytes()));
}

#[test]
fn diff_verify_reports_binary_files_and_equal_trees() {
    let repo = Repo::new();
    let pre = repo.captured("capture-pre", "0");
    let (code, out) = repo.diff(&pre["tree_sha"], &pre["tree_sha"], "1");
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["unified_patch"], "");
    assert_eq!(out["exact_replayable"], true);
    repo.write("bin", &[0, 1, 2, 255, 0]);
    let post = repo.captured("capture-post", "0");
    let (code, out) = repo.diff(&pre["tree_sha"], &post["tree_sha"], "1048576");
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["binary_present"], true);
    assert_eq!(out["exact_replayable"], true);
}

#[test]
fn diff_verify_omits_a_patch_it_cannot_hand_over_whole() {
    let repo = Repo::new();
    let pre = repo.captured("capture-pre", "0");
    repo.write("big", "line\n".repeat(400_000).as_bytes());
    let post = repo.captured("capture-post", "0");
    let (code, out) = repo.diff(&pre["tree_sha"], &post["tree_sha"], "1048576");
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["unified_patch"], "");
    assert_eq!(out["patch_sha256"], Value::Null);
    assert_eq!(out["exact_replayable"], false);
    assert_eq!(out["gap_reasons"], serde_json::json!(["patch_too_large"]));

    repo.write("big", b"latin\xe9\n");
    let latin = repo.captured("capture-pre", "1");
    let (code, out) = repo.diff(&pre["tree_sha"], &latin["tree_sha"], "1048576");
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["unified_patch"], "");
    assert_eq!(out["gap_reasons"], serde_json::json!(["patch_not_utf8"]));
    let length = |max: &str| repo.diff(&latin["tree_sha"], &pre["tree_sha"], max).1;
    assert_eq!(
        length("1")["gap_reasons"],
        serde_json::json!(["patch_too_large"])
    );
}

#[test]
fn diff_verify_exit_13_when_replay_gives_another_tree() {
    let repo = Repo::new();
    let pre = repo.captured("capture-pre", "0");
    let empty = repo.git(&["hash-object", "-w", "-t", "tree", "/dev/null"]);
    let listing = format!("040000 tree {empty}\tnothing\n");
    let mut mktree = Command::new("git")
        .arg("-C")
        .arg(&repo.root)
        .arg("mktree")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(&mut mktree.stdin.take().unwrap(), listing.as_bytes()).unwrap();
    let odd = String::from_utf8(mktree.wait_with_output().unwrap().stdout).unwrap();
    let (code, out) = repo.diff(&pre["tree_sha"], &Value::from(odd.trim()), "1048576");
    assert_eq!(code, 13, "{out}");
    assert_eq!(out["exact_replayable"], false);
    assert_eq!(out["gap_reasons"], serde_json::json!(["replay_mismatch"]));
}

#[test]
fn diff_verify_exit_14_for_missing_objects_and_2_for_bad_arguments() {
    let repo = Repo::new();
    let pre = repo.captured("capture-pre", "0");
    let tree = &pre["tree_sha"];
    let absent = Value::from("1".repeat(40));
    assert_eq!(repo.diff(&absent, tree, "100").0, 14);
    assert_eq!(repo.diff(tree, &absent, "100").0, 14);
    let commit = Value::from(repo.git(&["rev-parse", "HEAD"]));
    assert_eq!(repo.diff(tree, &commit, "100").0, 14);
    repo.write("a.txt", b"two\n");
    let post = repo.captured("capture-post", "0");
    let blob = repo.git(&[
        "rev-parse",
        &format!("{}:a.txt", post["tree_sha"].as_str().unwrap()),
    ]);
    fs::remove_file(
        repo.root
            .join(".git/objects")
            .join(&blob[..2])
            .join(&blob[2..]),
    )
    .unwrap();
    assert_eq!(repo.diff(tree, &post["tree_sha"], "100000").0, 14);

    for max in ["0", "1048577", "x"] {
        assert_eq!(repo.diff(tree, tree, max).0, 2, "max {max}");
    }
    for bad in ["HEAD", "--output=x", "abc"] {
        assert_eq!(repo.diff(&Value::from(bad), tree, "100").0, 2, "tree {bad}");
    }
    let (code, _) = repo.run(&[
        "diff-verify",
        "--pre-tree",
        tree.as_str().unwrap(),
        "--post-tree",
        tree.as_str().unwrap(),
        "--max-bytes",
        "100",
        "--redact-rules",
        "rules",
    ]);
    assert_eq!(code, 2, "redaction has no defined rule format");
}

#[test]
fn no_status_runs_inside_a_repository_that_is_not_a_registered_submodule() {
    let repo = Repo::new();
    repo.write("vendor/f.t", b"x\n");
    let inner = repo.root.join("vendor");
    git_in(&inner, &["init", "-q"]);
    git_in(&inner, &["add", "f.t"]);
    git_in(&inner, &["commit", "-qm", "inner"]);
    let marker = repo.base.join("ran");
    let filter = format!("sh -c 'touch \"{}\"; cat'", marker.display());
    git_in(&inner, &["config", "filter.run.clean", &filter]);
    repo.write("vendor/.gitattributes", b"*.t filter=run\n");
    // Same size, so a status has to read the content through the filter.
    repo.write("vendor/f.t", b"y\n");
    let out = repo.captured("capture-pre", "0");
    assert!(!marker.exists(), "a command from the inner config ran");
    let tree = out["tree_sha"].as_str().unwrap();
    assert!(
        repo.git(&["ls-tree", tree, "vendor"])
            .starts_with("160000 ")
    );
    assert_eq!(
        out["gap_reasons"],
        serde_json::json!(["nested_repositories:1", "filters_disabled:1"])
    );
}

#[test]
fn a_sparse_checkout_keeps_the_files_it_left_out() {
    let repo = Repo::new();
    repo.write("kept/k", b"k\n");
    repo.write("away/w", b"w\n");
    repo.git(&["add", "-A"]);
    repo.git(&["commit", "-qm", "two dirs"]);
    repo.git(&["sparse-checkout", "set", "kept"]);
    assert!(!repo.root.join("away/w").exists());
    let before = repo.untouched();
    let out = repo.captured("capture-pre", "0");
    assert_eq!(repo.untouched(), before);
    assert_eq!(repo.files(&out["tree_sha"]), "a.txt\nkept/k");
    assert_eq!(
        out["gap_reasons"],
        serde_json::json!(["skip_worktree_files:1"])
    );
}

/// A linked worktree (`.git` is a file there) holding `.GIT`, a second link to
/// that file, which the contained program can make.
fn linked_with_a_second_git_name(repo: &Repo) -> PathBuf {
    let linked = repo.base.join("linked");
    let path = linked.to_str().unwrap();
    repo.git(&["worktree", "add", "-q", "--detach", path]);
    fs::write(linked.join("tool.sh"), b"ok\n").unwrap();
    fs::hard_link(linked.join(".git"), linked.join(".GIT")).unwrap();
    linked
}

fn turn_args(phase: &str) -> [&str; 7] {
    [phase, "--run-id", "r", "--step-key", "s", "--turn", "0"]
}

#[test]
fn a_second_name_for_the_git_file_does_not_hide_names_that_differ_in_case() {
    let repo = Repo::new();
    let linked = linked_with_a_second_git_name(&repo);
    repo.write(".git/info/exclude", b".GIT\n");
    let (code, pre) = run_at(&linked, &turn_args("capture-pre"), &[]);
    assert_eq!(code, 0, "{pre}");
    fs::write(linked.join("A.TXT"), b"by the turn\n").unwrap();
    fs::write(linked.join("Tool.sh"), b"by the turn\n").unwrap();
    let (code, post) = run_at(&linked, &turn_args("capture-post"), &[]);
    assert_eq!(code, 0, "{post}");
    assert_eq!(
        repo.files(&post["tree_sha"]),
        "A.TXT\nTool.sh\na.txt\ntool.sh"
    );
}

#[test]
fn a_file_named_like_the_git_directory_is_refused_with_the_reason() {
    let repo = Repo::new();
    repo.write(".GIT", b"x\n");
    let output = Command::new(env!("CARGO_BIN_EXE_rsia-checkpoint"))
        .args(["capture-pre", "--worktree"])
        .arg(&repo.root)
        .args(&turn_args("capture-pre")[1..])
        .env("RSIA_CHECKPOINT_STATE_DIR", repo.base.join("rsia-state"))
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let message = String::from_utf8_lossy(&output.stderr);
    assert!(
        message.contains(".GIT") && message.contains("reads as .git"),
        "{message}"
    );
}

#[test]
fn an_ignored_file_renamed_only_in_case_is_not_taken_for_a_new_file() {
    let repo = Repo::new();
    repo.write(".git/info/exclude", b"secret.env\nDir/key\n");
    repo.write("secret.env", b"the user's\n");
    repo.write("Dir/key", b"the user's\n");
    for (turn, from, to) in [("0", "secret.env", "SECRET.ENV"), ("1", "Dir", "dir")] {
        repo.captured("capture-pre", turn);
        fs::rename(repo.root.join(from), repo.root.join(to)).unwrap();
        let (code, out) = repo.capture("capture-post", turn);
        assert_eq!(code, 1, "{out}");
        let post = format!("refs/rsia/checkpoints/run-1/step/{turn}/post");
        assert_eq!(repo.git(&["for-each-ref", &post]), "");
    }
}

#[test]
fn a_file_staged_under_two_names_fails_the_capture() {
    let repo = Repo::new();
    repo.write("d/inner", b"x\n");
    // A second spelling of `a.txt` that no directory lists, put into what the
    // temporary index answers: a file system that folds case does this itself.
    let found = Command::new("sh")
        .args(["-c", "command -v git"])
        .output()
        .unwrap();
    let git = String::from_utf8(found.stdout).unwrap();
    let bin = repo.base.join("bin");
    fs::create_dir(&bin).unwrap();
    let script = format!(
        "#!/bin/sh\n'{git}' \"$@\" || exit\ncase \"$GIT_INDEX_FILE $*\" in ?*' ls-files -z') printf 'd/../a.txt\\0';; esac\n",
        git = git.trim(),
    );
    fs::write(bin.join("git"), script).unwrap();
    fs::set_permissions(bin.join("git"), fs::Permissions::from_mode(0o755)).unwrap();
    let mut path = bin.into_os_string();
    path.push(":");
    path.push(std::env::var_os("PATH").unwrap());
    let (code, out) = run_at(&repo.root, &turn_args("capture-pre"), &[("PATH", &path)]);
    assert_eq!(code, 1, "{out}");
}
