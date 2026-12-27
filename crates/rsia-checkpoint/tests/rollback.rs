//! `rsia-checkpoint rollback`: it changes the user's files, so most of these
//! tests are about what it must leave alone.

mod common;

use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::process::Command;

use common::*;
use serde_json::Value;

/// A turn that edits, adds and deletes, beside state that must survive.
fn busy_repo() -> Repo {
    let repo = Repo::new();
    repo.write("gone.txt", b"to be deleted\n");
    repo.write("dir/kept.txt", b"kept\n");
    repo.write(".gitignore", b"*.log\n");
    repo.git(&["add", "-A"]);
    repo.git(&["commit", "-qm", "base"]);
    repo.write("a.txt", b"staged\n");
    repo.git(&["add", "a.txt"]);
    repo.write("a.txt", b"unstaged\n");
    repo.write("mine.txt", b"untracked before the turn\n");
    repo.write("build.log", b"ignored\n");
    repo
}

fn busy_turn(repo: &Repo) -> Turn {
    repo.turn(|r| {
        r.write("a.txt", b"by the turn\n");
        r.write("mine.txt", b"by the turn\n");
        r.write("new/deep/file", b"by the turn\n");
        fs::remove_file(r.root.join("gone.txt")).unwrap();
    })
}

fn assert_refused(repo: &Repo, turn: &Turn) {
    let before = repo.untouched();
    let (code, out) = repo.rollback(turn);
    assert_eq!(code, 20, "{out}");
    assert_eq!(repo.untouched(), before);
}

#[test]
fn restores_the_pre_tree_and_nothing_else() {
    let repo = busy_repo();
    let start = repo.untouched();
    let turn = busy_turn(&repo);
    let (code, out) = repo.rollback(&turn);
    assert_eq!(code, 0, "{out}");
    assert_eq!(repo.untouched(), start);
    assert!(!repo.root.join("new").exists());
    assert_eq!(out["schema"], "rsia.rollback.v1");
    assert_eq!(out["restored_tree_sha"], turn.pre["tree_sha"]);
    assert_eq!(out["verified_index_sha256"], turn.post["real_index_sha256"]);
    assert_eq!(out["verified_head_sha"], turn.post["head_sha"]);
    assert_eq!(out["verified_branch_ref"], "refs/heads/main");
    assert_eq!(repo.git(&["show", ":a.txt"]), "staged");
    // The checkpoint refs stay, so the turn's work can still be read.
    let tree = turn.post["tree_sha"].as_str().unwrap();
    assert_eq!(
        repo.git(&["cat-file", "blob", &format!("{tree}:new/deep/file")]),
        "by the turn"
    );
    // A second run finds another state than the one it was told.
    assert_refused(&repo, &turn);
}

#[test]
fn refuses_when_anything_moved_since_the_post_checkpoint() {
    type Change = fn(&Repo);
    let changes: [(&str, Change); 6] = [
        ("an edit", |r| r.write("a.txt", b"later\n")),
        ("a new file", |r| r.write("later", b"x\n")),
        ("the index", |r| drop(r.git(&["add", "mine.txt"]))),
        ("HEAD", |r| {
            drop(r.git(&["commit", "-qm", "later", "--allow-empty"]))
        }),
        ("the branch", |r| drop(r.git(&["checkout", "-qb", "other"]))),
        ("a detached head", |r| {
            drop(r.git(&["checkout", "-q", "--detach"]))
        }),
    ];
    for (what, change) in changes {
        let repo = busy_repo();
        let turn = busy_turn(&repo);
        change(&repo);
        let before = repo.untouched();
        let (code, out) = repo.rollback(&turn);
        assert_eq!(code, 20, "{what}: {out}");
        assert_eq!(repo.untouched(), before, "{what}");
    }
}

#[test]
fn refuses_wrong_expectations_and_bad_refs() {
    let repo = busy_repo();
    let turn = busy_turn(&repo);
    let before = repo.untouched();
    let run = |name: &str, value: &str| {
        let mut args = turn.args();
        let at = args.iter().position(|a| a == name).unwrap();
        args[at + 1] = value.to_string();
        let mut all = vec!["rollback"];
        all.extend(args.iter().map(String::as_str));
        repo.run(&all).0
    };
    let zeros = "0".repeat(64);
    assert_eq!(run("--expected-index-sha256", &zeros), 20);
    assert_eq!(run("--expected-worktree-state-sha256", &zeros), 20);
    assert_eq!(run("--expected-head", &"0".repeat(40)), 20);
    assert_eq!(run("--expected-branch", "refs/heads/other"), 20);
    assert_eq!(run("--expected-branch", "DETACHED"), 20);
    assert_eq!(
        run("--pre-ref", "refs/rsia/checkpoints/run-1/step/9/pre"),
        2
    );
    assert_eq!(run("--pre-ref", "refs/heads/main"), 2);
    assert_eq!(
        run(
            "--expected-post-ref",
            "refs/rsia/checkpoints/run-1/other/0/post"
        ),
        2
    );
    assert_eq!(run("--expected-index-sha256", "abc"), 2);
    assert_eq!(run("--expected-head", "HEAD"), 2);
    assert_eq!(run("--expected-branch", "main"), 2);
    assert_eq!(repo.untouched(), before);
}

#[test]
fn refuses_a_ref_that_is_not_there_or_not_the_post_of_this_state() {
    let repo = busy_repo();
    let turn = busy_turn(&repo);
    let post_ref = turn.post["ref"].as_str().unwrap().to_string();
    let pre_tree = turn.pre["tree_sha"].as_str().unwrap().to_string();
    repo.git(&["update-ref", &post_ref, &pre_tree]);
    assert_refused(&repo, &turn);
    repo.git(&["update-ref", "-d", &post_ref]);
    assert_refused(&repo, &turn);
}

#[test]
fn a_file_the_turn_stopped_ignoring_is_not_deleted() {
    let repo = Repo::new();
    repo.write(".gitignore", b".env\ncache/\n");
    repo.write(".env", b"secret\n");
    repo.write("cache/data", b"precious\n");
    let turn = repo.turn(|r| r.write(".gitignore", b"nothing\n"));
    let (code, out) = repo.rollback(&turn);
    assert_eq!(code, 0, "{out}");
    assert_eq!(repo.read(".env").as_deref(), Some("secret\n"));
    assert_eq!(repo.read("cache/data").as_deref(), Some("precious\n"));
    assert_eq!(repo.read(".gitignore").as_deref(), Some(".env\ncache/\n"));
}

#[test]
fn refuses_to_write_over_an_ignored_file() {
    // Ignored by the turn, a file of the `pre` tree is still captured, so what
    // the turn wrote is in `post` and can be replaced.
    let repo = Repo::new();
    repo.write("data", b"tracked\n");
    repo.write("conf", b"tracked\n");
    repo.git(&["add", "-A"]);
    repo.git(&["commit", "-qm", "base"]);
    let turn = repo.turn(|r| {
        r.write(".gitignore", b"data\n");
        r.git(&["rm", "-q", "--cached", "data"]);
        r.write("data", b"now ignored\n");
    });
    let (code, out) = repo.rollback(&turn);
    assert_eq!(code, 0, "{out}");
    assert_eq!(repo.read("data").as_deref(), Some("tracked\n"));
    let kept = format!("{}:data", turn.post["tree_sha"].as_str().unwrap());
    assert_eq!(repo.git(&["cat-file", "blob", &kept]), "now ignored");

    let repo = Repo::new();
    repo.write("x", b"a file\n");
    let turn = repo.turn(|r| {
        fs::remove_file(r.root.join("x")).unwrap();
        r.write("x/inside.log", b"only here\n");
        r.write(".gitignore", b"*.log\n");
    });
    assert_refused(&repo, &turn);
}

#[test]
fn refuses_a_staged_new_file_that_the_old_rules_ignore() {
    let repo = Repo::new();
    repo.write(".gitignore", b"*.log\n");
    let turn = repo.turn(|r| {
        r.write("kept.log", b"staged by the turn\n");
        r.git(&["add", "-f", "kept.log"]);
    });
    assert_refused(&repo, &turn);
}

#[test]
fn types_and_modes_change_back() {
    let repo = Repo::new();
    repo.write("file-then-dir", b"f\n");
    repo.write("dir-then-file/inner", b"i\n");
    repo.write("run.sh", b"#!/bin/sh\n");
    symlink("a.txt", repo.root.join("link-then-file")).unwrap();
    repo.write("file-then-link", b"f\n");
    fs::set_permissions(repo.root.join("a.txt"), fs::Permissions::from_mode(0o600)).unwrap();
    let start = repo.untouched();
    let turn = repo.turn(|r| {
        fs::remove_file(r.root.join("file-then-dir")).unwrap();
        r.write("file-then-dir/inner", b"x\n");
        fs::remove_dir_all(r.root.join("dir-then-file")).unwrap();
        r.write("dir-then-file", b"x\n");
        fs::set_permissions(r.root.join("run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::remove_file(r.root.join("link-then-file")).unwrap();
        r.write("link-then-file", b"x\n");
        fs::remove_file(r.root.join("file-then-link")).unwrap();
        symlink("a.txt", r.root.join("file-then-link")).unwrap();
        r.write("a.txt", b"two\n");
    });
    let (code, out) = repo.rollback(&turn);
    assert_eq!(code, 0, "{out}");
    assert_eq!(repo.untouched(), start);
}

#[test]
fn a_symlink_leading_outside_is_never_written_through() {
    let repo = Repo::new();
    repo.write("d/file", b"inside\n");
    let outside = repo.base.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("file"), b"not ours\n").unwrap();
    // The turn put a link where the directory was.
    let turn = repo.turn(|r| {
        fs::remove_dir_all(r.root.join("d")).unwrap();
        symlink(&outside, r.root.join("d")).unwrap();
    });
    let (code, out) = repo.rollback(&turn);
    assert_eq!(code, 0, "{out}");
    assert_eq!(fs::read(outside.join("file")).unwrap(), b"not ours\n");
    assert!(fs::symlink_metadata(repo.root.join("d")).unwrap().is_dir());
    assert_eq!(repo.read("d/file").as_deref(), Some("inside\n"));

    // An ignored link stands where a directory is needed.
    let repo = Repo::new();
    repo.write("d/file", b"inside\n");
    let turn = repo.turn(|r| {
        fs::remove_dir_all(r.root.join("d")).unwrap();
        r.write(".gitignore", b"d\n");
        symlink(&outside, r.root.join("d")).unwrap();
    });
    assert_refused(&repo, &turn);
    assert_eq!(fs::read(outside.join("file")).unwrap(), b"not ours\n");
}

#[test]
fn names_that_differ_only_in_case() {
    // A rename that only changes case comes back.
    let repo = Repo::new();
    repo.write("Readme", b"old\n");
    let start = repo.untouched();
    let turn = repo.turn(|r| {
        fs::remove_file(r.root.join("Readme")).unwrap();
        r.write("README", b"new\n");
    });
    assert_eq!(repo.rollback(&turn).0, 0);
    assert_eq!(repo.untouched(), start);

    // Where the two would be one file, an ignored one would be overwritten.
    let repo = Repo::new();
    repo.write("Readme", b"old\n");
    let turn = repo.turn(|r| {
        fs::remove_file(r.root.join("Readme")).unwrap();
        r.write(".gitignore", b"README\n");
        r.write("README", b"only here\n");
    });
    assert_refused(&repo, &turn);

    let repo = Repo::new();
    repo.write("Dir/one", b"1\n");
    let turn = repo.turn(|r| {
        fs::remove_dir_all(r.root.join("Dir")).unwrap();
        r.write("dir/two", b"2\n");
        r.write(".gitignore", b"dir/\n");
    });
    assert_refused(&repo, &turn);

    // Two directories to restore, neither on disk yet, that would merge.
    let repo = Repo::new();
    repo.write("Both/x", b"1\n");
    repo.write("both/y", b"2\n");
    let turn = repo.turn(|r| {
        fs::remove_dir_all(r.root.join("Both")).unwrap();
        fs::remove_dir_all(r.root.join("both")).unwrap();
    });
    assert_refused(&repo, &turn);

    let repo = Repo::new();
    repo.write("a", b"1\n");
    repo.write("A", b"2\n");
    let turn = repo.turn(|r| {
        r.write("a", b"3\n");
        r.write("A", b"4\n");
    });
    assert_refused(&repo, &turn);
}

#[test]
fn a_failed_disk_write_changes_nothing() {
    let repo = Repo::new();
    repo.write("big", &vec![b'o'; 300_000]);
    repo.write("small", b"old\n");
    let start = repo.untouched();
    let turn = repo.turn(|r| {
        r.write("big", b"new\n");
        r.write("small", b"new\n");
    });
    let before = repo.untouched();
    // Writes past 64 KiB fail with an error instead of a signal.
    let mut command = Command::new("sh");
    command.args(["-c", "trap '' XFSZ; ulimit -f 128; exec \"$0\" \"$@\""]);
    command
        .arg(env!("CARGO_BIN_EXE_rsia-checkpoint"))
        .arg("rollback");
    command.arg("--worktree").arg(&repo.root).args(turn.args());
    command.env("RSIA_CHECKPOINT_STATE_DIR", repo.base.join("rsia-state"));
    let output = command.output().unwrap();
    assert_eq!(
        output.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(repo.untouched(), before);
    assert_eq!(repo.rollback(&turn).0, 0);
    assert_eq!(repo.untouched(), start);
}

#[test]
fn a_rollback_killed_at_any_step_can_be_run_again() {
    for step in 0.. {
        let repo = busy_repo();
        repo.write("x", b"a file\n");
        symlink("a.txt", repo.root.join("link")).unwrap();
        let start = repo.untouched();
        let turn = repo.turn(|r| {
            r.write("a.txt", b"by the turn\n");
            r.write("new/deep/file", b"by the turn\n");
            fs::remove_file(r.root.join("gone.txt")).unwrap();
            fs::remove_file(r.root.join("x")).unwrap();
            r.write("x/y", b"by the turn\n");
            fs::remove_file(r.root.join("link")).unwrap();
            r.write("link", b"by the turn\n");
        });
        let at = step.to_string();
        let (code, _) =
            turn.rollback_at(&repo.root, &[("RSIA_CHECKPOINT_ABORT_AT", OsStr::new(&at))]);
        if code == 0 {
            assert!(step > 8, "only {step} steps were interrupted");
            assert_eq!(repo.untouched(), start);
            break;
        }
        assert_eq!(code, -1, "step {step}");
        let (code, out) = repo.rollback(&turn);
        assert_eq!(code, 0, "after a kill at step {step}: {out}");
        assert_eq!(repo.untouched(), start, "after a kill at step {step}");
        assert!(
            !repo.root.join("new").exists(),
            "empty directories after step {step}"
        );
    }
}

#[test]
fn an_unfinished_rollback_does_not_overwrite_a_later_edit_or_change_course() {
    let repo = busy_repo();
    let turn = busy_turn(&repo);
    let env = [("RSIA_CHECKPOINT_ABORT_AT", OsStr::new("2"))];
    assert_eq!(turn.rollback_at(&repo.root, &env).0, -1);
    let mut other = turn.args();
    let at = other.iter().position(|a| a == "--expected-head").unwrap();
    other[at + 1] = "0".repeat(40);
    let mut all = vec!["rollback"];
    all.extend(other.iter().map(String::as_str));
    assert_eq!(repo.run(&all).0, 20);
    repo.write("a.txt", b"the user, after the crash\n");
    assert_refused(&repo, &turn);
}

/// Attributes convert nothing, so what comes back is what was there.
#[test]
fn line_endings_come_back_as_they_were() {
    let repo = Repo::new();
    repo.write(".gitattributes", b"*.txt text ident\n");
    repo.write("c.txt", b"old\r\nmixed\n$Id: mine $\r\n");
    let start = repo.untouched();
    let turn = repo.turn(|r| r.write("c.txt", b"new\n"));
    let (code, out) = repo.rollback(&turn);
    assert_eq!(code, 0, "{out}");
    assert_eq!(repo.untouched(), start);
}

#[test]
fn a_dirty_or_moved_submodule_is_refused() {
    let other = Repo::new();
    let repo = Repo::new();
    let url = other.root.to_str().unwrap().to_string();
    repo.git(&["submodule", "add", "-q", &url, "sub"]);
    repo.git(&["commit", "-qm", "sub"]);
    let turn = repo.turn(|r| {
        r.write("a.txt", b"two\n");
        r.write("sub/a.txt", b"dirty\n");
    });
    // What was done inside cannot be undone, so nothing is.
    assert_refused(&repo, &turn);

    git_in(&repo.root.join("sub"), &["checkout", "-q", "a.txt"]);
    repo.write("a.txt", b"one\n");
    let pre = repo.captured("capture-pre", "1");
    fs::write(repo.root.join("sub/a.txt"), "moved\n").unwrap();
    git_in(&repo.root.join("sub"), &["commit", "-qam", "moved"]);
    repo.write("a.txt", b"three\n");
    let post = repo.captured("capture-post", "1");
    assert_refused(&repo, &Turn { pre, post });
}

#[test]
fn a_concurrent_rollback_is_refused() {
    let repo = busy_repo();
    let turn = busy_turn(&repo);
    let top = fs::canonicalize(&repo.root).unwrap();
    let state = repo
        .base
        .join("rsia-state")
        .join(sha(top.as_os_str().as_encoded_bytes()));
    let lock = fs::File::create(state.join("rollback.lock")).unwrap();
    lock.lock().unwrap();
    let before = repo.untouched();
    let (code, out) = repo.rollback(&turn);
    assert_eq!(code, 20, "{out}");
    assert_eq!(repo.untouched(), before);
    assert_eq!(out, Value::Null);
}

#[test]
fn an_edit_hidden_by_a_new_ignore_rule_after_a_kill_is_not_lost() {
    let repo = busy_repo();
    let turn = busy_turn(&repo);
    let env = [("RSIA_CHECKPOINT_ABORT_AT", OsStr::new("0"))];
    assert_eq!(turn.rollback_at(&repo.root, &env).0, -1);
    repo.write("new/deep/file", b"the user, after the crash\n");
    repo.write("new/deep/.gitignore", b"*\n");
    assert_refused(&repo, &turn);
}

#[test]
fn refuses_to_restore_into_a_repository_made_during_the_turn() {
    let repo = Repo::new();
    repo.write("d/untracked", b"there before the turn\n");
    let turn = repo.turn(|r| drop(git_in(&r.root.join("d"), &["init", "-q"])));
    assert_refused(&repo, &turn);
}

#[test]
fn files_outside_a_sparse_checkout_are_not_taken_for_deleted() {
    let repo = Repo::new();
    repo.write("kept/k", b"k\n");
    repo.write("away/gone", b"gone\n");
    repo.write("away/w", b"w\n");
    repo.git(&["add", "-A"]);
    repo.git(&["commit", "-qm", "two directories"]);
    repo.git(&["sparse-checkout", "set", "kept"]);
    repo.write("away/w", b"outside, on disk\n");
    let turn = repo.turn(|_| {
        repo.write("kept/k", b"by the turn\n");
    });
    let (code, out) = repo.rollback(&turn);
    assert_eq!(code, 0, "{out}");
    assert_eq!(repo.read("kept/k").as_deref(), Some("k\n"));
    assert_eq!(repo.read("away/w").as_deref(), Some("outside, on disk\n"));
    assert!(!repo.root.join("away/gone").exists());
}

#[test]
fn a_changed_path_outside_a_sparse_checkout_is_refused() {
    let repo = Repo::new();
    repo.write("kept/k", b"k\n");
    repo.write("away/w", b"w\n");
    repo.git(&["add", "-A"]);
    repo.git(&["commit", "-qm", "two directories"]);
    repo.git(&["sparse-checkout", "set", "kept"]);
    repo.write("away/w", b"outside, on disk\n");
    // Gone from disk, the path is outside the checkout again.
    let turn = repo.turn(|r| fs::remove_file(r.root.join("away/w")).unwrap());
    let (code, out) = repo.rollback(&turn);
    assert_eq!(code, 20, "{out}");
    assert!(!repo.root.join("away/w").exists());
}

/// Rolls back and expects the named files to be what they were.
fn assert_kept(repo: &Repo, turn: &Turn, names: &[&str]) {
    let (code, out) = repo.rollback(turn);
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["restored_tree_sha"], turn.pre["tree_sha"]);
    for name in names {
        assert_eq!(repo.read(name).as_deref(), Some("mine\n"), "{name}");
    }
}

#[test]
fn a_file_the_turn_stopped_excluding_is_not_deleted() {
    let repo = Repo::new();
    repo.write(".git/info/exclude", b"secret.env\n");
    repo.write("secret.env", b"mine\n");
    let turn = repo.turn(|r| r.write(".git/info/exclude", b""));
    assert_kept(&repo, &turn, &["secret.env"]);
}

#[test]
fn a_file_the_turn_stopped_excluding_by_configuration_is_not_deleted() {
    let repo = Repo::new();
    let rules = repo.base.join("ignore");
    fs::write(&rules, "secret.env\n").unwrap();
    repo.git(&["config", "core.excludesFile", rules.to_str().unwrap()]);
    repo.write("secret.env", b"mine\n");
    let turn = repo.turn(|r| drop(r.git(&["config", "--unset", "core.excludesFile"])));
    assert_kept(&repo, &turn, &["secret.env"]);
}

#[test]
fn a_project_without_a_commit_is_not_deleted_with_its_git_directory() {
    let repo = Repo::new();
    repo.write("proj/work", b"mine\n");
    repo.write("proj/src/more", b"mine\n");
    git_in(&repo.root.join("proj"), &["init", "-q"]);
    let turn = repo.turn(|r| fs::remove_dir_all(r.root.join("proj/.git")).unwrap());
    assert_kept(&repo, &turn, &["proj/work", "proj/src/more"]);
}

#[test]
fn nothing_the_tool_writes_follows_a_link_in_the_git_directory() {
    let repo = busy_repo();
    let outside = repo.base.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("victim"), "untouched").unwrap();
    let turn = busy_turn(&repo);
    let git = repo.root.join(".git");
    symlink(outside.join("victim"), git.join("rsia-rollback.partial")).unwrap();
    symlink(outside.join("lock"), git.join("rsia-rollback.lock")).unwrap();
    symlink(&outside, git.join("rsia-checkpoint-saved")).unwrap();
    symlink(&outside, git.join("rsia-rollback-staging")).unwrap();
    let (code, out) = repo.rollback(&turn);
    assert_eq!(code, 0, "{out}");
    let names: Vec<_> = fs::read_dir(&outside)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, ["victim"]);
    assert_eq!(
        fs::read_to_string(outside.join("victim")).unwrap(),
        "untouched"
    );
}

#[test]
fn changes_inside_a_nested_repository_are_not_reported_as_undone() {
    for commit in [true, false] {
        let repo = Repo::new();
        repo.write("inner/work", b"mine\n");
        let inner = repo.root.join("inner");
        git_in(&inner, &["init", "-q"]);
        if commit {
            git_in(&inner, &["add", "-A"]);
            git_in(&inner, &["commit", "-qm", "inner"]);
        }
        let turn = repo.turn(|r| {
            r.write("a.txt", b"two\n");
            r.write("inner/work", b"by the turn\n");
        });
        assert_refused(&repo, &turn);
    }
}

/// Saves `name` as soon as the rollback has begun to restore files.
fn save_during_rollback(repo: &Repo, name: &str) -> (i32, Value) {
    for n in 0..3000 {
        repo.write(&format!("f{n:04}"), b"before\n");
    }
    let turn = repo.turn(|r| {
        for n in 0..3000 {
            r.write(&format!("f{n:04}"), b"turn\n");
        }
        fs::remove_file(r.root.join("a.txt")).unwrap();
        r.write("zz", b"turn\n");
        fs::remove_file(r.root.join("zz")).unwrap();
    });
    let first = repo.root.join("f0000");
    let target = repo.root.join(name);
    let watcher = std::thread::spawn(move || {
        for _ in 0..2_000_000 {
            if fs::read(&first).is_ok_and(|b| b == b"before\n") {
                fs::write(&target, "the user\n").unwrap();
                return;
            }
            std::thread::sleep(std::time::Duration::from_micros(50));
        }
        panic!("nothing was restored");
    });
    let result = repo.rollback(&turn);
    watcher.join().unwrap();
    result
}

#[test]
fn a_save_made_while_rollback_runs_is_not_overwritten() {
    let repo = Repo::new();
    let (code, out) = save_during_rollback(&repo, "f2999");
    assert_eq!(code, 21, "{out}");
    assert_eq!(repo.read("f2999").as_deref(), Some("the user\n"));
}

#[test]
fn a_file_made_while_rollback_runs_is_not_replaced() {
    let repo = Repo::new();
    repo.write("zz", b"before\n");
    let (code, out) = save_during_rollback(&repo, "zz");
    assert_eq!(code, 21, "{out}");
    assert_eq!(repo.read("zz").as_deref(), Some("the user\n"));
}

#[test]
fn a_rewritten_pre_ref_is_refused() {
    let repo = busy_repo();
    let turn = busy_turn(&repo);
    let post = turn.post["tree_sha"].as_str().unwrap();
    let name = turn.pre["ref"].as_str().unwrap();
    repo.git(&["update-ref", name, post]);
    assert_refused(&repo, &turn);
}

#[test]
fn a_rewritten_object_is_not_written_back() {
    let repo = Repo::new();
    let turn = repo.turn(|r| r.write("a.txt", b"two\n"));
    let object = |content: &[u8]| {
        fs::write(repo.base.join("other"), content).unwrap();
        let id = repo.git(&["hash-object", "-w", "../other"]);
        repo.root.join(".git/objects").join(&id[..2]).join(&id[2..])
    };
    let (old, forged) = (object(b"one\n"), object(b"planted\n"));
    fs::remove_file(&old).unwrap();
    fs::copy(forged, &old).unwrap();
    let before = repo.untouched();
    let (code, out) = repo.rollback(&turn);
    assert_eq!(code, 14, "{out}");
    assert_eq!(repo.untouched(), before);
}

#[test]
fn a_turn_is_undone_whatever_the_repository_says_about_names_and_modes() {
    let repo = Repo::new();
    repo.git(&["config", "core.ignorecase", "true"]);
    repo.git(&["config", "core.filemode", "false"]);
    let start = repo.untouched();
    let turn = repo.turn(|r| {
        r.write("A.TXT", b"by the turn\n");
        fs::set_permissions(r.root.join("a.txt"), fs::Permissions::from_mode(0o755)).unwrap();
    });
    let (code, out) = repo.rollback(&turn);
    assert_eq!(code, 0, "{out}");
    assert_eq!(repo.untouched(), start);
}

#[test]
fn emptying_a_directory_does_not_follow_a_link_put_in_it() {
    let repo = Repo::new();
    repo.write("d", b"a file\n");
    let turn = repo.turn(|r| {
        fs::remove_file(r.root.join("d")).unwrap();
        r.write("d/x", b"by the turn\n");
    });
    let outside = repo.base.join("outside");
    fs::create_dir_all(outside.join("empty/deeper")).unwrap();
    // A `git` that puts the link there once rollback is past its checks.
    let found = Command::new("sh")
        .args(["-c", "command -v git"])
        .output()
        .unwrap();
    let git = String::from_utf8(found.stdout).unwrap();
    let bin = repo.base.join("bin");
    fs::create_dir(&bin).unwrap();
    let script = format!(
        "#!/bin/sh\ncase \"$*\" in *'cat-file blob'*) [ -d '{d}' ] && ln -sfn '{to}' '{d}/link';; esac\nexec '{git}' \"$@\"\n",
        d = repo.root.join("d").display(),
        to = outside.display(),
        git = git.trim(),
    );
    fs::write(bin.join("git"), script).unwrap();
    fs::set_permissions(bin.join("git"), fs::Permissions::from_mode(0o755)).unwrap();
    let mut path = bin.into_os_string();
    path.push(":");
    path.push(std::env::var_os("PATH").unwrap());
    let (code, out) = turn.rollback_at(&repo.root, &[("PATH", &path)]);
    assert!(repo.root.join("d/link").is_symlink(), "not reached: {out}");
    assert!(outside.join("empty/deeper").is_dir(), "{code} {out}");
    assert_eq!(code, 21, "{out}");
}

#[test]
fn an_ignored_file_whose_name_changed_case_is_not_deleted() {
    let repo = Repo::new();
    repo.write(".git/info/exclude", b"secret.env\n");
    repo.write("secret.env", b"the user's\n");
    // Both names are on disk at capture-post, so it passes; then the old one
    // goes, which no tree and no digest shows.
    let turn = repo.turn(|r| r.write("SECRET.ENV", b"the user's\n"));
    fs::remove_file(repo.root.join("secret.env")).unwrap();
    let (code, out) = repo.rollback(&turn);
    assert_eq!(code, 20, "{out}");
    assert_eq!(repo.read("SECRET.ENV").as_deref(), Some("the user's\n"));
}

#[test]
fn rollback_is_refused_before_anything_where_no_directory_can_be_held() {
    let repo = Repo::new();
    let turn = repo.turn(|r| r.write("new/deep/n", b"by the turn\n"));
    let before = repo.untouched();
    let env = [("RSIA_CHECKPOINT_FD_DIR", OsStr::new("/nonexistent"))];
    let (code, out) = turn.rollback_at(&repo.root, &env);
    assert_eq!(code, 1, "{out}");
    assert_eq!(repo.untouched(), before);
    assert_eq!(repo.rollback(&turn).0, 0);
}
