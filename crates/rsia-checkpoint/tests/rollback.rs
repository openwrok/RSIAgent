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
    let repo = Repo::new();
    repo.write("data", b"tracked\n");
    repo.write("conf", b"tracked\n");
    repo.git(&["add", "-A"]);
    repo.git(&["commit", "-qm", "base"]);
    let turn = repo.turn(|r| {
        r.write(".gitignore", b"data\n");
        r.git(&["rm", "-q", "--cached", "data"]);
        r.write("data", b"now ignored and only here\n");
    });
    assert_refused(&repo, &turn);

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

#[test]
fn bytes_git_does_not_store_are_saved_before_they_are_replaced() {
    let repo = Repo::new();
    repo.write(".gitattributes", b"c.txt text eol=crlf\n");
    repo.write("c.txt", b"old\r\n");
    let turn = repo.turn(|r| r.write("c.txt", b"new\r\n"));
    let (code, out) = repo.rollback(&turn);
    assert_eq!(code, 0, "{out}");
    assert_eq!(repo.read("c.txt").as_deref(), Some("old\r\n"));
    let saved = repo.root.join(".git/rsia-checkpoint-saved");
    let kept: Vec<Vec<u8>> = fs::read_dir(saved)
        .unwrap()
        .flat_map(|d| fs::read_dir(d.unwrap().path()).unwrap())
        .map(|f| fs::read(f.unwrap().path()).unwrap())
        .collect();
    assert!(kept.contains(&b"new\r\n".to_vec()), "{kept:?}");
}

#[test]
fn a_submodule_is_left_alone_and_a_moved_one_is_refused() {
    let other = Repo::new();
    let repo = Repo::new();
    let url = other.root.to_str().unwrap().to_string();
    repo.git(&["submodule", "add", "-q", &url, "sub"]);
    repo.git(&["commit", "-qm", "sub"]);
    let turn = repo.turn(|r| {
        r.write("a.txt", b"two\n");
        r.write("sub/a.txt", b"dirty\n");
    });
    let (code, out) = repo.rollback(&turn);
    assert_eq!(code, 0, "{out}");
    assert_eq!(repo.read("a.txt").as_deref(), Some("one\n"));
    assert_eq!(repo.read("sub/a.txt").as_deref(), Some("dirty\n"));

    let pre = repo.captured("capture-pre", "1");
    git_in(&repo.root.join("sub"), &["commit", "-qam", "moved"]);
    repo.write("a.txt", b"three\n");
    let post = repo.captured("capture-post", "1");
    assert_refused(&repo, &Turn { pre, post });
}

#[test]
fn a_concurrent_rollback_is_refused() {
    let repo = busy_repo();
    let turn = busy_turn(&repo);
    let lock = fs::File::create(repo.root.join(".git/rsia-rollback.lock")).unwrap();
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
