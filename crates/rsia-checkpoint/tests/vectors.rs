//! The shared vectors of `git_checkpoint_vectors.json` (A1-04). Every case
//! starts from one commit of `a.txt`, sets up, captures, lets the turn act,
//! captures again and rolls back.

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use common::*;
use serde_json::Value;

const VECTORS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../conformance-vectors/git-checkpoint/git_checkpoint_vectors.json"
);

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

/// The entries of an object member that a vector may leave out.
fn entries<'a>(vector: &'a Value, name: &str) -> impl Iterator<Item = (&'a String, &'a Value)> {
    vector[name].as_object().into_iter().flatten()
}

fn write(path: &Path, content: &[u8]) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

fn apply(repo: &Repo, dir: &Path, operations: &Value) {
    for operation in operations.as_array().into_iter().flatten() {
        let words: Vec<&str> = operation.as_array().unwrap().iter().map(text).collect();
        let path = dir.join(words[1]);
        match words[0] {
            "write" => write(&path, words[2].as_bytes()),
            "write_hex" => write(&path, &bytes(words[2])),
            "delete" => fs::remove_file(path).unwrap(),
            "chmod" => {
                let mode = u32::from_str_radix(words[2], 8).unwrap();
                fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
            }
            "symlink" => symlink(words[2], path).unwrap(),
            "git" => drop(git_in(dir, &words[1..])),
            "submodule" => {
                let source = repo.base.join("inner");
                fs::create_dir(&source).unwrap();
                git_in(&source, &["init", "-q"]);
                write(&source.join("inner.txt"), b"inner\n");
                git_in(&source, &["add", "-A"]);
                git_in(&source, &["commit", "-qm", "inner"]);
                let source = source.to_str().unwrap();
                git_in(dir, &["submodule", "add", "-q", source, words[1]]);
                git_in(dir, &["commit", "-qm", "submodule"]);
            }
            other => panic!("unknown operation {other}"),
        }
    }
}

/// Index, HEAD and the refs other than the checkpoints.
fn user_git_state(dir: &Path) -> Vec<String> {
    let index = git_in(dir, &["rev-parse", "--git-path", "index"]);
    let refs = [
        "for-each-ref",
        "--exclude=refs/rsia",
        "--format=%(refname) %(objectname)",
    ];
    vec![
        format!("{:?}", fs::read(dir.join(index)).unwrap()),
        git_in(dir, &["rev-parse", "HEAD"]),
        git_in(dir, &refs),
    ]
}

fn everything(dir: &Path) -> (Vec<String>, String) {
    let args = ["--no-optional-locks", "status", "--porcelain", "--ignored"];
    (user_git_state(dir), git_in(dir, &args))
}

fn run_vector(vector: &Value) {
    let name = text(&vector["name"]);
    let repo = Repo::new();
    let dir = if vector["worktree"] == "linked" {
        let linked = repo.base.join("linked");
        let path = linked.to_str().unwrap();
        repo.git(&["worktree", "add", "-q", "-b", "side", path]);
        linked
    } else {
        repo.root.clone()
    };
    apply(&repo, &dir, &vector["setup"]);
    let exit = vector["exit"].as_i64().unwrap() as i32;
    let step_key = vector["step_key"].as_str().unwrap_or("step");
    let capture = |phase: &str| {
        let args = [
            phase,
            "--run-id",
            "run-1",
            "--step-key",
            step_key,
            "--turn",
            "0",
        ];
        run_at(&dir, &args, &[])
    };

    if exit == 2 {
        let before = everything(&dir);
        assert_eq!(capture("capture-pre").0, 2, "{name}");
        assert_eq!(everything(&dir), before, "{name}");
        assert_eq!(repo.git(&["for-each-ref", "refs/rsia"]), "", "{name}");
        return;
    }
    let (code, pre) = capture("capture-pre");
    assert_eq!(code, 0, "{name}: {pre}");
    if let Some(gaps) = vector.get("capture_gaps") {
        assert_eq!(&pre["gap_reasons"], gaps, "{name}");
    }
    apply(&repo, &dir, &vector["turn"]);
    let (code, post) = capture("capture-post");
    assert_eq!(code, 0, "{name}: {post}");

    let mut turn = Turn { pre, post };
    if let Some(branch) = vector.get("expected_branch") {
        turn.post["branch_ref"] = branch.clone();
    }
    let before = everything(&dir);
    let git_state = user_git_state(&dir);
    let (code, out) = turn.rollback_at(&dir, &[]);
    assert_eq!(code, exit, "{name}: {out}");
    assert_eq!(user_git_state(&dir), git_state, "{name}");
    if exit != 0 {
        assert_eq!(everything(&dir), before, "{name}");
        return;
    }
    assert_eq!(out["restored_tree_sha"], turn.pre["tree_sha"], "{name}");
    for (path, content) in entries(vector, "files") {
        let found = fs::read_to_string(dir.join(path)).ok();
        assert_eq!(found.as_deref(), content.as_str(), "{name}: {path}");
    }
    for (path, content) in entries(vector, "files_hex") {
        let found = fs::read(dir.join(path)).unwrap();
        assert_eq!(found, bytes(text(content)), "{name}: {path}");
    }
    for (path, content) in entries(vector, "staged") {
        let staged = git_in(&dir, &["show", &format!(":{path}")]);
        assert_eq!(staged, text(content).trim_end(), "{name}: {path}");
    }
    for (path, target) in entries(vector, "links") {
        let found = fs::read_link(dir.join(path)).unwrap();
        assert_eq!(found, Path::new(text(target)), "{name}: {path}");
    }
    for (path, executable) in entries(vector, "executable") {
        let mode = fs::metadata(dir.join(path)).unwrap().permissions().mode();
        assert_eq!(mode & 0o111 != 0, executable.as_bool().unwrap(), "{name}");
    }
}

#[test]
fn every_shared_vector_holds() {
    let document: Value = serde_json::from_slice(&fs::read(VECTORS).unwrap()).unwrap();
    let vectors = document["vectors"].as_array().unwrap();
    let classes: BTreeSet<&str> = vectors.iter().map(|v| text(&v["class"])).collect();
    assert_eq!(classes.len(), 10, "{classes:?}");
    let keys: Vec<&str> = vectors
        .iter()
        .filter_map(|v| v["step_key"].as_str())
        .collect();
    assert_eq!(keys, ["a:b", "a..b", "x.lock", ".x"]);
    for vector in vectors {
        run_vector(vector);
    }
}
