//! Real Git repositories in temporary directories.
#![allow(dead_code)]

use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::Value;
use sha2::{Digest, Sha256};

pub struct Repo {
    pub base: PathBuf,
    pub root: PathBuf,
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

pub fn scratch() -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let number = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("rsia-cp-test-{}-{number}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

pub fn git_in(dir: &Path, args: &[&str]) -> String {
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

pub fn sha(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

impl Repo {
    /// A repository with one commit holding `a.txt`.
    pub fn new() -> Repo {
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

    pub fn git(&self, args: &[&str]) -> String {
        git_in(&self.root, args)
    }

    pub fn write(&self, name: &str, bytes: &[u8]) {
        let path = self.root.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    /// Everything capture must not change: files, index bytes, HEAD and refs.
    pub fn untouched(&self) -> Vec<String> {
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

    pub fn run(&self, args: &[&str]) -> (i32, Value) {
        run_at(&self.root, args, &[])
    }

    pub fn capture(&self, phase: &str, turn: &str) -> (i32, Value) {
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

    pub fn captured(&self, phase: &str, turn: &str) -> Value {
        let (code, out) = self.capture(phase, turn);
        assert_eq!(code, 0, "{out}");
        out
    }

    pub fn files(&self, tree: &Value) -> String {
        self.git(&["ls-tree", "-r", "--name-only", tree.as_str().unwrap()])
    }

    pub fn diff(&self, pre: &Value, post: &Value, max: &str) -> (i32, Value) {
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

pub fn walk(dir: &Path, state: &mut Vec<String>) {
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

pub fn run_at(worktree: &Path, args: &[&str], env: &[(&str, &OsStr)]) -> (i32, Value) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rsia-checkpoint"));
    command
        .arg(args[0])
        .arg("--worktree")
        .arg(worktree)
        .args(&args[1..]);
    // A killed run leaves its temporary directory behind; keep it with the test.
    let temporary = worktree.parent().unwrap().join("rsia-tmp");
    fs::create_dir_all(&temporary).unwrap();
    command
        .env("TMPDIR", &temporary)
        .env(
            "RSIA_CHECKPOINT_STATE_DIR",
            worktree.parent().unwrap().join("rsia-state"),
        )
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null");
    command.envs(env.iter().copied()).stdin(Stdio::null());
    let output = command.output().unwrap();
    eprint!("{}", String::from_utf8_lossy(&output.stderr));
    // A signal, as from the abort the rollback tests ask for, has no code.
    let code = output.status.code().unwrap_or(-1);
    let out = if output.stdout.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&output.stdout).unwrap()
    };
    (code, out)
}

/// The checkpoint pair around one turn, with what `rollback` has to be told.
pub struct Turn {
    pub pre: Value,
    pub post: Value,
}

impl Turn {
    pub fn args(&self) -> Vec<String> {
        let field = |v: &Value, name: &str| v[name].as_str().unwrap_or_default().to_string();
        [
            ("--pre-ref", field(&self.pre, "ref")),
            ("--expected-post-ref", field(&self.post, "ref")),
            (
                "--expected-index-sha256",
                field(&self.post, "real_index_sha256"),
            ),
            ("--expected-head", field(&self.post, "head_sha")),
            ("--expected-branch", field(&self.post, "branch_ref")),
            (
                "--expected-worktree-state-sha256",
                field(&self.post, "worktree_state_sha256"),
            ),
        ]
        .into_iter()
        .flat_map(|(name, value)| [name.to_string(), value])
        .collect()
    }

    pub fn rollback_at(&self, worktree: &Path, env: &[(&str, &OsStr)]) -> (i32, Value) {
        let args = self.args();
        let mut all = vec!["rollback"];
        all.extend(args.iter().map(String::as_str));
        run_at(worktree, &all, env)
    }
}

impl Repo {
    /// Captures `pre`, lets `change` act, captures `post`.
    pub fn turn(&self, change: impl FnOnce(&Repo)) -> Turn {
        let pre = self.captured("capture-pre", "0");
        change(self);
        let post = self.captured("capture-post", "0");
        Turn { pre, post }
    }

    pub fn rollback(&self, turn: &Turn) -> (i32, Value) {
        turn.rollback_at(&self.root, &[])
    }

    pub fn read(&self, name: &str) -> Option<String> {
        fs::read_to_string(self.root.join(name)).ok()
    }
}
