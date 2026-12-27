//! No command a repository configures may run: `capture` is called outside the
//! sandbox on a tree an executor could write, `.git/config` included.
//!
//! Every case plants a command that creates a marker file, then captures twice,
//! verifies the difference and rolls it back.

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
        assert_eq!(code, 0, "{out}");
        assert!(
            !self.marker().exists(),
            "a configured command ran during rollback"
        );
        assert_eq!(fs::read(self.root.join("a.t")).unwrap(), b"two\n");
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
fn converted_content_is_reported() {
    let repo = Planted::new();
    repo.set("core.autocrlf", "true");
    fs::write(repo.root.join("crlf"), b"one\r\ntwo\r\n").unwrap();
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
    assert_eq!(gaps(&out), ["content_converted:1"]);
}

/// The stored tree must not depend on what the stat cache happens to say.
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
