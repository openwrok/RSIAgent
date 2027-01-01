//! `rsia init files` (plan2:A2-30 item 1 and 2).
#![cfg(unix)]

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

const ADMIN: &str = "admin.token";
const TOOLS: [&str; 5] = ["claude-code", "codex", "antigravity", "pi", "opencode"];

fn rsia(cwd: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rsia"))
        .args(args)
        .current_dir(cwd)
        .env_clear()
        .env("HOME", cwd)
        .output()
        .unwrap()
}

fn listing(dir: &Path) -> BTreeSet<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

fn mode(path: &Path) -> u32 {
    std::fs::symlink_metadata(path)
        .unwrap()
        .permissions()
        .mode()
        & 0o7777
}

fn tokens(dir: &Path) -> Vec<String> {
    listing(dir)
        .iter()
        .filter(|name| name.ends_with(".token"))
        .map(|name| std::fs::read_to_string(dir.join(name)).unwrap())
        .collect()
}

fn load(dir: &Path) -> evo_http::AuthRegistry {
    let env = evo_http::ServeAuthEnv {
        identities_file: Some(dir.join("identities.json").into_os_string()),
        ..Default::default()
    };
    evo_http::load_serve_auth_registry(&env, "default", "http-agent", "evaluator").unwrap()
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn setup() -> (Scratch, PathBuf) {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "rsia-init-cli-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir(&path).unwrap();
    let path = std::fs::canonicalize(path).unwrap();
    (Scratch(path.clone()), path)
}

#[test]
fn default_set_has_eleven_identities_and_private_files() {
    let (_guard, root) = setup();
    let output = rsia(&root, &["init", "files", "--dir", "cfg"]);
    assert!(output.status.success(), "{output:?}");
    let dir = root.join("cfg");
    assert_eq!(listing(&root), BTreeSet::from(["cfg".to_owned()]));
    assert_eq!(mode(&dir), 0o700);

    let mut expected: BTreeSet<String> = ["identities.json", ADMIN, "observer.token"]
        .map(str::to_owned)
        .into();
    for tool in TOOLS {
        expected.insert(format!("{tool}.agent.token"));
        expected.insert(format!("{tool}.host.token"));
    }
    assert_eq!(listing(&dir), expected);
    for name in &expected {
        assert_eq!(mode(&dir.join(name)), 0o600, "{name}");
    }

    let text = std::fs::read_to_string(dir.join("identities.json")).unwrap();
    let document =
        evo_http::parse_identities_document(text.as_bytes(), "default", "evaluator").unwrap();
    assert_eq!(document.entries.len(), 11);
    let mut got = BTreeSet::new();
    for entry in &document.entries {
        got.insert((
            format!("{:?}", entry.role),
            entry.host_class.clone().unwrap_or_default(),
            entry.ingress.map(|i| i.as_str()).unwrap_or_default(),
        ));
        assert_ne!(entry.token_file, dir.join(ADMIN));
    }
    let mut want = BTreeSet::from([("Observer".to_owned(), String::new(), "")]);
    for tool in TOOLS {
        want.insert(("Agent".to_owned(), tool.to_owned(), "mcp_bridge"));
        want.insert(("Host".to_owned(), tool.to_owned(), ""));
    }
    assert_eq!(got, want);

    let all = tokens(&dir);
    assert_eq!(all.len(), 12);
    assert_eq!(all.iter().collect::<BTreeSet<_>>().len(), 12);
    let printed = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    for token in &all {
        assert_eq!(token.len(), 64);
        assert!(
            token
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        );
        assert!(!text.contains(token.as_str()));
        assert!(!printed.contains(token.as_str()));
    }
    for actor in ["rsia-engine-worker", "rsia-dev-executor", "rsia-dev-grader"] {
        assert!(printed.contains(actor));
    }
    assert!(load(&dir).is_multi_identity());
}

#[test]
fn selected_tools_into_an_existing_empty_directory() {
    let (_guard, root) = setup();
    let dir = root.join("cfg");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let output = rsia(
        &root,
        &["init", "files", "--dir", "cfg", "--tools", "codex"],
    );
    assert!(output.status.success(), "{output:?}");
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(listing(&dir).len(), 5);
    load(&dir);
}

#[test]
fn rerun_and_non_empty_directory_write_nothing() {
    let (_guard, root) = setup();
    assert!(
        rsia(&root, &["init", "files", "--dir", "cfg"])
            .status
            .success()
    );
    let dir = root.join("cfg");
    let snapshot = |dir: &Path| {
        listing(dir)
            .iter()
            .map(|n| (n.clone(), std::fs::read(dir.join(n)).unwrap()))
            .collect::<Vec<_>>()
    };
    let before = snapshot(&dir);
    let output = rsia(&root, &["init", "files", "--dir", "cfg"]);
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "init_dir_not_empty\n"
    );
    assert!(output.stdout.is_empty());
    assert_eq!(snapshot(&dir), before);
    assert_eq!(listing(&root), BTreeSet::from(["cfg".to_owned()]));
}

#[test]
fn symlinks_files_and_bad_arguments_are_refused() {
    let (_guard, root) = setup();
    std::fs::create_dir(root.join("real")).unwrap();
    symlink(root.join("real"), root.join("link")).unwrap();
    symlink(root.join("nowhere"), root.join("dangling")).unwrap();
    std::fs::write(root.join("file"), b"x").unwrap();
    let before = listing(&root);
    let cases: [&[&str]; 9] = [
        &["--dir", "link"],
        &["--dir", "link/"],
        &["--dir", "dangling"],
        &["--dir", "file"],
        &["--dir", "missing/cfg"],
        &["--dir", "cfg", "--tools", "codex,codex"],
        &["--dir", "cfg", "--tools", "unknown"],
        &["--dir", "cfg", "--extra"],
        &[],
    ];
    for case in cases {
        let mut args = vec!["init", "files"];
        args.extend_from_slice(case);
        let output = rsia(&root, &args);
        assert_eq!(output.status.code(), Some(2), "{case:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{case:?}");
        assert_eq!(listing(&root), before, "{case:?}");
        assert!(listing(&root.join("real")).is_empty(), "{case:?}");
    }
}

#[test]
fn the_printed_command_starts_serve() {
    let (_guard, root) = setup();
    let output = rsia(&root, &["init", "files", "--dir", "cfg"]);
    let text = String::from_utf8(output.stdout).unwrap();
    let line = text.lines().find(|l| l.starts_with("RSIA_")).unwrap();
    let (assignments, rest) = line.split_once(" rsia serve ").unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_rsia"));
    command.env_clear().env("HOME", &root).current_dir(&root);
    for assignment in assignments.split(' ') {
        let (name, value) = assignment.split_once('=').unwrap();
        command.env(name, value);
    }
    let mut child = command
        .arg("serve")
        .args(rest.split(' '))
        .args(["--bind", "127.0.0.1:0"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut reader = BufReader::new(child.stderr.take().unwrap());
    let mut log = String::new();
    let mut listening = false;
    let mut line = String::new();
    while reader.read_line(&mut line).unwrap() > 0 {
        log.push_str(&line);
        if line.contains("listening") {
            listening = true;
            break;
        }
        line.clear();
    }
    let _ = child.kill();
    let _ = child.wait();
    let mut tail = String::new();
    let _ = reader.read_to_string(&mut tail);
    assert!(listening, "{log}");
    for token in tokens(&root.join("cfg")) {
        assert!(!log.contains(&token) && !tail.contains(&token));
    }
}
