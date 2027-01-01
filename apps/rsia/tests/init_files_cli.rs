//! `rsia init files` (plan2:A2-30 item 1 and 2).
#![cfg(unix)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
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
fn help_lists_the_command() {
    let (_guard, root) = setup();
    for (args, word) in [
        (&["--help"][..], "init"),
        (&["init", "--help"][..], "files"),
        (&["init", "files", "--help"][..], "--tools"),
    ] {
        let output = rsia(&root, args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        let text = String::from_utf8_lossy(&output.stdout).into_owned();
        assert!(
            text.lines().any(|line| line.trim_start().starts_with(word)),
            "{args:?}: {text}"
        );
    }
    assert!(listing(&root).is_empty());
}

/// Every entry under `dir` with its mode and content, skipping `except`.
fn tree(dir: &Path, except: &Path) -> BTreeMap<PathBuf, (u32, Vec<u8>)> {
    let mut found = BTreeMap::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(path) = pending.pop() {
        if path == except {
            continue;
        }
        let meta = std::fs::symlink_metadata(&path).unwrap();
        let content = if meta.is_dir() {
            pending.extend(
                std::fs::read_dir(&path)
                    .unwrap()
                    .map(|entry| entry.unwrap().path()),
            );
            Vec::new()
        } else if meta.is_symlink() {
            std::fs::read_link(&path)
                .unwrap()
                .into_os_string()
                .into_encoded_bytes()
        } else {
            std::fs::read(&path).unwrap()
        };
        found.insert(path, (meta.permissions().mode(), content));
    }
    found
}

fn succeeds(program: &str, args: &[String]) -> bool {
    Command::new(program)
        .args(args)
        .output()
        .is_ok_and(|output| output.status.success())
}

/// A command prefix that runs the rest in a network namespace with no
/// configured interface, keeping the current user's identity.
fn without_network(root: &Path) -> Vec<String> {
    let words = |text: &str| text.split(' ').map(str::to_owned).collect::<Vec<_>>();
    let meta = std::fs::metadata(root).unwrap();
    let candidates = [
        words("unshare --map-root-user --net --"),
        // Hosts that forbid unprivileged user namespaces but allow sudo.
        words(&format!(
            "sudo -n unshare --net -- setpriv --reuid={} --regid={} --clear-groups --",
            meta.uid(),
            meta.gid()
        )),
    ];
    candidates
        .into_iter()
        .find(|prefix| {
            let mut probe = prefix[1..].to_vec();
            probe.push("true".to_owned());
            succeeds(&prefix[0], &probe)
        })
        .expect("this test needs `unshare --net`, unprivileged or through sudo")
}

#[test]
fn runs_without_network_and_leaves_home_and_cwd_unchanged() {
    let (_guard, root) = setup();
    let (home, work) = (root.join("home"), root.join("work"));
    std::fs::create_dir_all(home.join(".config/host")).unwrap();
    std::fs::write(home.join(".config/host/settings.json"), b"{}").unwrap();
    std::fs::write(home.join(".profile"), b"# mine\n").unwrap();
    std::fs::create_dir(&work).unwrap();
    std::fs::write(work.join("keep"), b"mine").unwrap();
    let dir = work.join("cfg");
    let before = (tree(&home, &dir), tree(&work, &dir));

    let mut prefix = without_network(&root);
    // Where strace exists, also require that no socket call is even attempted.
    let trace = root.join("network.trace");
    if succeeds("strace", &["-V".to_owned()]) {
        prefix.extend(["strace", "-f", "-qq", "-e", "trace=%network", "-o"].map(str::to_owned));
        prefix.push(trace.to_str().unwrap().to_owned());
    }
    let output = Command::new(&prefix[0])
        .args(&prefix[1..])
        .arg(env!("CARGO_BIN_EXE_rsia"))
        .args(["init", "files", "--dir", "cfg"])
        .current_dir(&work)
        .env("HOME", &home)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(listing(&dir).len(), 13);
    assert_eq!((tree(&home, &dir), tree(&work, &dir)), before);
    if let Ok(calls) = std::fs::read_to_string(&trace) {
        assert!(!calls.contains('('), "{calls}");
    }
}

#[test]
fn the_printed_commands_start_serve() {
    let (_guard, root) = setup();
    // A working directory other users can read, and a path that needs quoting.
    let work = root.join("work");
    std::fs::create_dir(&work).unwrap();
    std::fs::set_permissions(&work, std::fs::Permissions::from_mode(0o755)).unwrap();
    let output = rsia(&work, &["init", "files", "--dir", "my cfg's $HOME"]);
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    let mut lines = text
        .lines()
        .skip_while(|line| *line != "Start the server with these two commands:")
        .skip(1);
    let prepare = lines.next().unwrap();
    let serve = lines.next().unwrap();
    assert!(prepare.starts_with("mkdir "), "{text}");
    assert!(serve.starts_with("RSIA_"), "{text}");
    assert_eq!(
        listing(&work),
        BTreeSet::from(["my cfg's $HOME".to_owned()])
    );

    let bin = Path::new(env!("CARGO_BIN_EXE_rsia")).parent().unwrap();
    let path = format!("{}:/usr/bin:/bin", bin.display());
    let shell = |script: &str| {
        let mut command = Command::new("sh");
        command
            .args(["-c", script])
            .current_dir(&work)
            .env_clear()
            .env("HOME", &work)
            .env("PATH", &path);
        command
    };
    assert!(shell(prepare).status().unwrap().success(), "{prepare}");
    // The printed line as it is, plus a free port; `exec` so that the child can be killed.
    let mut child = shell(&format!("exec env {serve} --bind 127.0.0.1:0"))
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
    let data_dir = work.join("my cfg's $HOME-data");
    assert_eq!(mode(&data_dir), 0o700);
    assert!(data_dir.join("rsia.sqlite3").is_file());
    let dir = work.join("my cfg's $HOME");
    assert_eq!(listing(&dir).len(), 13);
    for token in tokens(&dir) {
        assert!(!log.contains(&token) && !tail.contains(&token));
    }
}
