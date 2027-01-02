//! No shipped build can turn on the test-only seams (plan2:D-104).
use std::path::{Path, PathBuf};

const FEATURE: &str = "test-seams";

fn root() -> PathBuf {
    let package = Path::new(env!("CARGO_MANIFEST_DIR"));
    package.ancestors().nth(2).unwrap().to_path_buf()
}

/// Lines of one manifest that would turn the seams on outside a test build.
fn violations(package: &str, manifest: &str) -> Vec<String> {
    let mut section = String::new();
    let mut found = Vec::new();
    for line in manifest.lines().map(str::trim) {
        if line.starts_with('[') {
            section = line.to_owned();
        }
        if line.starts_with('#') || !line.contains(FEATURE) {
            continue;
        }
        let dev = section.contains("dev-dependencies");
        let definition = section == "[features]"
            && match package {
                "evo-core" => line == "test-seams = []",
                "evo-storage" => line == "test-seams = [\"evo-core/test-seams\"]",
                "evo-engine" => line == "test-seams = [\"evo-storage/test-seams\"]",
                _ => false,
            };
        if !dev && !definition {
            found.push(format!("{package} {section} {line}"));
        }
    }
    found
}

fn members() -> Vec<PathBuf> {
    ["crates", "apps"]
        .iter()
        .flat_map(|dir| std::fs::read_dir(root().join(dir)).unwrap())
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.join("Cargo.toml").is_file())
        .collect()
}

fn sources(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, found);
        } else if path.extension().is_some_and(|e| e == "rs") {
            found.push(path);
        }
    }
}

#[test]
fn no_normal_dependency_or_default_feature_enables_the_seams() {
    let mut all = vec![root()];
    all.extend(members());
    assert!(all.len() > 5);
    for member in all {
        let manifest = std::fs::read_to_string(member.join("Cargo.toml")).unwrap();
        let package = member.file_name().unwrap().to_str().unwrap();
        assert_eq!(violations(package, &manifest), Vec::<String>::new());
    }
}

#[test]
fn the_manifest_check_refuses_every_way_of_enabling_them() {
    for manifest in [
        "[dependencies]\nevo-storage = { path = \"x\", features = [\"test-seams\"] }",
        "[target.'cfg(unix)'.dependencies]\nevo-core = { features = [\"test-seams\"] }",
        "[dependencies.evo-core]\nfeatures = [\"test-seams\"]",
        "[features]\ndefault = [\"test-seams\"]",
        "[features]\nother = [\"evo-storage/test-seams\"]",
    ] {
        assert_eq!(violations("rsia", manifest).len(), 1, "{manifest}");
    }
    let dev = "[dev-dependencies]\nevo-storage = { path = \".\", features = [\"test-seams\"] }";
    assert!(violations("evo-storage", dev).is_empty());
}

#[test]
fn shipped_sources_do_not_open_a_store_with_seams() {
    let repo = root();
    let workspace_members = members();
    let mut scanned_packages = std::collections::BTreeSet::new();
    let mut files = Vec::new();
    for member in workspace_members {
        let package = member.file_name().unwrap().to_str().unwrap().to_owned();
        let src = member.join("src");
        if src.is_dir() {
            scanned_packages.insert(package);
            sources(&src, &mut files);
        }
    }
    for required in [
        "rsia",
        "evo-bridge",
        "evo-core",
        "evo-engine",
        "evo-http",
        "evo-mcp",
        "evo-storage",
    ] {
        assert!(
            scanned_packages.contains(required),
            "expected workspace member {required} in {scanned_packages:?}"
        );
    }
    assert!(!files.is_empty());
    for file in files {
        let relative = file.strip_prefix(&repo).unwrap().to_string_lossy();
        let text = std::fs::read_to_string(&file).unwrap();
        // Only the cfg-gated seam definitions themselves may name these symbols.
        if relative != "crates/evo-storage/src/lib.rs" {
            for symbol in [
                "open_with_seams",
                "arm_post_commit_timeout",
                "arm_after_commit_return_delay",
                "install_snapshot_seam",
            ] {
                assert!(!text.contains(symbol), "{relative} names {symbol}");
            }
        } else {
            for symbol in [
                "open_with_seams",
                "arm_post_commit_timeout",
                "arm_after_commit_return_delay",
            ] {
                assert_eq!(
                    text.matches(symbol).count(),
                    1,
                    "only the cfg-gated definition in {relative} may name {symbol}"
                );
            }
            let lines: Vec<&str> = text.lines().collect();
            for (idx, line) in lines.iter().enumerate() {
                if line.contains("fn arm_post_commit_timeout")
                    || line.contains("fn arm_after_commit_return_delay")
                    || line.contains("fn install_snapshot_seam")
                {
                    let window = lines[idx.saturating_sub(25)..idx].join("\n");
                    assert!(
                        window.contains("#[cfg(feature = \"test-seams\")]"),
                        "{relative}:{} must be gated by #[cfg(feature = \"test-seams\")]",
                        idx + 1
                    );
                }
            }
        }
        if relative != "crates/evo-core/src/clock.rs" {
            assert!(
                !text.contains("Clock::injected"),
                "{relative} names Clock::injected"
            );
        }
        if relative != "crates/evo-engine/src/development.rs" {
            assert!(
                !text.contains("with_process_uids"),
                "{relative} names with_process_uids"
            );
        }
    }
}
