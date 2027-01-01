//! `rsia init files`: writes the local identities file and token files that
//! `rsia serve` starts from (plan2:A2-30, plan2:AM-56, plan2:D-99).
//!
//! Never opens a data directory, never performs network I/O and never writes
//! a host configuration file. Everything is built in a private staging
//! directory next to the target and renamed into place, so a failure leaves no
//! partial set. Token text is only ever written to its 0600 file.

use crate::mcp_config::Tool;
use crate::quote::quote;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fmt::{self, Write as _};
use std::path::{Path, PathBuf};

/// File name of the generated identities document.
pub const IDENTITIES_FILE: &str = "identities.json";
/// File name of the Admin token; it is not listed in the identities document.
pub const ADMIN_TOKEN_FILE: &str = "admin.token";
/// Namespace written to the identities file (the `rsia serve` default).
pub const NAMESPACE: &str = "default";
/// Database file name inside the data directory that the next steps create.
const DATA_FILE: &str = "rsia.sqlite3";
/// The required tool set used when `--tools` is omitted.
pub const REQUIRED_TOOLS: [Tool; 5] = [
    Tool::ClaudeCode,
    Tool::Codex,
    Tool::Antigravity,
    Tool::Pi,
    Tool::OpenCode,
];
/// Built-in development contexts of `rsia serve`; no file or token is made for them.
pub const DEVELOPMENT_ACTORS: [&str; 3] =
    ["rsia-engine-worker", "rsia-dev-executor", "rsia-dev-grader"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitError {
    /// `--tools` is empty, unknown or repeats a tool.
    InvalidTools,
    /// `--dir` is a symlink, not a directory, owned by someone else, or unusable as a path.
    InvalidDir,
    DirNotEmpty,
    /// Random source or filesystem failure; nothing is left behind.
    Io,
}

impl InitError {
    /// Process exit code for this refusal.
    #[must_use]
    pub const fn exit_code(self) -> i32 {
        match self {
            Self::InvalidTools | Self::InvalidDir | Self::DirNotEmpty => 2,
            Self::Io => 1,
        }
    }
}

impl fmt::Display for InitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidTools => {
                "invalid_input: --tools must list distinct supported tools, comma separated"
            }
            Self::InvalidDir => {
                "invalid_input: --dir must be a new or empty directory owned by this user, \
                 not a symlink, with an existing parent and a UTF-8 path"
            }
            Self::DirNotEmpty => "init_dir_not_empty",
            Self::Io => "io_error: init files failed; nothing was created",
        })
    }
}

impl std::error::Error for InitError {}

/// Parses `--tools`; `None` selects [`REQUIRED_TOOLS`].
///
/// # Errors
///
/// [`InitError::InvalidTools`] for an unknown, empty or repeated name.
pub fn parse_tools(raw: Option<&str>) -> Result<Vec<Tool>, InitError> {
    let Some(raw) = raw else {
        return Ok(REQUIRED_TOOLS.to_vec());
    };
    let mut tools = Vec::new();
    for name in raw.split(',') {
        let tool: Tool = name.parse().map_err(|_| InitError::InvalidTools)?;
        if tools.contains(&tool) {
            return Err(InitError::InvalidTools);
        }
        tools.push(tool);
    }
    // All eight listed tools fit the identities file limits.
    Ok(tools)
}

/// What was created. Holds no token text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilesReport {
    pub dir: PathBuf,
    pub identities_file: PathBuf,
    pub admin_token_file: PathBuf,
    admin_token_sha256: String,
}

impl FilesReport {
    /// Human-readable next steps. Carries the Admin token digest, never a token.
    #[must_use]
    pub fn next_steps(&self) -> String {
        let identities = quote(&self.identities_file.to_string_lossy());
        // A sibling of `dir`, so that `dir` holds only the listed files. Serve
        // refuses a data directory that other users can read.
        let mut data_dir = self.dir.clone().into_os_string();
        data_dir.push("-data");
        let data_dir = PathBuf::from(data_dir);
        let data = quote(&data_dir.join(DATA_FILE).to_string_lossy());
        let data_dir = quote(&data_dir.to_string_lossy());
        format!(
            "Created {dir}\n\
             Admin token file: {admin}\n\
             Start the server with these two commands:\n\
             mkdir -m 0700 {data_dir}\n\
             RSIA_AGENT_IDENTITIES_FILE={identities} RSIA_ADMIN_TOKEN_SHA256={digest} \
             rsia serve --namespace {NAMESPACE} --data {data}\n\
             Development context names (built into serve, no token files): {actors}\n",
            dir = self.dir.display(),
            admin = self.admin_token_file.display(),
            digest = self.admin_token_sha256,
            actors = DEVELOPMENT_ACTORS.join(", "),
        )
    }
}

/// Creates the identities file and token files in `dir`.
///
/// # Errors
///
/// See [`InitError`]. On any error `dir` is left as it was.
#[cfg(unix)]
pub fn init_files(dir: &Path, tools: &[Tool]) -> Result<FilesReport, InitError> {
    init_files_with(dir, tools, &mut os_random_token)
}

#[cfg(not(unix))]
pub fn init_files(_dir: &Path, _tools: &[Tool]) -> Result<FilesReport, InitError> {
    // Owner-only permissions cannot be guaranteed here.
    Err(InitError::InvalidDir)
}

#[cfg(unix)]
fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

#[cfg(unix)]
fn os_random_token() -> std::io::Result<String> {
    use std::io::Read;
    let mut bytes = [0u8; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(hex(&bytes))
}

/// Removes the staging directory unless it was renamed into place.
#[cfg(unix)]
struct Staging(Option<PathBuf>);

#[cfg(unix)]
impl Drop for Staging {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_dir_all(path);
        }
    }
}

#[cfg(unix)]
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    // The mode above is filtered by the umask; set it exactly.
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Resolves `dir` to `parent/name` and refuses anything but absent or empty.
#[cfg(unix)]
fn check_target(dir: &Path) -> Result<(PathBuf, PathBuf, Option<u32>), InitError> {
    use std::os::unix::fs::MetadataExt;
    let name = dir.file_name().ok_or(InitError::InvalidDir)?;
    let parent = match dir.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let parent = std::fs::canonicalize(parent).map_err(|_| InitError::InvalidDir)?;
    let target = parent.join(name);
    if target.to_str().is_none() {
        return Err(InitError::InvalidDir);
    }
    let owner = match std::fs::symlink_metadata(&target) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return Err(InitError::Io),
        Ok(meta) if !meta.is_dir() => return Err(InitError::InvalidDir),
        Ok(meta) => {
            let mut entries = std::fs::read_dir(&target).map_err(|_| InitError::Io)?;
            if entries.next().is_some() {
                return Err(InitError::DirNotEmpty);
            }
            Some(meta.uid())
        }
    };
    Ok((parent, target, owner))
}

#[cfg(unix)]
fn init_files_with(
    dir: &Path,
    tools: &[Tool],
    token: &mut dyn FnMut() -> std::io::Result<String>,
) -> Result<FilesReport, InitError> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    if tools.is_empty()
        || tools
            .iter()
            .enumerate()
            .any(|(i, tool)| tools[..i].contains(tool))
    {
        return Err(InitError::InvalidTools);
    }
    let (parent, target, owner) = check_target(dir)?;
    let mut suffix = token().map_err(|_| InitError::Io)?;
    suffix.truncate(16);
    let staging_path = parent.join(format!(".rsia-init-{suffix}"));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&staging_path)
        .map_err(|_| InitError::Io)?;
    let mut staging = Staging(Some(staging_path.clone()));
    std::fs::set_permissions(&staging_path, std::fs::Permissions::from_mode(0o700))
        .map_err(|_| InitError::Io)?;
    let our_uid = std::fs::symlink_metadata(&staging_path)
        .map_err(|_| InitError::Io)?
        .uid();
    if owner.is_some_and(|uid| uid != our_uid) {
        return Err(InitError::InvalidDir);
    }

    let mut create_token = |file_name: &str| -> Result<String, InitError> {
        let value = token().map_err(|_| InitError::Io)?;
        write_private(&staging_path.join(file_name), value.as_bytes())
            .map_err(|_| InitError::Io)?;
        Ok(hex(&Sha256::digest(value.as_bytes())))
    };
    let mut entries: Vec<Value> = Vec::new();
    let final_path = |file_name: &str| target.join(file_name).to_string_lossy().into_owned();

    create_token("observer.token")?;
    entries.push(json!({
        "role": "observer",
        "actor": "observer",
        "token_file": final_path("observer.token"),
    }));
    for tool in tools {
        let name = tool.as_str();
        let agent_file = format!("{name}.agent.token");
        create_token(&agent_file)?;
        entries.push(json!({
            "role": "agent",
            "actor": format!("{name}-agent"),
            "token_file": final_path(&agent_file),
            "host_class": name,
            "ingress": "mcp_bridge",
        }));
        let host_file = format!("{name}.host.token");
        create_token(&host_file)?;
        entries.push(json!({
            "role": "host",
            "actor": format!("{name}-host"),
            "token_file": final_path(&host_file),
            "host_class": name,
        }));
    }
    let admin_token_sha256 = create_token(ADMIN_TOKEN_FILE)?;

    let document = json!({
        "schema": "rsia.identities.v1",
        "namespace": NAMESPACE,
        "identities": entries,
    });
    let mut bytes = serde_json::to_vec_pretty(&document).map_err(|_| InitError::Io)?;
    bytes.push(b'\n');
    write_private(&staging_path.join(IDENTITIES_FILE), &bytes).map_err(|_| InitError::Io)?;
    std::fs::File::open(&staging_path)
        .and_then(|handle| handle.sync_all())
        .map_err(|_| InitError::Io)?;

    // rename(2) replaces only an empty directory; anything that appeared in the
    // meantime makes it fail without touching the target.
    std::fs::rename(&staging_path, &target).map_err(|error| match error.kind() {
        std::io::ErrorKind::DirectoryNotEmpty => InitError::DirNotEmpty,
        std::io::ErrorKind::NotADirectory => InitError::InvalidDir,
        _ => InitError::Io,
    })?;
    staging.0 = None;
    // The set is in place; a failing directory sync must not report it as absent.
    let _ = std::fs::File::open(&parent).and_then(|handle| handle.sync_all());

    Ok(FilesReport {
        identities_file: target.join(IDENTITIES_FILE),
        admin_token_file: target.join(ADMIN_TOKEN_FILE),
        dir: target,
        admin_token_sha256,
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_failure_at_any_token_leaves_nothing_behind() {
        // 1 staging suffix + 1 observer + 5 * 2 + 1 admin = 13 random reads.
        for (precreated, fail_at) in [(false, 2), (false, 7), (false, 13), (true, 13)] {
            let root = tempfile::tempdir().unwrap();
            let dir = root.path().join("cfg");
            if precreated {
                std::fs::create_dir(&dir).unwrap();
            }
            let mut calls = 0;
            let mut source = || {
                calls += 1;
                if calls == fail_at {
                    return Err(std::io::Error::other("injected"));
                }
                os_random_token()
            };
            let result = init_files_with(&dir, &REQUIRED_TOOLS, &mut source);
            assert_eq!(result, Err(InitError::Io), "{fail_at}");
            let expected: &[&str] = if precreated { &["cfg"] } else { &[] };
            assert_eq!(names(root.path()), expected);
            if precreated {
                assert!(names(&dir).is_empty());
            }
        }
    }

    #[test]
    fn a_non_empty_target_is_refused_before_anything_is_generated() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("cfg");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("keep"), b"mine").unwrap();
        let mut calls = 0;
        let mut source = || {
            calls += 1;
            os_random_token()
        };
        let result = init_files_with(&dir, &REQUIRED_TOOLS, &mut source);
        assert_eq!(result, Err(InitError::DirNotEmpty));
        assert_eq!(calls, 0);
    }

    #[test]
    fn content_that_appears_before_the_rename_is_kept() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("cfg");
        let mut calls = 0;
        let mut source = || {
            calls += 1;
            if calls == 13 {
                std::fs::create_dir(&dir).unwrap();
                std::fs::write(dir.join("keep"), b"mine").unwrap();
            }
            os_random_token()
        };
        let result = init_files_with(&dir, &REQUIRED_TOOLS, &mut source);
        assert_eq!(result, Err(InitError::DirNotEmpty));
        assert_eq!(names(root.path()), ["cfg"]);
        assert_eq!(names(&dir), ["keep"]);
    }

    #[test]
    fn tool_lists_are_strict() {
        assert_eq!(parse_tools(None).unwrap(), REQUIRED_TOOLS);
        assert_eq!(
            parse_tools(Some("codex,generic")).unwrap(),
            [Tool::Codex, Tool::Generic]
        );
        for bad in ["", "codex,", "codex,codex", "Codex", "nope", "codex, pi"] {
            assert_eq!(
                parse_tools(Some(bad)),
                Err(InitError::InvalidTools),
                "{bad}"
            );
        }
    }
}
