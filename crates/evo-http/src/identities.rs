//! Multi-identity authentication file (`rsia.identities.v1`), FD-validated
//! credential loading, SHA-256 admin credential support, and HTTP-layer
//! Observer representation (plan2:AM-22, plan2:D-51, plan2:D-97, plan2:D-112).

use crate::{AuthIdentity, AuthRegistry};
use evo_core::{Role, hash, identifier};
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Number, Value};
use std::{
    collections::BTreeSet,
    ffi::OsString,
    fmt,
    path::{Path, PathBuf},
};

/// Schema identifier of the local identities configuration file (plan2:AM-22).
pub const IDENTITIES_SCHEMA_V1: &str = "rsia.identities.v1";

/// Maximum accepted byte length of `rsia.identities.v1` (64 KiB, plan2:AM-22).
pub const MAX_IDENTITIES_FILE_BYTES: usize = 64 * 1024;

/// Minimum token length in UTF-8 bytes (plan2:AM-22).
pub const MIN_TOKEN_BYTES: usize = 16;

/// Maximum token length in UTF-8 bytes (plan2:AM-22).
pub const MAX_TOKEN_BYTES: usize = 4096;

/// Maximum raw token file length in bytes (4096 bytes plus at most one trailing LF).
pub const MAX_TOKEN_FILE_BYTES: usize = MAX_TOKEN_BYTES + 1;

/// Maximum count of `agent` entries in `rsia.identities.v1`.
pub const MAX_AGENTS: usize = 8;

/// Maximum count of `host` entries in `rsia.identities.v1`.
pub const MAX_HOSTS: usize = 8;

/// Maximum count of `observer` entries in `rsia.identities.v1`.
pub const MAX_OBSERVERS: usize = 1;

/// Kernel actor name mapped for every authenticated Host entry (plan2:AM-42).
pub const GATEWAY_HOST_ACTOR: &str = "reference-host-gateway";

/// Built-in service admin actor name.
pub const SERVICE_ADMIN_ACTOR: &str = "service-admin";

/// Fixed reserved actor names forbidden in `rsia.identities.v1` (plan2:AM-22,
/// plan2:D-97, plan2:D-112). The configured `--evaluator-actor` is also reserved.
pub const RESERVED_ACTORS: [&str; 8] = [
    SERVICE_ADMIN_ACTOR,
    GATEWAY_HOST_ACTOR,
    "rsia-engine-worker",
    "rsia-dev-executor",
    "rsia-dev-grader",
    "rsia-engine-dev-executor",
    "rsia-engine-dev-grader",
    "rsia-restore-scrub",
];

/// HTTP-layer authenticated role. `evo_core::Role` stays unchanged; `Observer`
/// exists only at the HTTP layer (plan2:AM-22, plan2:AM-27).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthRole {
    /// A kernel role from `evo_core::Role`.
    Core(Role),
    /// Read-only observer principal; allowed on health endpoints and read-only views.
    Observer,
}

impl AuthRole {
    /// Canonical lowercase role label serialized in `GET /v2/health`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Core(Role::Agent) => "agent",
            Self::Core(Role::Host) => "host",
            Self::Core(Role::Evaluator) => "evaluator",
            Self::Core(Role::Admin) => "admin",
            Self::Core(Role::Worker) => "worker",
            Self::Observer => "observer",
        }
    }

    /// Underlying `evo_core::Role`, if this principal maps to a kernel role.
    #[must_use]
    pub const fn core_role(self) -> Option<Role> {
        match self {
            Self::Core(role) => Some(role),
            Self::Observer => None,
        }
    }

    /// Whether this role may access `GET /v1/health` and `GET /v2/health`.
    #[must_use]
    pub const fn can_read_health(self) -> bool {
        matches!(
            self,
            Self::Core(Role::Agent | Role::Host | Role::Admin | Role::Evaluator) | Self::Observer
        )
    }

    /// Whether this role may call registered `POST /v1/manage/view.*` endpoints
    /// (`plan2:AM-27`, `plan2:H1-02`).
    #[must_use]
    pub const fn can_read_views(self) -> bool {
        matches!(
            self,
            Self::Core(Role::Admin | Role::Evaluator) | Self::Observer
        )
    }

    /// Whether this role participates in `ManagementDispatcher` contexts.
    #[must_use]
    pub const fn is_management(self) -> bool {
        matches!(self, Self::Core(Role::Admin | Role::Evaluator))
    }
}

impl From<Role> for AuthRole {
    fn from(role: Role) -> Self {
        Self::Core(role)
    }
}

impl Serialize for AuthRole {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for AuthRole {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        match raw.as_str() {
            "agent" => Ok(Self::Core(Role::Agent)),
            "host" => Ok(Self::Core(Role::Host)),
            "evaluator" => Ok(Self::Core(Role::Evaluator)),
            "admin" => Ok(Self::Core(Role::Admin)),
            "worker" => Ok(Self::Core(Role::Worker)),
            "observer" => Ok(Self::Observer),
            _ => Err(serde::de::Error::custom("unknown auth role")),
        }
    }
}

/// Startup credential material accepted by [`AuthRegistry::from_credentials`].
#[derive(Clone)]
pub enum AuthCredential {
    /// Plaintext bearer token hashed once at startup.
    Plaintext(String),
    /// Pre-hashed lowercase 64-character SHA-256 hex digest (plan2:D-49).
    Sha256Hex(String),
}

impl fmt::Debug for AuthCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plaintext(_) => f.write_str("AuthCredential::Plaintext(<redacted>)"),
            Self::Sha256Hex(_) => f.write_str("AuthCredential::Sha256Hex(<redacted>)"),
        }
    }
}

impl AuthCredential {
    pub(crate) fn into_digest(self) -> evo_core::Result<String> {
        match self {
            Self::Plaintext(token) => {
                validate_token_str(&token).map_err(|_| {
                    evo_core::Error::Invalid(
                        "auth token must be 16..=4096 bytes without control characters".into(),
                    )
                })?;
                Ok(hash(token.as_bytes()))
            }
            Self::Sha256Hex(digest) => {
                validate_admin_token_sha256(&digest).map_err(|_| {
                    evo_core::Error::Invalid(
                        "auth token digest must be 64 lowercase hexadecimal characters".into(),
                    )
                })?;
                Ok(digest)
            }
        }
    }
}

/// Machine-readable stderr class emitted on identity validation failure
/// (plan2:AM-22, registered in `governance/error-code-exceptions.toml`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityErrorClass {
    IdentityFileInvalidPermissions,
    IdentityFileOwnerMismatch,
    IdentityFileSymlink,
    IdentitySchemaInvalid,
    IdentityNamespaceMismatch,
    IdentityCountOutOfRange,
    IdentityDuplicateActor,
    IdentityReservedActor,
    IdentityHostClassInvalid,
    IdentityTokenInvalid,
    IdentityTokenDuplicate,
    IdentitySourceConflict,
    AdminCredentialSourceConflict,
    AdminTokenDigestInvalid,
}

impl IdentityErrorClass {
    /// Exact stderr class identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IdentityFileInvalidPermissions => "identity_file_invalid_permissions",
            Self::IdentityFileOwnerMismatch => "identity_file_owner_mismatch",
            Self::IdentityFileSymlink => "identity_file_symlink",
            Self::IdentitySchemaInvalid => "identity_schema_invalid",
            Self::IdentityNamespaceMismatch => "identity_namespace_mismatch",
            Self::IdentityCountOutOfRange => "identity_count_out_of_range",
            Self::IdentityDuplicateActor => "identity_duplicate_actor",
            Self::IdentityReservedActor => "identity_reserved_actor",
            Self::IdentityHostClassInvalid => "identity_host_class_invalid",
            Self::IdentityTokenInvalid => "identity_token_invalid",
            Self::IdentityTokenDuplicate => "identity_token_duplicate",
            Self::IdentitySourceConflict => "identity_source_conflict",
            Self::AdminCredentialSourceConflict => "admin_credential_source_conflict",
            Self::AdminTokenDigestInvalid => "admin_token_digest_invalid",
        }
    }
}

impl fmt::Display for IdentityErrorClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Startup identity validation error. Holds only the error class and optional
/// zero-based entry index so formatting can never emit token bytes or paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityError {
    class: IdentityErrorClass,
    entry_index: Option<usize>,
}

impl IdentityError {
    /// Creates an error with an optional entry index.
    #[must_use]
    pub const fn new(class: IdentityErrorClass, entry_index: Option<usize>) -> Self {
        Self { class, entry_index }
    }

    /// Creates an error scoped to a specific entry in `identities`.
    #[must_use]
    pub const fn with_entry(class: IdentityErrorClass, entry_index: usize) -> Self {
        Self {
            class,
            entry_index: Some(entry_index),
        }
    }

    /// Returns the stderr error class.
    #[must_use]
    pub const fn class(&self) -> IdentityErrorClass {
        self.class
    }

    /// Returns the zero-based entry index when the error pertains to an entry.
    #[must_use]
    pub const fn entry_index(&self) -> Option<usize> {
        self.entry_index
    }
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.entry_index {
            Some(index) => write!(f, "{} entry={index}", self.class.as_str()),
            None => f.write_str(self.class.as_str()),
        }
    }
}

impl std::error::Error for IdentityError {}

/// Role declared for an entry in `rsia.identities.v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityEntryRole {
    Agent,
    Host,
    Observer,
}

/// Allowed ingress declared on an `agent` entry in `rsia.identities.v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityIngress {
    Http,
    McpBridge,
}

impl IdentityIngress {
    /// Canonical lowercase ingress label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::McpBridge => "mcp_bridge",
        }
    }
}

/// Validated entry from `rsia.identities.v1` before token files are read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityEntrySpec {
    pub role: IdentityEntryRole,
    pub actor: String,
    pub token_file: PathBuf,
    pub host_class: Option<String>,
    pub ingress: Option<IdentityIngress>,
}

/// Validated `rsia.identities.v1` document before token files are read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentitiesDocument {
    pub namespace: String,
    pub entries: Vec<IdentityEntrySpec>,
}

/// Process authentication environment inputs for `rsia serve`.
#[derive(Clone, Default)]
pub struct ServeAuthEnv {
    pub identities_file: Option<OsString>,
    pub http_token: Option<OsString>,
    pub host_token: Option<OsString>,
    pub admin_token: Option<OsString>,
    pub admin_token_sha256: Option<OsString>,
    pub evaluator_token: Option<OsString>,
}

impl fmt::Debug for ServeAuthEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = |opt: &Option<OsString>| if opt.is_some() { "<set>" } else { "<unset>" };
        f.debug_struct("ServeAuthEnv")
            .field("identities_file", &state(&self.identities_file))
            .field("http_token", &state(&self.http_token))
            .field("host_token", &state(&self.host_token))
            .field("admin_token", &state(&self.admin_token))
            .field("admin_token_sha256", &state(&self.admin_token_sha256))
            .field("evaluator_token", &state(&self.evaluator_token))
            .finish()
    }
}

impl ServeAuthEnv {
    /// Reads authentication environment variables without touching argv.
    #[must_use]
    pub fn from_process_env() -> Self {
        Self {
            identities_file: std::env::var_os("RSIA_AGENT_IDENTITIES_FILE"),
            http_token: std::env::var_os("RSIA_HTTP_TOKEN"),
            host_token: std::env::var_os("RSIA_HOST_TOKEN"),
            admin_token: std::env::var_os("RSIA_ADMIN_TOKEN"),
            admin_token_sha256: std::env::var_os("RSIA_ADMIN_TOKEN_SHA256"),
            evaluator_token: std::env::var_os("RSIA_EVALUATOR_TOKEN"),
        }
    }

    /// Returns `true` when multi-identity or SHA-256 admin authentication is
    /// requested; when `false`, `rsia serve` uses the legacy single-identity path.
    #[must_use]
    pub fn uses_phase2_auth(&self) -> bool {
        self.identities_file.is_some() || self.admin_token_sha256.is_some()
    }
}

/// Validates a plaintext token string using the strict environment-token rule:
/// 16..=4096 UTF-8 bytes and no Unicode control characters (plan2:AM-22).
///
/// # Errors
///
/// Returns [`IdentityErrorClass::IdentityTokenInvalid`] if the token violates
/// the length or control-character rule.
pub fn validate_token_str(token: &str) -> Result<(), IdentityErrorClass> {
    if token.len() < MIN_TOKEN_BYTES
        || token.len() > MAX_TOKEN_BYTES
        || token.chars().any(char::is_control)
    {
        return Err(IdentityErrorClass::IdentityTokenInvalid);
    }
    Ok(())
}

/// Parses raw bytes read from a token file: strips at most one trailing LF
/// (`0x0A`), validates UTF-8, and checks [`validate_token_str`] (plan2:AM-22).
///
/// # Errors
///
/// Returns [`IdentityErrorClass::IdentityTokenInvalid`] if the content is not
/// valid UTF-8 or fails token validation after stripping at most one trailing LF.
pub fn parse_token_file_bytes(raw: &[u8]) -> Result<String, IdentityErrorClass> {
    let stripped = raw.strip_suffix(b"\n").unwrap_or(raw);
    let token =
        std::str::from_utf8(stripped).map_err(|_| IdentityErrorClass::IdentityTokenInvalid)?;
    validate_token_str(token)?;
    Ok(token.to_owned())
}

/// Validates a `RSIA_ADMIN_TOKEN_SHA256` value: exactly 64 lowercase ASCII
/// hexadecimal characters (plan2:AM-22, plan2:D-49).
///
/// # Errors
///
/// Returns [`IdentityErrorClass::AdminTokenDigestInvalid`] if invalid.
pub fn validate_admin_token_sha256(value: &str) -> Result<(), IdentityErrorClass> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(IdentityErrorClass::AdminTokenDigestInvalid);
    }
    Ok(())
}

/// Returns `true` if `value` matches `^[a-z0-9-]{1,32}$` (plan2:D-51).
#[must_use]
pub fn is_valid_host_class(value: &str) -> bool {
    (1..=32).contains(&value.len())
        && value
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

/// Parses and validates a raw `rsia.identities.v1` JSON document against
/// `serve_namespace` and `evaluator_actor` (plan2:AM-22, plan2:D-51,
/// plan2:D-97, plan2:D-112).
///
/// # Errors
///
/// Returns [`IdentityError`] carrying only the error class and optional entry
/// index.
pub fn parse_identities_document(
    raw_bytes: &[u8],
    serve_namespace: &str,
    evaluator_actor: &str,
) -> Result<IdentitiesDocument, IdentityError> {
    if raw_bytes.len() > MAX_IDENTITIES_FILE_BYTES {
        return Err(IdentityError::new(
            IdentityErrorClass::IdentitySchemaInvalid,
            None,
        ));
    }
    let root = parse_unique_json_value(raw_bytes)?;
    let Some(obj) = root.as_object() else {
        return Err(IdentityError::new(
            IdentityErrorClass::IdentitySchemaInvalid,
            None,
        ));
    };
    if obj.len() != 3 {
        return Err(IdentityError::new(
            IdentityErrorClass::IdentitySchemaInvalid,
            None,
        ));
    }
    let Some(schema) = obj.get("schema").and_then(Value::as_str) else {
        return Err(IdentityError::new(
            IdentityErrorClass::IdentitySchemaInvalid,
            None,
        ));
    };
    if schema != IDENTITIES_SCHEMA_V1 {
        return Err(IdentityError::new(
            IdentityErrorClass::IdentitySchemaInvalid,
            None,
        ));
    }
    let Some(doc_namespace) = obj.get("namespace").and_then(Value::as_str) else {
        return Err(IdentityError::new(
            IdentityErrorClass::IdentitySchemaInvalid,
            None,
        ));
    };
    let Some(raw_entries) = obj.get("identities").and_then(Value::as_array) else {
        return Err(IdentityError::new(
            IdentityErrorClass::IdentitySchemaInvalid,
            None,
        ));
    };
    if doc_namespace != serve_namespace {
        return Err(IdentityError::new(
            IdentityErrorClass::IdentityNamespaceMismatch,
            None,
        ));
    }
    if identifier(doc_namespace).is_err() {
        return Err(IdentityError::new(
            IdentityErrorClass::IdentitySchemaInvalid,
            None,
        ));
    }

    let mut entries = Vec::with_capacity(raw_entries.len());
    let mut seen_actors = BTreeSet::new();
    let mut agent_host_classes = BTreeSet::new();
    let mut seen_host_classes = BTreeSet::new();
    let mut host_entries: Vec<(usize, String)> = Vec::new();
    let mut agent_count = 0usize;
    let mut host_count = 0usize;
    let mut observer_count = 0usize;

    for (idx, raw_entry) in raw_entries.iter().enumerate() {
        let Some(entry_obj) = raw_entry.as_object() else {
            return Err(IdentityError::with_entry(
                IdentityErrorClass::IdentitySchemaInvalid,
                idx,
            ));
        };
        for key in entry_obj.keys() {
            if !matches!(
                key.as_str(),
                "role" | "actor" | "token_file" | "host_class" | "ingress"
            ) {
                return Err(IdentityError::with_entry(
                    IdentityErrorClass::IdentitySchemaInvalid,
                    idx,
                ));
            }
        }
        let Some(role_str) = entry_obj.get("role").and_then(Value::as_str) else {
            return Err(IdentityError::with_entry(
                IdentityErrorClass::IdentitySchemaInvalid,
                idx,
            ));
        };
        let role = match role_str {
            "agent" => IdentityEntryRole::Agent,
            "host" => IdentityEntryRole::Host,
            "observer" => IdentityEntryRole::Observer,
            _ => {
                return Err(IdentityError::with_entry(
                    IdentityErrorClass::IdentitySchemaInvalid,
                    idx,
                ));
            }
        };
        let Some(actor) = entry_obj.get("actor").and_then(Value::as_str) else {
            return Err(IdentityError::with_entry(
                IdentityErrorClass::IdentitySchemaInvalid,
                idx,
            ));
        };
        let Some(token_file) = entry_obj.get("token_file").and_then(Value::as_str) else {
            return Err(IdentityError::with_entry(
                IdentityErrorClass::IdentitySchemaInvalid,
                idx,
            ));
        };
        if token_file.is_empty() {
            return Err(IdentityError::with_entry(
                IdentityErrorClass::IdentitySchemaInvalid,
                idx,
            ));
        }

        let (host_class, ingress) = match role {
            IdentityEntryRole::Agent => {
                let Some(hc) = entry_obj.get("host_class").and_then(Value::as_str) else {
                    return Err(IdentityError::with_entry(
                        IdentityErrorClass::IdentitySchemaInvalid,
                        idx,
                    ));
                };
                let Some(ing_str) = entry_obj.get("ingress").and_then(Value::as_str) else {
                    return Err(IdentityError::with_entry(
                        IdentityErrorClass::IdentitySchemaInvalid,
                        idx,
                    ));
                };
                let ing = match ing_str {
                    "http" => IdentityIngress::Http,
                    "mcp_bridge" => IdentityIngress::McpBridge,
                    _ => {
                        return Err(IdentityError::with_entry(
                            IdentityErrorClass::IdentitySchemaInvalid,
                            idx,
                        ));
                    }
                };
                (Some(hc.to_owned()), Some(ing))
            }
            IdentityEntryRole::Host => {
                if entry_obj.contains_key("ingress") {
                    return Err(IdentityError::with_entry(
                        IdentityErrorClass::IdentitySchemaInvalid,
                        idx,
                    ));
                }
                let Some(hc) = entry_obj.get("host_class").and_then(Value::as_str) else {
                    return Err(IdentityError::with_entry(
                        IdentityErrorClass::IdentitySchemaInvalid,
                        idx,
                    ));
                };
                (Some(hc.to_owned()), None)
            }
            IdentityEntryRole::Observer => {
                if entry_obj.contains_key("host_class") || entry_obj.contains_key("ingress") {
                    return Err(IdentityError::with_entry(
                        IdentityErrorClass::IdentitySchemaInvalid,
                        idx,
                    ));
                }
                (None, None)
            }
        };

        if let Some(hc) = host_class.as_deref()
            && !is_valid_host_class(hc)
        {
            return Err(IdentityError::with_entry(
                IdentityErrorClass::IdentityHostClassInvalid,
                idx,
            ));
        }

        if identifier(actor).is_err() {
            return Err(IdentityError::with_entry(
                IdentityErrorClass::IdentitySchemaInvalid,
                idx,
            ));
        }
        if RESERVED_ACTORS.contains(&actor) || actor == evaluator_actor {
            return Err(IdentityError::with_entry(
                IdentityErrorClass::IdentityReservedActor,
                idx,
            ));
        }
        if !seen_actors.insert(actor.to_owned()) {
            return Err(IdentityError::with_entry(
                IdentityErrorClass::IdentityDuplicateActor,
                idx,
            ));
        }

        match role {
            IdentityEntryRole::Agent => {
                agent_count += 1;
                if agent_count > MAX_AGENTS {
                    return Err(IdentityError::with_entry(
                        IdentityErrorClass::IdentityCountOutOfRange,
                        idx,
                    ));
                }
                if let Some(hc) = host_class.as_ref() {
                    agent_host_classes.insert(hc.clone());
                }
            }
            IdentityEntryRole::Host => {
                host_count += 1;
                if host_count > MAX_HOSTS {
                    return Err(IdentityError::with_entry(
                        IdentityErrorClass::IdentityCountOutOfRange,
                        idx,
                    ));
                }
                if let Some(hc) = host_class.as_ref() {
                    if !seen_host_classes.insert(hc.clone()) {
                        return Err(IdentityError::with_entry(
                            IdentityErrorClass::IdentityCountOutOfRange,
                            idx,
                        ));
                    }
                    host_entries.push((idx, hc.clone()));
                }
            }
            IdentityEntryRole::Observer => {
                observer_count += 1;
                if observer_count > MAX_OBSERVERS {
                    return Err(IdentityError::with_entry(
                        IdentityErrorClass::IdentityCountOutOfRange,
                        idx,
                    ));
                }
            }
        }

        entries.push(IdentityEntrySpec {
            role,
            actor: actor.to_owned(),
            token_file: PathBuf::from(token_file),
            host_class,
            ingress,
        });
    }

    if agent_count == 0 {
        return Err(IdentityError::new(
            IdentityErrorClass::IdentityCountOutOfRange,
            None,
        ));
    }
    for (host_idx, host_class) in host_entries {
        if !agent_host_classes.contains(&host_class) {
            return Err(IdentityError::with_entry(
                IdentityErrorClass::IdentityCountOutOfRange,
                host_idx,
            ));
        }
    }

    Ok(IdentitiesDocument {
        namespace: doc_namespace.to_owned(),
        entries,
    })
}

/// Returns the current process effective UID using safe platform mechanisms
/// without `unsafe` FFI (Linux `/proc/self/status`, macOS `/usr/bin/id -u`).
///
/// # Errors
///
/// Returns [`IdentityErrorClass::IdentityFileOwnerMismatch`] if the effective
/// UID cannot be determined.
pub fn current_effective_uid() -> Result<u32, IdentityError> {
    current_effective_uid_impl()
        .ok_or_else(|| IdentityError::new(IdentityErrorClass::IdentityFileOwnerMismatch, None))
}

#[cfg(target_os = "linux")]
fn current_effective_uid_impl() -> Option<u32> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().nth(1)?.parse::<u32>().ok();
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn current_effective_uid_impl() -> Option<u32> {
    use std::process::{Command, Stdio};

    let run = |program: &str| {
        Command::new(program)
            .arg("-u")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
    };
    let output = match run("/usr/bin/id") {
        Ok(out) => out,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => run("id").ok()?,
        Err(_) => return None,
    };
    if !output.status.success() {
        return None;
    }
    std::str::from_utf8(&output.stdout)
        .ok()?
        .trim()
        .parse::<u32>()
        .ok()
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn current_effective_uid_impl() -> Option<u32> {
    None
}

#[cfg(unix)]
fn open_private_regular_file(
    path: &Path,
    expected_euid: u32,
    max_bytes: usize,
    too_large_class: IdentityErrorClass,
    entry_index: Option<usize>,
) -> Result<Vec<u8>, IdentityError> {
    open_private_regular_file_with_hook(
        path,
        expected_euid,
        max_bytes,
        too_large_class,
        entry_index,
        |_| {},
    )
}

#[cfg(unix)]
fn open_private_regular_file_with_hook<F>(
    path: &Path,
    expected_euid: u32,
    max_bytes: usize,
    too_large_class: IdentityErrorClass,
    entry_index: Option<usize>,
    between_lstat_and_open: F,
) -> Result<Vec<u8>, IdentityError>
where
    F: FnOnce(&Path),
{
    use std::fs::OpenOptions;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    // Architecture-specific POSIX open(2) flags and ELOOP errno so we verify
    // symlink/type/owner/mode before opening (ensuring another user's 0600 file
    // reports owner mismatch instead of EACCES) and re-verify the same open
    // descriptor (dev/ino, type, owner, mode, bounded length) with zero unsafe
    // code (plan2:AM-22).
    #[cfg(target_os = "macos")]
    const OPEN_FLAGS: i32 = 0x0000_0100 | 0x0000_0004 | 0x0100_0000; // O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC
    #[cfg(target_os = "macos")]
    const ELOOP: i32 = 62;

    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    const OPEN_FLAGS: i32 = 0o0100000 | 0o0004000 | 0o2000000; // O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC

    #[cfg(all(
        target_os = "linux",
        not(any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        ))
    ))]
    const OPEN_FLAGS: i32 = 0o0400000 | 0o0004000 | 0o2000000; // O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC

    #[cfg(target_os = "linux")]
    const ELOOP: i32 = 40;

    if !path.is_absolute() {
        return Err(IdentityError::new(
            IdentityErrorClass::IdentityFileInvalidPermissions,
            entry_index,
        ));
    }

    let lstat_meta = std::fs::symlink_metadata(path).map_err(|err| {
        if err.raw_os_error() == Some(ELOOP) {
            IdentityError::new(IdentityErrorClass::IdentityFileSymlink, entry_index)
        } else {
            IdentityError::new(
                IdentityErrorClass::IdentityFileInvalidPermissions,
                entry_index,
            )
        }
    })?;
    if lstat_meta.file_type().is_symlink() {
        return Err(IdentityError::new(
            IdentityErrorClass::IdentityFileSymlink,
            entry_index,
        ));
    }
    if !lstat_meta.file_type().is_file() {
        return Err(IdentityError::new(
            IdentityErrorClass::IdentityFileInvalidPermissions,
            entry_index,
        ));
    }
    if lstat_meta.uid() != expected_euid {
        return Err(IdentityError::new(
            IdentityErrorClass::IdentityFileOwnerMismatch,
            entry_index,
        ));
    }
    if (lstat_meta.mode() & 0o7777) != 0o0600 {
        return Err(IdentityError::new(
            IdentityErrorClass::IdentityFileInvalidPermissions,
            entry_index,
        ));
    }

    between_lstat_and_open(path);

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(OPEN_FLAGS)
        .open(path)
        .map_err(|err| {
            if err.raw_os_error() == Some(ELOOP) {
                IdentityError::new(IdentityErrorClass::IdentityFileSymlink, entry_index)
            } else {
                IdentityError::new(
                    IdentityErrorClass::IdentityFileInvalidPermissions,
                    entry_index,
                )
            }
        })?;

    let meta = file.metadata().map_err(|_| {
        IdentityError::new(
            IdentityErrorClass::IdentityFileInvalidPermissions,
            entry_index,
        )
    })?;
    if meta.dev() != lstat_meta.dev() || meta.ino() != lstat_meta.ino() {
        return Err(IdentityError::new(
            IdentityErrorClass::IdentityFileInvalidPermissions,
            entry_index,
        ));
    }
    if !meta.file_type().is_file() {
        return Err(IdentityError::new(
            IdentityErrorClass::IdentityFileInvalidPermissions,
            entry_index,
        ));
    }
    if meta.uid() != expected_euid {
        return Err(IdentityError::new(
            IdentityErrorClass::IdentityFileOwnerMismatch,
            entry_index,
        ));
    }
    if (meta.mode() & 0o7777) != 0o0600 {
        return Err(IdentityError::new(
            IdentityErrorClass::IdentityFileInvalidPermissions,
            entry_index,
        ));
    }
    read_bounded_private_bytes(file, meta.len(), max_bytes, too_large_class, entry_index)
}

/// Three defense-in-depth length guards for private credential/identity reads:
/// 1. `reported_len > max_bytes`: reject oversized files via `fstat` metadata
///    before allocating or reading a single byte.
/// 2. `reader.take(max_bytes + 1)`: cap heap allocation even if the file grows
///    concurrently after `fstat` or reports a smaller synthetic `st_size`.
/// 3. `buffer.len() > max_bytes`: reject any read that exceeded `max_bytes`
///    after `fstat` passed.
fn read_bounded_private_bytes<R: std::io::Read>(
    reader: R,
    reported_len: u64,
    max_bytes: usize,
    too_large_class: IdentityErrorClass,
    entry_index: Option<usize>,
) -> Result<Vec<u8>, IdentityError> {
    if reported_len > max_bytes as u64 {
        return Err(IdentityError::new(too_large_class, entry_index));
    }

    let mut buffer = Vec::new();
    std::io::Read::read_to_end(
        &mut std::io::Read::take(reader, (max_bytes + 1) as u64),
        &mut buffer,
    )
    .map_err(|_| {
        IdentityError::new(
            IdentityErrorClass::IdentityFileInvalidPermissions,
            entry_index,
        )
    })?;
    if buffer.len() > max_bytes {
        return Err(IdentityError::new(too_large_class, entry_index));
    }
    Ok(buffer)
}

#[cfg(not(unix))]
fn open_private_regular_file(
    _path: &Path,
    _expected_euid: u32,
    _max_bytes: usize,
    _too_large_class: IdentityErrorClass,
    entry_index: Option<usize>,
) -> Result<Vec<u8>, IdentityError> {
    Err(IdentityError::new(
        IdentityErrorClass::IdentityFileInvalidPermissions,
        entry_index,
    ))
}

fn parse_env_plaintext_token(raw: &OsString) -> Result<String, IdentityError> {
    let token = raw
        .to_str()
        .ok_or_else(|| IdentityError::new(IdentityErrorClass::IdentityTokenInvalid, None))?;
    validate_token_str(token).map_err(|class| IdentityError::new(class, None))?;
    Ok(token.to_owned())
}

fn parse_env_admin_digest(raw: &OsString) -> Result<String, IdentityError> {
    let digest = raw
        .to_str()
        .ok_or_else(|| IdentityError::new(IdentityErrorClass::AdminTokenDigestInvalid, None))?;
    validate_admin_token_sha256(digest).map_err(|class| IdentityError::new(class, None))?;
    Ok(digest.to_owned())
}

/// Loads and validates the complete [`AuthRegistry`] for `rsia serve` using
/// the current process effective UID. Performs zero partial loading and must
/// run before binding any listening socket (plan2:AM-22).
///
/// # Errors
///
/// Returns [`IdentityError`] carrying only the error class and optional entry
/// index.
pub fn load_serve_auth_registry(
    env: &ServeAuthEnv,
    serve_namespace: &str,
    serve_actor: &str,
    evaluator_actor: &str,
) -> Result<AuthRegistry, IdentityError> {
    let euid = current_effective_uid()?;
    load_serve_auth_registry_with_euid(env, serve_namespace, serve_actor, evaluator_actor, euid)
}

/// Testable entry point for [`load_serve_auth_registry`] accepting an explicit
/// `expected_euid`.
///
/// # Errors
///
/// Returns [`IdentityError`] carrying only the error class and optional entry
/// index.
pub fn load_serve_auth_registry_with_euid(
    env: &ServeAuthEnv,
    serve_namespace: &str,
    serve_actor: &str,
    evaluator_actor: &str,
    expected_euid: u32,
) -> Result<AuthRegistry, IdentityError> {
    if env.identities_file.is_some() && (env.http_token.is_some() || env.host_token.is_some()) {
        return Err(IdentityError::new(
            IdentityErrorClass::IdentitySourceConflict,
            None,
        ));
    }

    let admin_credential = match (&env.admin_token, &env.admin_token_sha256) {
        (Some(raw), None) => Some(AuthCredential::Plaintext(parse_env_plaintext_token(raw)?)),
        (None, Some(raw)) => Some(AuthCredential::Sha256Hex(parse_env_admin_digest(raw)?)),
        (None, None) => None,
        (Some(_), Some(_)) => {
            return Err(IdentityError::new(
                IdentityErrorClass::AdminCredentialSourceConflict,
                None,
            ));
        }
    };
    let evaluator_credential = match &env.evaluator_token {
        Some(raw) => Some(AuthCredential::Plaintext(parse_env_plaintext_token(raw)?)),
        None => None,
    };

    let mut seen_digests = BTreeSet::new();
    let mut preloaded: Vec<(AuthCredential, AuthIdentity)> = Vec::new();

    if let Some(identities_file) = &env.identities_file {
        let admin_digest = match &admin_credential {
            Some(AuthCredential::Plaintext(tok)) => Some(hash(tok.as_bytes())),
            Some(AuthCredential::Sha256Hex(dig)) => Some(dig.clone()),
            None => None,
        };
        if let Some(digest) = admin_digest {
            seen_digests.insert(digest);
        }
        if let Some(AuthCredential::Plaintext(tok)) = &evaluator_credential {
            let digest = hash(tok.as_bytes());
            if !seen_digests.insert(digest) {
                return Err(IdentityError::new(
                    IdentityErrorClass::IdentityTokenDuplicate,
                    None,
                ));
            }
        }

        let id_path = PathBuf::from(identities_file);
        let raw_doc = open_private_regular_file(
            &id_path,
            expected_euid,
            MAX_IDENTITIES_FILE_BYTES,
            IdentityErrorClass::IdentitySchemaInvalid,
            None,
        )?;
        let document = parse_identities_document(&raw_doc, serve_namespace, evaluator_actor)?;

        if let Some(cred) = admin_credential {
            let identity = AuthIdentity::new(&document.namespace, SERVICE_ADMIN_ACTOR, Role::Admin)
                .map_err(|_| IdentityError::new(IdentityErrorClass::IdentitySchemaInvalid, None))?;
            preloaded.push((cred, identity));
        }
        if let Some(cred) = evaluator_credential {
            let identity = AuthIdentity::new(&document.namespace, evaluator_actor, Role::Evaluator)
                .map_err(|_| IdentityError::new(IdentityErrorClass::IdentitySchemaInvalid, None))?;
            preloaded.push((cred, identity));
        }

        for (idx, entry) in document.entries.iter().enumerate() {
            let raw_token = open_private_regular_file(
                &entry.token_file,
                expected_euid,
                MAX_TOKEN_FILE_BYTES,
                IdentityErrorClass::IdentityTokenInvalid,
                Some(idx),
            )?;
            let token = parse_token_file_bytes(&raw_token)
                .map_err(|class| IdentityError::with_entry(class, idx))?;
            let digest = hash(token.as_bytes());
            if !seen_digests.insert(digest) {
                return Err(IdentityError::with_entry(
                    IdentityErrorClass::IdentityTokenDuplicate,
                    idx,
                ));
            }

            let identity = match entry.role {
                IdentityEntryRole::Agent => {
                    let host_class = entry.host_class.clone().ok_or_else(|| {
                        IdentityError::with_entry(IdentityErrorClass::IdentitySchemaInvalid, idx)
                    })?;
                    let ingress = entry.ingress.ok_or_else(|| {
                        IdentityError::with_entry(IdentityErrorClass::IdentitySchemaInvalid, idx)
                    })?;
                    AuthIdentity::from_agent_entry(
                        &document.namespace,
                        &entry.actor,
                        host_class,
                        ingress.as_str().to_owned(),
                    )
                    .map_err(|_| {
                        IdentityError::with_entry(IdentityErrorClass::IdentitySchemaInvalid, idx)
                    })?
                }
                IdentityEntryRole::Host => {
                    let host_class = entry.host_class.clone().ok_or_else(|| {
                        IdentityError::with_entry(IdentityErrorClass::IdentitySchemaInvalid, idx)
                    })?;
                    AuthIdentity::from_host_entry(&document.namespace, &entry.actor, host_class)
                        .map_err(|_| {
                            IdentityError::with_entry(
                                IdentityErrorClass::IdentitySchemaInvalid,
                                idx,
                            )
                        })?
                }
                IdentityEntryRole::Observer => {
                    AuthIdentity::observer(&document.namespace, &entry.actor).map_err(|_| {
                        IdentityError::with_entry(IdentityErrorClass::IdentitySchemaInvalid, idx)
                    })?
                }
            };
            preloaded.push((AuthCredential::Plaintext(token), identity));
        }
    } else {
        if let Some(raw) = &env.http_token {
            let tok = parse_env_plaintext_token(raw)?;
            if !seen_digests.insert(hash(tok.as_bytes())) {
                return Err(IdentityError::new(
                    IdentityErrorClass::IdentityTokenDuplicate,
                    None,
                ));
            }
            let identity = AuthIdentity::new(serve_namespace, serve_actor, Role::Agent)
                .map_err(|_| IdentityError::new(IdentityErrorClass::IdentitySchemaInvalid, None))?;
            preloaded.push((AuthCredential::Plaintext(tok), identity));
        }
        if let Some(raw) = &env.host_token {
            let tok = parse_env_plaintext_token(raw)?;
            if !seen_digests.insert(hash(tok.as_bytes())) {
                return Err(IdentityError::new(
                    IdentityErrorClass::IdentityTokenDuplicate,
                    None,
                ));
            }
            let identity = AuthIdentity::new(serve_namespace, GATEWAY_HOST_ACTOR, Role::Host)
                .map_err(|_| IdentityError::new(IdentityErrorClass::IdentitySchemaInvalid, None))?;
            preloaded.push((AuthCredential::Plaintext(tok), identity));
        }
        if let Some(cred) = admin_credential {
            let digest = match &cred {
                AuthCredential::Plaintext(tok) => hash(tok.as_bytes()),
                AuthCredential::Sha256Hex(dig) => dig.clone(),
            };
            if !seen_digests.insert(digest) {
                return Err(IdentityError::new(
                    IdentityErrorClass::IdentityTokenDuplicate,
                    None,
                ));
            }
            let identity = AuthIdentity::new(serve_namespace, SERVICE_ADMIN_ACTOR, Role::Admin)
                .map_err(|_| IdentityError::new(IdentityErrorClass::IdentitySchemaInvalid, None))?;
            preloaded.push((cred, identity));
        }
        if let Some(cred) = evaluator_credential {
            let digest = match &cred {
                AuthCredential::Plaintext(tok) => hash(tok.as_bytes()),
                AuthCredential::Sha256Hex(dig) => dig.clone(),
            };
            if !seen_digests.insert(digest) {
                return Err(IdentityError::new(
                    IdentityErrorClass::IdentityTokenDuplicate,
                    None,
                ));
            }
            let identity = AuthIdentity::new(serve_namespace, evaluator_actor, Role::Evaluator)
                .map_err(|_| IdentityError::new(IdentityErrorClass::IdentitySchemaInvalid, None))?;
            preloaded.push((cred, identity));
        }
    }

    AuthRegistry::from_credentials(preloaded).map_err(|err| match err {
        evo_core::Error::Conflict(_) => {
            IdentityError::new(IdentityErrorClass::IdentityTokenDuplicate, None)
        }
        _ => IdentityError::new(IdentityErrorClass::IdentitySchemaInvalid, None),
    })
}

fn parse_unique_json_value(body: &[u8]) -> Result<Value, IdentityError> {
    let mut deserializer = serde_json::Deserializer::from_slice(body);
    let value = UniqueJsonValue::deserialize(&mut deserializer)
        .map_err(|_| IdentityError::new(IdentityErrorClass::IdentitySchemaInvalid, None))?;
    deserializer
        .end()
        .map_err(|_| IdentityError::new(IdentityErrorClass::IdentitySchemaInvalid, None))?;
    Ok(value.0)
}

struct UniqueJsonValue(Value);

impl<'de> Deserialize<'de> for UniqueJsonValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(UniqueJsonValueVisitor)
    }
}

struct UniqueJsonValueVisitor;

impl<'de> Visitor<'de> for UniqueJsonValueVisitor {
    type Value = UniqueJsonValue;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("JSON with unique object keys")
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(UniqueJsonValue(Value::Null))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(UniqueJsonValue(Value::Null))
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(UniqueJsonValue(Value::Bool(value)))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
        Ok(UniqueJsonValue(Value::Number(value.into())))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(UniqueJsonValue(Value::Number(value.into())))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Number::from_f64(value)
            .map(Value::Number)
            .map(UniqueJsonValue)
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        Ok(UniqueJsonValue(Value::String(value.into())))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(UniqueJsonValue(Value::String(value)))
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element::<UniqueJsonValue>()? {
            values.push(value.0);
        }
        Ok(UniqueJsonValue(Value::Array(values)))
    }

    fn visit_map<A>(self, mut object: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut keys = BTreeSet::new();
        let mut values = Map::new();
        while let Some(key) = object.next_key::<String>()? {
            if !keys.insert(key.clone()) {
                return Err(serde::de::Error::custom(format!(
                    "duplicate JSON key: {key}"
                )));
            }
            let value = object.next_value::<UniqueJsonValue>()?;
            values.insert(key, value.0);
        }
        Ok(UniqueJsonValue(Value::Object(values)))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs::Permissions;
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    #[test]
    fn open_private_regular_file_enforces_byte_cap_independently_of_parser() {
        let dir = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let file_path = dir.path().join("bounded.dat");
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&file_path)
            .unwrap();
        f.write_all(&[b'x'; 64]).unwrap();
        std::fs::set_permissions(&file_path, Permissions::from_mode(0o600)).unwrap();

        let euid = current_effective_uid().unwrap();
        let ok = open_private_regular_file(
            &file_path,
            euid,
            64,
            IdentityErrorClass::IdentitySchemaInvalid,
            None,
        );
        assert_eq!(ok.unwrap().len(), 64);

        let err = open_private_regular_file(
            &file_path,
            euid,
            32,
            IdentityErrorClass::IdentitySchemaInvalid,
            None,
        )
        .unwrap_err();
        assert_eq!(err.class(), IdentityErrorClass::IdentitySchemaInvalid);
    }

    #[test]
    fn open_private_regular_file_verifies_same_inode_and_fstat_after_lstat() {
        use std::os::unix::fs::symlink;
        use std::process::Command;

        let dir = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let euid = current_effective_uid().unwrap();

        let make_0600 = |name: &str, body: &[u8]| {
            let p = dir.path().join(name);
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&p)
                .unwrap();
            f.write_all(body).unwrap();
            std::fs::set_permissions(&p, Permissions::from_mode(0o600)).unwrap();
            p
        };

        // 1. Replacing the file with another valid 0600 file (different inode) between lstat and open is rejected.
        let p_swap = make_0600("swap.dat", b"original");
        let p_other = make_0600("other.dat", b"swapped");
        let err = open_private_regular_file_with_hook(
            &p_swap,
            euid,
            64,
            IdentityErrorClass::IdentitySchemaInvalid,
            Some(0),
            |p| {
                std::fs::rename(&p_other, p).unwrap();
            },
        )
        .unwrap_err();
        assert_eq!(
            err.class(),
            IdentityErrorClass::IdentityFileInvalidPermissions
        );
        assert_eq!(err.entry_index(), Some(0));

        // 2. Replacing with a symlink between lstat and open triggers O_NOFOLLOW -> IdentityFileSymlink.
        let p_sym_target = make_0600("sym-target.dat", b"target");
        let p_sym = make_0600("sym.dat", b"before");
        let err = open_private_regular_file_with_hook(
            &p_sym,
            euid,
            64,
            IdentityErrorClass::IdentitySchemaInvalid,
            None,
            |p| {
                std::fs::remove_file(p).unwrap();
                symlink(&p_sym_target, p).unwrap();
            },
        )
        .unwrap_err();
        assert_eq!(err.class(), IdentityErrorClass::IdentityFileSymlink);

        // 3. Unlinking between lstat and open triggers ENOENT -> IdentityFileInvalidPermissions (not symlink).
        let p_vanish = make_0600("vanish.dat", b"gone");
        let err = open_private_regular_file_with_hook(
            &p_vanish,
            euid,
            64,
            IdentityErrorClass::IdentitySchemaInvalid,
            None,
            |p| {
                std::fs::remove_file(p).unwrap();
            },
        )
        .unwrap_err();
        assert_eq!(
            err.class(),
            IdentityErrorClass::IdentityFileInvalidPermissions
        );

        // 4. Widening permissions in place (same inode!) between lstat and open is caught by post-open fstat.
        let p_chmod = make_0600("chmod.dat", b"same-inode");
        let err = open_private_regular_file_with_hook(
            &p_chmod,
            euid,
            64,
            IdentityErrorClass::IdentitySchemaInvalid,
            None,
            |p| {
                std::fs::set_permissions(p, Permissions::from_mode(0o644)).unwrap();
            },
        )
        .unwrap_err();
        assert_eq!(
            err.class(),
            IdentityErrorClass::IdentityFileInvalidPermissions
        );

        // 5. Replacing with a FIFO between lstat and open does not block (O_NONBLOCK) and is rejected.
        let p_fifo = make_0600("fifo-race.dat", b"before-fifo");
        let err = open_private_regular_file_with_hook(
            &p_fifo,
            euid,
            64,
            IdentityErrorClass::IdentitySchemaInvalid,
            None,
            |p| {
                std::fs::remove_file(p).unwrap();
                let st = Command::new("mkfifo")
                    .args(["-m", "0600"])
                    .arg(p)
                    .status()
                    .unwrap();
                assert!(st.success());
            },
        )
        .unwrap_err();
        assert_eq!(
            err.class(),
            IdentityErrorClass::IdentityFileInvalidPermissions
        );

        // 6. When running as root, chown in place (same inode!) between lstat and open is caught by fstat uid check.
        if euid == 0 {
            let p_chown = make_0600("chown.dat", b"same-inode-chown");
            let err = open_private_regular_file_with_hook(
                &p_chown,
                0,
                64,
                IdentityErrorClass::IdentitySchemaInvalid,
                None,
                |p| {
                    if std::os::unix::fs::chown(p, Some(65534), None).is_err() {
                        std::os::unix::fs::chown(p, Some(1), None).unwrap();
                    }
                },
            )
            .unwrap_err();
            assert_eq!(err.class(), IdentityErrorClass::IdentityFileOwnerMismatch);
        }
    }

    #[test]
    fn bounded_read_guard_1_rejects_fstat_len_before_touching_reader() {
        struct PanicReader;
        impl std::io::Read for PanicReader {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                panic!("guard 1 must reject oversized reported_len before reading");
            }
        }
        let err = read_bounded_private_bytes(
            PanicReader,
            65,
            64,
            IdentityErrorClass::IdentityTokenInvalid,
            Some(2),
        )
        .unwrap_err();
        assert_eq!(err.class(), IdentityErrorClass::IdentityTokenInvalid);
        assert_eq!(err.entry_index(), Some(2));
    }

    #[test]
    fn bounded_read_guard_2_take_caps_bytes_pulled_from_oversized_stream() {
        struct CountingReader {
            remaining: usize,
            bytes_pulled: usize,
        }
        impl std::io::Read for CountingReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let n = buf.len().min(self.remaining);
                for slot in &mut buf[..n] {
                    *slot = b'a';
                }
                self.remaining -= n;
                self.bytes_pulled += n;
                Ok(n)
            }
        }
        let mut reader = CountingReader {
            remaining: 512,
            bytes_pulled: 0,
        };
        let err = read_bounded_private_bytes(
            &mut reader,
            0,
            32,
            IdentityErrorClass::IdentitySchemaInvalid,
            None,
        )
        .unwrap_err();
        assert_eq!(err.class(), IdentityErrorClass::IdentitySchemaInvalid);
        assert_eq!(reader.bytes_pulled, 33);
    }

    #[test]
    fn bounded_read_guard_3_rejects_concurrent_growth_after_fstat() {
        // reported_len == max_bytes (passes guard 1), reader yields max_bytes + 1
        // bytes (fits within take(max_bytes + 1), caught by guard 3).
        let bytes = vec![b'x'; 65];
        let err = read_bounded_private_bytes(
            std::io::Cursor::new(bytes),
            64,
            64,
            IdentityErrorClass::IdentityTokenInvalid,
            Some(0),
        )
        .unwrap_err();
        assert_eq!(err.class(), IdentityErrorClass::IdentityTokenInvalid);
        assert_eq!(err.entry_index(), Some(0));

        // Exact boundary max_bytes passes all three guards.
        let exact = vec![b'x'; 64];
        let ok = read_bounded_private_bytes(
            std::io::Cursor::new(exact.clone()),
            64,
            64,
            IdentityErrorClass::IdentityTokenInvalid,
            None,
        )
        .unwrap();
        assert_eq!(ok, exact);
    }
}
