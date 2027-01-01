//! Loading and checking an evaluation arm file, `rsia.eval_arm.v1`
//! (plan2:D-56, plan2:AM-48, plan2:D-86, plan2:A2-18).
//!
//! Everything here is read only and runs before the data directory is opened.
//! A loaded arm is not a release and grants no approval; it is never stored.
use evo_core::contract::{
    BUNDLE_SCHEMA_V3, BUNDLE_SCHEMA_V4, ResolvedBundleV3, ResolvedBundleV4, SkillSnapshot,
    validate_resolved_bundle_v3, validate_resolved_bundle_v4,
};
use evo_core::memory_policy::MemoryPolicyV1;
use evo_core::{hash, identifier};
use evo_storage::lifecycle::parse_strict_json;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::Read as _;
use std::path::{Path, PathBuf};

pub const EVAL_ARM_SCHEMA: &str = "rsia.eval_arm.v1";
/// Upper bound of an arm file; a complete bundle is far below it.
pub const MAX_EVAL_ARM_BYTES: u64 = 1024 * 1024;

/// A refused arm file. `item` is the number of the failed startup check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalArmError {
    pub item: u8,
    pub detail: &'static str,
}

impl std::fmt::Display for EvalArmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "eval_arm_invalid item={}: {}", self.item, self.detail)
    }
}

impl std::error::Error for EvalArmError {}

fn refused<T>(item: u8, detail: &'static str) -> Result<T, EvalArmError> {
    Err(EvalArmError { item, detail })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvalArmOrigin {
    ActiveRelease,
    Candidate,
    ZeroSkill,
    StaticHarness,
}

#[derive(Debug, Clone)]
pub enum EvalArmBundle {
    V3(Box<ResolvedBundleV3>),
    V4(Box<ResolvedBundleV4>),
}

impl EvalArmBundle {
    pub fn digest(&self) -> &str {
        match self {
            Self::V3(bundle) => &bundle.digest,
            Self::V4(bundle) => &bundle.digest,
        }
    }

    pub fn skill(&self) -> &SkillSnapshot {
        match self {
            Self::V3(bundle) => &bundle.skill,
            Self::V4(bundle) => &bundle.skill,
        }
    }

    /// A bundle delivers a skill when it has a body or an applicability text,
    /// the same rule the run projection uses.
    fn has_skill(&self) -> bool {
        !(self.skill().content.is_empty() && self.skill().applicability.is_empty())
    }
}

/// A fully checked arm. Only [`load_eval_arm`] and [`parse_eval_arm`] build it.
#[derive(Debug, Clone)]
pub struct LoadedEvalArm {
    registration_id: String,
    audit_genesis_digest: String,
    origin: EvalArmOrigin,
    arm: String,
    eval_arm_skill_id: Option<String>,
    bundle: EvalArmBundle,
    memory_policy: Option<MemoryPolicyV1>,
    sha256: String,
}

impl LoadedEvalArm {
    pub fn registration_id(&self) -> &str {
        &self.registration_id
    }
    pub fn audit_genesis_digest(&self) -> &str {
        &self.audit_genesis_digest
    }
    pub fn origin(&self) -> EvalArmOrigin {
        self.origin
    }
    pub fn arm(&self) -> &str {
        &self.arm
    }
    pub fn eval_arm_skill_id(&self) -> Option<&str> {
        self.eval_arm_skill_id.as_deref()
    }
    pub fn bundle(&self) -> &EvalArmBundle {
        &self.bundle
    }
    /// The only memory policy a loaded instance injects; the bundle's own is
    /// never used.
    pub fn memory_policy(&self) -> Option<&MemoryPolicyV1> {
        self.memory_policy.as_ref()
    }
    /// SHA-256 of the file bytes, as registered and reported by health.
    pub fn sha256(&self) -> &str {
        &self.sha256
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EvalArmWire {
    schema: String,
    registration_id: String,
    audit_genesis_digest: String,
    origin: String,
    arm: String,
    #[serde(deserialize_with = "Option::deserialize")]
    eval_arm_skill_id: Option<String>,
    bundle_digest: String,
    bundle: Value,
    #[serde(deserialize_with = "Option::deserialize")]
    memory_policy: Option<Value>,
}

/// The `eval_run_id` of an instance, taken from where its database lives:
/// `<eval_root>/<eval_run_id>/`, or for the per-arm-run layout
/// `<eval_root>/<eval_run_id>/instances/<arm_run_id>/`. Under a directory
/// named `instances` only the second reading applies.
pub fn eval_run_id(database: &Path) -> Option<String> {
    let directory = crate::startup_gate::data_directory(database);
    let directory = match std::fs::canonicalize(&directory) {
        Ok(directory) => directory,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::path::absolute(&directory).ok()?
        }
        Err(_) => return None,
    };
    let parent: Option<PathBuf> = directory.parent().map(Path::to_path_buf);
    let named = match parent {
        Some(parent) if parent.file_name().is_some_and(|name| name == "instances") => {
            parent.parent()?.file_name()?.to_owned()
        }
        _ => directory.file_name()?.to_owned(),
    };
    named.into_string().ok()
}

#[cfg(unix)]
fn read_arm_file(path: &Path) -> Result<Vec<u8>, EvalArmError> {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    // No symlink is followed, and a FIFO cannot stall the open.
    let mut file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(_) => return refused(1, "arm file cannot be opened as a regular file"),
    };
    let Ok(metadata) = file.metadata() else {
        return refused(1, "arm file cannot be inspected");
    };
    if !metadata.is_file() {
        return refused(1, "arm file is not a regular file");
    }
    if metadata.permissions().mode() & 0o7777 != 0o600 {
        return refused(1, "arm file mode is not 0600");
    }
    let mut bytes = Vec::new();
    if (&mut file)
        .take(MAX_EVAL_ARM_BYTES + 1)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return refused(1, "arm file cannot be read");
    }
    Ok(bytes)
}

#[cfg(not(unix))]
fn read_arm_file(_path: &Path) -> Result<Vec<u8>, EvalArmError> {
    refused(1, "arm files are supported on unix only")
}

/// Read and check the arm file for the instance whose database is `database`.
pub fn load_eval_arm(path: &Path, database: &Path) -> Result<LoadedEvalArm, EvalArmError> {
    let bytes = read_arm_file(path)?;
    let Some(run_id) = eval_run_id(database) else {
        return refused(2, "the data directory does not name an evaluation run");
    };
    parse_eval_arm(&bytes, &run_id)
}

fn lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn parse_bundle(value: Value) -> Option<EvalArmBundle> {
    match value.get("schema_version").and_then(Value::as_str)? {
        BUNDLE_SCHEMA_V4 => {
            let bundle: ResolvedBundleV4 = serde_json::from_value(value).ok()?;
            validate_resolved_bundle_v4(&bundle).ok()?;
            Some(EvalArmBundle::V4(Box::new(bundle)))
        }
        BUNDLE_SCHEMA_V3 => {
            let bundle: ResolvedBundleV3 = serde_json::from_value(value).ok()?;
            validate_resolved_bundle_v3(&bundle).ok()?;
            Some(EvalArmBundle::V3(Box::new(bundle)))
        }
        _ => None,
    }
}

/// The five startup checks over the file bytes, in order.
pub fn parse_eval_arm(bytes: &[u8], run_id: &str) -> Result<LoadedEvalArm, EvalArmError> {
    // 1: strict JSON, no unknown or duplicate fields.
    if bytes.len() as u64 > MAX_EVAL_ARM_BYTES {
        return refused(1, "arm file is too large");
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return refused(1, "arm file is not UTF-8");
    };
    let Ok(value) = parse_strict_json(text) else {
        return refused(1, "arm file is not strict JSON");
    };
    let Ok(wire) = serde_json::from_value::<EvalArmWire>(value) else {
        return refused(1, "arm file fields differ from the schema");
    };
    if wire.schema != EVAL_ARM_SCHEMA
        || identifier(&wire.registration_id).is_err()
        || identifier(&wire.arm).is_err()
        || !lower_hex(&wire.audit_genesis_digest, 64)
        || !lower_hex(&wire.bundle_digest, 64)
        || wire
            .eval_arm_skill_id
            .as_deref()
            .is_some_and(|id| identifier(id).is_err())
    {
        return refused(1, "arm file field has an unsupported value");
    }
    // 2: the registration is the one this instance runs.
    if wire.registration_id != run_id {
        return refused(2, "registration_id differs from the instance eval_run_id");
    }
    // 3: the bundle reads, and its recomputed digest is the declared one.
    let Some(bundle) = parse_bundle(wire.bundle) else {
        return refused(3, "bundle does not pass read validation");
    };
    if bundle.digest() != wire.bundle_digest {
        return refused(3, "bundle_digest differs from the bundle");
    }
    if bundle.has_skill() && wire.eval_arm_skill_id.is_none() {
        return refused(3, "a bundle with a skill needs eval_arm_skill_id");
    }
    // 4: the policy is within its fields and ranges.
    let memory_policy = match wire.memory_policy {
        None => None,
        Some(value) => {
            let Some(policy) = serde_json::from_value::<MemoryPolicyV1>(value)
                .ok()
                .filter(|policy| policy.validate().is_ok())
            else {
                return refused(4, "memory_policy is not a supported policy");
            };
            Some(policy)
        }
    };
    // 5: the origin matches the bundle, the skill id and the arm name.
    let origin = match wire.origin.as_str() {
        "active_release" => EvalArmOrigin::ActiveRelease,
        "candidate" => EvalArmOrigin::Candidate,
        "zero_skill" => EvalArmOrigin::ZeroSkill,
        "static_harness" => EvalArmOrigin::StaticHarness,
        _ => return refused(5, "unknown origin"),
    };
    if (wire.arm == "B1") != (origin == EvalArmOrigin::StaticHarness) {
        return refused(5, "arm name B1 belongs to static_harness only");
    }
    let skill_id = wire.eval_arm_skill_id.as_deref();
    let consistent = match origin {
        EvalArmOrigin::ZeroSkill => !bundle.has_skill() && skill_id.is_none(),
        EvalArmOrigin::StaticHarness => {
            bundle.has_skill()
                && skill_id
                    .and_then(|id| id.strip_prefix("static-"))
                    .is_some_and(|suffix| lower_hex(suffix, 32))
        }
        EvalArmOrigin::ActiveRelease | EvalArmOrigin::Candidate => skill_id.is_some(),
    };
    if !consistent {
        return refused(5, "origin differs from the bundle or skill id");
    }
    Ok(LoadedEvalArm {
        registration_id: wire.registration_id,
        audit_genesis_digest: wire.audit_genesis_digest,
        origin,
        arm: wire.arm,
        eval_arm_skill_id: wire.eval_arm_skill_id,
        bundle,
        memory_policy,
        sha256: hash(bytes),
    })
}
