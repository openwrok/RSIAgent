//! The memory policy carried by a V4 bundle, and its in-memory compiler patch
//! (plan2:AM-48, plan2:RV-44, plan2:D-121).
use crate::contract::PatchOp;
use crate::{Error, Result, canonical_fingerprint, validate_host_class};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub const MEMORY_POLICY_SCHEMA: &str = "rsia.memory_policy.v1";
pub const MEMORY_POLICY_PATCH_SCHEMA: &str = "rsia.memory_policy_patch.v1";

/// `memory_policy_digest` of [`MemoryPolicyV1::shipped_default`], the only
/// policy that may be enabled without benefit evidence (plan2:A2-31).
pub const DEFAULT_MEMORY_POLICY_SHA256: &str =
    "6c156958c6169646231ca20c05d065e4d9f7f9cca8de0e61924babec391c68f6";

/// The release gate compiled into the program (plan2:AM-51). There is no way to
/// replace it at run time.
const COMPILED_APPROVALS: &str = include_str!("../../../governance/memory-policy-approvals.toml");

// Field order is part of the bundle digest preimage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bm25PlusV1 {
    pub k1_milli: u32,
    pub b_milli: u32,
    pub delta_milli: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryPolicyV1 {
    pub schema: String,
    pub bm25plus: Bm25PlusV1,
    pub max_delivered: u32,
    pub max_context_bytes: u32,
}

impl MemoryPolicyV1 {
    /// The default values shipped with the program (plan2:AM-48).
    pub fn shipped_default() -> Self {
        Self {
            schema: MEMORY_POLICY_SCHEMA.into(),
            bm25plus: Bm25PlusV1 {
                k1_milli: 1200,
                b_milli: 750,
                delta_milli: 1000,
            },
            max_delivered: 5,
            max_context_bytes: 4096,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != MEMORY_POLICY_SCHEMA
            || !(500..=2000).contains(&self.bm25plus.k1_milli)
            || self.bm25plus.b_milli > 1000
            || self.bm25plus.delta_milli > 2000
            || !(1..=5).contains(&self.max_delivered)
            || !(512..=4096).contains(&self.max_context_bytes)
        {
            return Err(Error::Invalid("unsupported memory policy".into()));
        }
        Ok(())
    }

    /// `memory_policy_digest`: over the canonical (sorted-key) form, unlike the
    /// declaration-order fingerprint of the other bundle leaves.
    pub fn digest(&self) -> Result<String> {
        canonical_fingerprint(self)
    }
}

/// Compiler input only. It is never stored; replay recovers it from the ninth
/// origin and the bundle's policy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryPolicyPatch {
    pub schema_version: String,
    pub memory_policy: PatchOp<Option<MemoryPolicyV1>>,
}

impl MemoryPolicyPatch {
    pub fn new(memory_policy: PatchOp<Option<MemoryPolicyV1>>) -> Self {
        Self {
            schema_version: MEMORY_POLICY_PATCH_SCHEMA.into(),
            memory_policy,
        }
    }
}

/// One reviewed entry of the approval list (plan2:AM-51).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryPolicyApproval {
    pub policy_digest: String,
    pub policy: MemoryPolicyV1,
    pub report_sha256: String,
    pub host_class: String,
    pub ingress: String,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalList {
    #[serde(default)]
    approvals: Vec<MemoryPolicyApproval>,
}

/// The approval list this binary was built with.
pub fn compiled_approvals() -> Result<Vec<MemoryPolicyApproval>> {
    parse_approvals(COMPILED_APPROVALS)
}

/// Reads the TOML subset the list is written in: comments, `[[approvals]]`,
/// `[approvals.policy]`, `[approvals.policy.bm25plus]`, and `key = value`
/// lines whose value is a plain quoted string or an unsigned integer. Anything
/// else, a repeated key, or an entry that does not hold is an error: an
/// unreadable list is never taken for an empty one.
pub fn parse_approvals(text: &str) -> Result<Vec<MemoryPolicyApproval>> {
    let bad = || Error::Invalid("invalid memory policy approval list".into());
    let mut entries: Vec<Map<String, Value>> = Vec::new();
    let mut path: &[&str] = &[];
    let mut headers = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            path = match line {
                "[[approvals]]" => {
                    entries.push(Map::new());
                    headers.clear();
                    &[]
                }
                "[approvals.policy]" => &["policy"],
                "[approvals.policy.bm25plus]" => &["policy", "bm25plus"],
                _ => return Err(bad()),
            };
            if line != "[[approvals]]" {
                if headers.contains(&line) {
                    return Err(bad());
                }
                headers.push(line);
            }
            continue;
        }
        let (key, value) = line.split_once('=').ok_or_else(bad)?;
        let (key, value) = (key.trim(), value.trim());
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(bad());
        }
        let value = match value.strip_prefix('"') {
            Some(rest) => {
                let inner = rest.strip_suffix('"').ok_or_else(bad)?;
                if inner.contains(['"', '\\']) {
                    return Err(bad());
                }
                Value::String(inner.into())
            }
            None => Value::from(value.parse::<u32>().map_err(|_| bad())?),
        };
        let mut table = entries.last_mut().ok_or_else(bad)?;
        for name in path {
            table = table
                .entry(*name)
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
                .ok_or_else(bad)?;
        }
        if table.insert(key.into(), value).is_some() {
            return Err(bad());
        }
    }
    let list: ApprovalList =
        serde_json::from_value(serde_json::json!({ "approvals": entries })).map_err(|_| bad())?;
    for entry in &list.approvals {
        entry.policy.validate().map_err(|_| bad())?;
        validate_host_class(&entry.host_class).map_err(|_| bad())?;
        if entry.policy.digest()? != entry.policy_digest
            || !is_sha256(&entry.report_sha256)
            || !matches!(entry.ingress.as_str(), "http" | "mcp_bridge")
        {
            return Err(bad());
        }
    }
    Ok(list.approvals)
}

/// 64 lowercase hexadecimal characters.
pub fn is_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTORS: &str = include_str!(
        "../../../docs/phase2/norms/n5-memory-manage-ops/vectors/policy-enablement.json"
    );

    fn entry() -> String {
        format!(
            "[[approvals]]\npolicy_digest = \"{DEFAULT_MEMORY_POLICY_SHA256}\"\n\
             report_sha256 = \"{}\"\nhost_class = \"claude-code\"\ningress = \"http\"\n\
             [approvals.policy]\nschema = \"rsia.memory_policy.v1\"\nmax_delivered = 5\n\
             max_context_bytes = 4096\n[approvals.policy.bm25plus]\nk1_milli = 1200\n\
             b_milli = 750\ndelta_milli = 1000\n",
            "a".repeat(64)
        )
    }

    #[test]
    fn default_policy_matches_the_constant_and_the_vector() {
        let vector: Value = serde_json::from_str(VECTORS).unwrap();
        let policy = MemoryPolicyV1::shipped_default();
        policy.validate().unwrap();
        assert_eq!(policy.digest().unwrap(), DEFAULT_MEMORY_POLICY_SHA256);
        assert_eq!(
            vector["default_policy"]["sha256"],
            DEFAULT_MEMORY_POLICY_SHA256
        );
        let input: MemoryPolicyV1 =
            serde_json::from_value(vector["default_policy"]["input"].clone()).unwrap();
        assert_eq!(input, policy);
    }

    #[test]
    fn the_compiled_list_is_empty() {
        assert!(compiled_approvals().unwrap().is_empty());
    }

    #[test]
    fn an_approval_entry_is_read_and_anything_unsound_is_refused() {
        let two = format!("# c\n{}{}", entry(), entry());
        let read = parse_approvals(&two).unwrap();
        assert_eq!(read.len(), 2);
        assert_eq!(read[0].policy, MemoryPolicyV1::shipped_default());
        let ok = entry();
        for bad in [
            ok.replace(DEFAULT_MEMORY_POLICY_SHA256, &"b".repeat(64)),
            ok.replace("ingress = \"http\"", "ingress = \"stdio\""),
            ok.replace("claude-code", "Claude"),
            ok.replace(&"a".repeat(64), "abc"),
            ok.replace("max_delivered = 5", "max_delivered = 6"),
            format!("{ok}delta_milli = 1000\n"),
            format!("{ok}[approvals.policy]\n"),
            ok.replace("[[approvals]]\n", ""),
            format!("{ok}extra = 1\n"),
            "approvals = []\n".to_string(),
            "[other]\n".to_string(),
        ] {
            assert!(parse_approvals(&bad).is_err(), "{bad}");
        }
    }
}
