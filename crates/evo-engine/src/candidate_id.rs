//! Deterministic release candidate identifiers and bundle credential IDs
//! (plan2:D-122).

use evo_core::{Error, Result, hash, identifier};
use serde_json::json;

use crate::packages::validate_digest;

/// Digest-input schema tag for step-produced release candidate identifiers.
pub const RELEASE_CANDIDATE_ID_SCHEMA: &str = "rsia.release_candidate_id.v1";

const CANDIDATE_ID_PREFIX: &str = "cand_";
const CANDIDATE_ID_HEX_LEN: usize = 32;
const CREDENTIAL_ID_PREFIX: &str = "formal-bundle-";

/// Builds the canonical JCS (RFC 8785) preimage for a step-produced candidate id.
///
/// # Errors
/// Returns `Error::Invalid` if `namespace`, `episode_id`, or `bundle_digest`
/// fails format validation.
pub fn candidate_id_preimage_jcs(
    namespace: &str,
    episode_id: &str,
    step: u64,
    bundle_digest: &str,
) -> Result<String> {
    identifier(namespace)?;
    identifier(episode_id)?;
    validate_digest(bundle_digest, "bundle_digest")?;
    // `serde_json::Value` stores object maps in a `BTreeMap` (lexicographic key
    // order), and every field is an ASCII identifier, hex string, or u64, so
    // compact serialization equals RFC 8785 JCS byte-for-byte.
    let value = json!({
        "schema": RELEASE_CANDIDATE_ID_SCHEMA,
        "namespace": namespace,
        "episode_id": episode_id,
        "step": step,
        "bundle_digest": bundle_digest,
    });
    serde_json::to_string(&value).map_err(|_| Error::Internal)
}

/// Derives the deterministic candidate identifier shared by `optimization.step`
/// (`step = 0`) and `exploration.step` (`episode_id = world_id`, `step = node_seq`).
///
/// # Errors
/// Returns `Error::Invalid` if any input fails identifier or digest validation.
pub fn derive_candidate_id(
    namespace: &str,
    episode_id: &str,
    step: u64,
    bundle_digest: &str,
) -> Result<String> {
    let preimage = candidate_id_preimage_jcs(namespace, episode_id, step, bundle_digest)?;
    let digest = hash(preimage.as_bytes());
    Ok(format!(
        "{CANDIDATE_ID_PREFIX}{}",
        &digest[..CANDIDATE_ID_HEX_LEN]
    ))
}

/// Returns `true` iff `candidate_id` matches the reserved step-candidate shape
/// `cand_` followed by 32 lowercase ASCII hexadecimal characters.
#[must_use]
pub fn is_step_candidate_id_shape(candidate_id: &str) -> bool {
    let Some(hex) = candidate_id.strip_prefix(CANDIDATE_ID_PREFIX) else {
        return false;
    };
    hex.len() == CANDIDATE_ID_HEX_LEN
        && hex
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Computes the 32-hex-character bundle credential suffix for a candidate id.
///
/// # Errors
/// Returns `Error::Invalid` if `candidate_id` is not a valid identifier.
pub fn candidate_credential_suffix(candidate_id: &str) -> Result<String> {
    identifier(candidate_id)?;
    let digest = hash(candidate_id.as_bytes());
    Ok(digest[..CANDIDATE_ID_HEX_LEN].to_owned())
}

/// Computes the expected bundle credential id for a candidate-scoped credential
/// (`Some(candidate_id)`) or a zero-skill baseline credential (`None`).
///
/// # Errors
/// Returns `Error::Invalid` if `bundle_digest` or `candidate_id` fails validation.
pub fn bundle_credential_id(bundle_digest: &str, candidate_id: Option<&str>) -> Result<String> {
    validate_digest(bundle_digest, "bundle_digest")?;
    match candidate_id {
        Some(id) => Ok(format!(
            "{CREDENTIAL_ID_PREFIX}{bundle_digest}-{}",
            candidate_credential_suffix(id)?
        )),
        None => Ok(format!("{CREDENTIAL_ID_PREFIX}{bundle_digest}")),
    }
}

/// Verifies that `actual_id` matches the expected bundle credential id.
///
/// # Errors
/// Returns `Error::Conflict` (never `source_revoked`) when the credential id
/// does not match the expected value for `(bundle_digest, candidate_id)`.
pub fn validate_bundle_credential_id(
    bundle_digest: &str,
    candidate_id: Option<&str>,
    actual_id: &str,
) -> Result<()> {
    let expected = bundle_credential_id(bundle_digest, candidate_id)?;
    if actual_id != expected {
        return Err(Error::Conflict("bundle credential id mismatch".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn step_candidate_id_shape_checks_exact_prefix_length_and_lowercase_hex() {
        assert!(is_step_candidate_id_shape(
            "cand_ec46712824a3ef59b58d99bd42e028be"
        ));
        assert!(is_step_candidate_id_shape(
            "cand_0123456789abcdef0123456789abcdef"
        ));
        // Operator shape, wrong prefix, uppercase hex, wrong length, non-hex.
        assert!(!is_step_candidate_id_shape("cand-operator-1"));
        assert!(!is_step_candidate_id_shape(
            "cand-ec46712824a3ef59b58d99bd42e028be"
        ));
        assert!(!is_step_candidate_id_shape(
            "cand_EC46712824A3EF59B58D99BD42E028BE"
        ));
        assert!(!is_step_candidate_id_shape(
            "cand_ec46712824a3ef59b58d99bd42e028b"
        ));
        assert!(!is_step_candidate_id_shape(
            "cand_ec46712824a3ef59b58d99bd42e028be0"
        ));
        assert!(!is_step_candidate_id_shape(
            "cand_ec46712824a3ef59b58d99bd42e028bg"
        ));
    }
}
