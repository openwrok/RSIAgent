//! Derived memory identifiers and the record content digest (plan2:D-64,
//! plan2:D-83). Each identifier is a prefix and the first 32 hex characters of
//! the canonical digest of its preimage, so a replay derives the same one.
use evo_core::{Result, canonical_fingerprint};
use serde_json::{Value, json};

fn derived(prefix: &str, preimage: &Value) -> Result<String> {
    let digest = canonical_fingerprint(preimage)?;
    Ok(format!("{prefix}{}", &digest[..32]))
}

/// Whether `id` has the form of every `record_id` derived here.
pub(crate) fn is_record_id(id: &str) -> bool {
    id.strip_prefix("rec_").is_some_and(|hex| {
        hex.len() == 32 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

pub fn lineage_id(bank_id: &str, scope_id: &str, signal_sha256: &str) -> Result<String> {
    derived(
        "lin_",
        &json!({"schema": "rsia.memory_lineage.v1", "bank_id": bank_id,
            "scope_id": scope_id, "signal_sha256": signal_sha256}),
    )
}

/// `record_id` of an extracted record.
pub fn extracted_record_id(
    bank_id: &str,
    bank_epoch_id: &str,
    ingest_id: &str,
    signal_sha256: &str,
) -> Result<String> {
    derived(
        "rec_",
        &json!({"schema": "rsia.memory_record.v1", "bank_id": bank_id,
            "bank_epoch_id": bank_epoch_id, "ingest_id": ingest_id,
            "signal_sha256": signal_sha256}),
    )
}

/// `record_id` of a promoted copy.
pub fn promoted_record_id(
    bank_id: &str,
    source_record_id: &str,
    source_content_sha256: &str,
    target_scope: &str,
) -> Result<String> {
    derived(
        "rec_",
        &json!({"schema": "rsia.memory_promoted_version.v1", "bank_id": bank_id,
            "source_record_id": source_record_id,
            "source_content_sha256": source_content_sha256,
            "target_scope": target_scope}),
    )
}

/// `record_id` of a human correction.
pub fn corrected_record_id(
    bank_id: &str,
    parent_record_id: &str,
    request_key: &str,
) -> Result<String> {
    derived(
        "rec_",
        &json!({"schema": "rsia.memory_corrected_version.v1", "bank_id": bank_id,
            "parent_record_id": parent_record_id, "request_key": request_key}),
    )
}

pub fn thread_id(bank_id: &str, run_id: &str, step_key: &str) -> Result<String> {
    derived(
        "thr_",
        &json!({"schema": "rsia.code_thread.v1", "bank_id": bank_id,
            "run_id": run_id, "step_key": step_key}),
    )
}

pub fn snapshot_id(bank_id: &str, bank_epoch_id: &str, freeze_request_id: &str) -> Result<String> {
    derived(
        "snap_",
        &json!({"schema": "rsia.memory_snapshot.v1", "bank_id": bank_id,
            "bank_epoch_id": bank_epoch_id, "freeze_request_id": freeze_request_id}),
    )
}

pub fn receipt_id(
    bank_id: &str,
    bank_epoch_id: &str,
    actor: &str,
    request_key: &str,
) -> Result<String> {
    derived(
        "rcpt_",
        &json!({"schema": "rsia.memory_recall_receipt.v1", "bank_id": bank_id,
            "bank_epoch_id": bank_epoch_id, "actor": actor, "request_key": request_key}),
    )
}

/// Derived session scope (`sess:<32 hex>`) from `(namespace, actor, session_id)`
/// using the canonical `rsia.session_scope.v1` JCS preimage (plan2:D-21, plan2:D-53).
pub fn session_scope_id(namespace: &str, actor: &str, session_id: &str) -> Result<String> {
    derived(
        "sess:",
        &json!({
            "schema": "rsia.session_scope.v1",
            "namespace": namespace,
            "actor": actor,
            "session_id": session_id,
        }),
    )
}

/// `content_sha256` of a record body. An empty field is written as `null`; no
/// bank, run or time enters it.
pub fn content_sha256(
    narrative_summary: Option<&str>,
    own_details: Option<&str>,
    inherited_details_block: Option<&str>,
) -> Result<String> {
    let field = |value: Option<&str>| value.filter(|v| !v.is_empty()).map(str::to_owned);
    canonical_fingerprint(&json!({
        "schema": "rsia.memory_record_content.v1",
        "kind": "working_fact",
        "narrative_summary": field(narrative_summary),
        "own_details": field(own_details),
        "inherited_details_block": field(inherited_details_block),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const VECTORS: &str =
        include_str!("../../../../docs/phase2/norms/n4-http-routes/vectors/derivations.json");

    fn check(group: &str, derive: impl Fn(&dyn Fn(&str) -> String) -> evo_core::Result<String>) {
        let file: Value = serde_json::from_str(VECTORS).unwrap();
        let cases = file["groups"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["id"] == group)
            .unwrap()["cases"]
            .as_array()
            .unwrap();
        assert!(!cases.is_empty());
        for case in cases {
            let field = |name: &str| case["input"][name].as_str().unwrap().to_owned();
            let expected = case["id"]
                .as_str()
                .unwrap_or_else(|| case["sha256"].as_str().unwrap());
            assert_eq!(
                derive(&field).unwrap(),
                expected,
                "{group} {}",
                case["name"]
            );
        }
    }

    #[test]
    fn identifiers_match_the_vectors() {
        check("lineage_id", |f| {
            lineage_id(&f("bank_id"), &f("scope_id"), &f("signal_sha256"))
        });
        check("record_id_extracted", |f| {
            extracted_record_id(
                &f("bank_id"),
                &f("bank_epoch_id"),
                &f("ingest_id"),
                &f("signal_sha256"),
            )
        });
        check("record_id_promoted", |f| {
            promoted_record_id(
                &f("bank_id"),
                &f("source_record_id"),
                &f("source_content_sha256"),
                &f("target_scope"),
            )
        });
        check("record_id_corrected", |f| {
            corrected_record_id(&f("bank_id"), &f("parent_record_id"), &f("request_key"))
        });
        check("thread_id", |f| {
            thread_id(&f("bank_id"), &f("run_id"), &f("step_key"))
        });
        check("snapshot_id", |f| {
            snapshot_id(&f("bank_id"), &f("bank_epoch_id"), &f("freeze_request_id"))
        });
        check("receipt_id", |f| {
            receipt_id(
                &f("bank_id"),
                &f("bank_epoch_id"),
                &f("actor"),
                &f("request_key"),
            )
        });
    }

    #[test]
    fn content_digest_matches_the_vectors() {
        let file: Value = serde_json::from_str(VECTORS).unwrap();
        let group = file["groups"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["id"] == "content_sha256")
            .unwrap();
        for case in group["cases"].as_array().unwrap() {
            let input = &case["input"];
            let digest = content_sha256(
                input["narrative_summary"].as_str(),
                input["own_details"].as_str(),
                input["inherited_details_block"].as_str(),
            )
            .unwrap();
            assert_eq!(digest, case["sha256"].as_str().unwrap(), "{}", case["name"]);
        }
    }

    #[test]
    fn session_scope_id_matches_norm_vectors() {
        const SESSION_VECTORS: &str = include_str!(
            "../../../../docs/phase2/norms/n8-client-local-formats/vectors/session-scope.json"
        );
        let file: Value = serde_json::from_str(SESSION_VECTORS).unwrap();
        let cases = file["cases"].as_array().unwrap();
        assert!(!cases.is_empty());
        for case in cases {
            let input = &case["input"];
            let got = session_scope_id(
                input["namespace"].as_str().unwrap(),
                input["actor"].as_str().unwrap(),
                input["session_id"].as_str().unwrap(),
            )
            .unwrap();
            assert_eq!(got, case["scope_id"].as_str().unwrap());
        }
    }

    #[test]
    fn an_empty_field_is_written_as_null_and_the_preimage_alone_decides() {
        assert_eq!(
            content_sha256(Some("s"), Some(""), None).unwrap(),
            content_sha256(Some("s"), None, Some("")).unwrap()
        );
        let id = |epoch: &str| extracted_record_id("b", epoch, "i", "s").unwrap();
        assert_eq!(id("e1"), id("e1"));
        assert_ne!(id("e1"), id("e2"));
        assert_eq!(id("e1").len(), 36);
    }
}
