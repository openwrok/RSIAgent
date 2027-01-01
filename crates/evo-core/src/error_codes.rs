//! Registered domain conflict (409) and gone (410) error codes shared by HTTP
//! and in-process MCP adapters (plan2:D-107, plan2:RV-64, plan2:A1-15).
//!
//! Both adapters classify `Error::Conflict(message)` through this single table
//! so allowlisted Phase-2 domain codes are preserved verbatim while arbitrary
//! internal conflict strings continue to fold to `"conflict"`.

/// Every registered `http_status = 409` error code in `governance/error-codes.toml`.
pub const REGISTERED_CONFLICT_CODES: &[&str] = &[
    "conflict",
    "idempotency_payload_mismatch",
    "ingest_payload_mismatch",
    "snapshot_request_mismatch",
    "promotion_payload_mismatch",
    "request_key_payload_mismatch",
    "epoch_mismatch",
    "snapshot_expired",
    "renew_limit_exceeded",
    "source_revoked",
    "source_not_active",
    "memory_capacity_exceeded",
    "memory_closure_limit",
    "memory_lineage_conflict",
    "extraction_disabled",
    "bank_archived",
    "bank_exists",
    "data_use_instance_mismatch",
    "session_scope_unavailable",
    "promotion_owned_by_other_intent",
    "promotion_scope_mismatch",
    "invalid_attestation",
    "service_run_archive_capacity_exceeded",
    "policy_report_mismatch",
    "policy_not_shipped_default",
    "unverified_host_class",
    "policy_not_enabled",
    "dev_channel_forbidden_formal_instance",
    "dev_channel_capacity_exceeded",
    "finding_not_ackable",
    "finding_ack_capacity_exceeded",
    "already_exists",
    "routing_binding_conflict",
    "routing_capacity_exceeded",
    "root_budget_stopped",
    "budget_amend_limit_exceeded",
    "clock_regressed",
    "occurrence_time_column_invalid",
    "host_surface_rejected",
    "host_certification_invalid",
    "dev_parent_revoked",
    "zero_skill_bundle_missing",
    "parent_ambiguous",
    "parent_release_unusable",
    "step_inputs_mismatch",
    "lineage_limit_exceeded",
    "trace_content_in_use",
    "revoke_watermark_changed",
    "development_control_code_changed",
    "routing_service_code_changed",
    "dev_channel_digest_mismatch",
    "dev_channel_subject_not_pending",
    "dev_channel_skill_too_long",
    "dev_channel_not_enabled",
    "dev_channel_run_not_evidence",
    "improver_not_registered",
    "improver_candidate_rejected",
    "meta_depth_reached",
    "meta_group_limit_reached",
    "meta_round_not_finished",
    "meta_trial_stopped",
    "stale_decision_round",
    "delivery_surface_changed",
    "delivery_environment_mismatch",
];

/// Every registered `http_status = 410` error code in `governance/error-codes.toml`.
pub const REGISTERED_GONE_CODES: &[&str] = &["recall_receipt_expired", "run_archived"];

/// Classification of an `Error::Conflict(message)` string against the shared
/// HTTP/MCP domain error allowlist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictClassification {
    /// HTTP 409 Conflict with a registered domain code (or generic `"conflict"`).
    Conflict(&'static str),
    /// HTTP 410 Gone with a registered domain code.
    Gone(&'static str),
}

/// Maps `message` to its registered static 410 or 409 domain code, or folds
/// unregistered internal conflict descriptions to generic `"conflict"`.
#[must_use]
pub fn classify_conflict_message(message: &str) -> ConflictClassification {
    if let Some(&code) = REGISTERED_GONE_CODES.iter().find(|&&code| code == message) {
        return ConflictClassification::Gone(code);
    }
    if let Some(&code) = REGISTERED_CONFLICT_CODES
        .iter()
        .find(|&&code| code == message)
    {
        return ConflictClassification::Conflict(code);
    }
    ConflictClassification::Conflict("conflict")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn allowlist_preserves_registered_409_and_410_codes_and_folds_internal_text() {
        assert_eq!(
            classify_conflict_message("epoch_mismatch"),
            ConflictClassification::Conflict("epoch_mismatch")
        );
        assert_eq!(
            classify_conflict_message("memory_lineage_conflict"),
            ConflictClassification::Conflict("memory_lineage_conflict")
        );
        assert_eq!(
            classify_conflict_message("bank_archived"),
            ConflictClassification::Conflict("bank_archived")
        );
        assert_eq!(
            classify_conflict_message("run_archived"),
            ConflictClassification::Gone("run_archived")
        );
        assert_eq!(
            classify_conflict_message("recall_receipt_expired"),
            ConflictClassification::Gone("recall_receipt_expired")
        );
        assert_eq!(
            classify_conflict_message("private conflict details"),
            ConflictClassification::Conflict("conflict")
        );
    }

    #[test]
    fn allowlist_matches_governance_error_codes_toml_409_and_410_exactly() {
        let toml = include_str!("../../../governance/error-codes.toml");
        let mut expected_409 = BTreeSet::new();
        let mut expected_410 = BTreeSet::new();
        let mut current_code: Option<String> = None;
        let mut in_codes = false;
        for raw_line in toml.lines() {
            let line = raw_line.trim();
            if line == "[[codes]]" {
                in_codes = true;
                current_code = None;
                continue;
            }
            if line.starts_with('[') {
                in_codes = false;
                continue;
            }
            if !in_codes {
                continue;
            }
            if let Some(rest) = line.strip_prefix("code = \"")
                && let Some(code) = rest.strip_suffix('"')
            {
                current_code = Some(code.to_owned());
            } else if line == "http_status = 409" {
                expected_409.insert(current_code.clone().expect("code precedes http_status"));
            } else if line == "http_status = 410" {
                expected_410.insert(current_code.clone().expect("code precedes http_status"));
            }
        }
        let actual_409: BTreeSet<String> = REGISTERED_CONFLICT_CODES
            .iter()
            .map(|c| (*c).to_owned())
            .collect();
        let actual_410: BTreeSet<String> = REGISTERED_GONE_CODES
            .iter()
            .map(|c| (*c).to_owned())
            .collect();
        assert_eq!(actual_409.len(), REGISTERED_CONFLICT_CODES.len());
        assert_eq!(actual_410.len(), REGISTERED_GONE_CODES.len());
        assert_eq!(actual_409, expected_409);
        assert_eq!(actual_410, expected_410);
    }
}
