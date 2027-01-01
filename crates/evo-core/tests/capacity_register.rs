//! The phase-2 capacity register and test list agree with the constants (plan2:AM-07, plan2:A1-13).
use evo_core::capacity::{self as c, MemoryLimit};
use evo_core::optimization::MAX_TRACES_PER_BATCH;
use serde_json::Value;
use std::collections::HashSet;
use std::path::PathBuf;

const LIMITS: &str = include_str!("../../../governance/capacity-limits.json");
const PLANNED: &str = include_str!("../../../governance/planned-tests.json");

fn constant(name: &str) -> Option<u64> {
    macro_rules! table {
        ($($n:ident),+ $(,)?) => {
            match name {
                $(stringify!($n) => Some(c::$n as u64),)+
                "MAX_TRACES_PER_BATCH" => Some(MAX_TRACES_PER_BATCH as u64),
                _ => None,
            }
        };
    }
    table!(
        MAX_RUNS,
        MAX_EVENTS,
        MAX_MEMORY_BANKS,
        MAX_ACTIVE_SHARED_RECORDS,
        MAX_ACTIVE_SESSION_RECORDS,
        MAX_MEMORY_RECORDS,
        MAX_MEMORY_DIFF_EVENTS,
        MAX_RECORD_UPSTREAM_NODES,
        MAX_LIVE_SNAPSHOTS,
        MAX_SNAPSHOTS,
        MAX_MEMORY_PROMOTIONS,
        MAX_MEMORY_INGESTS,
        MAX_ECHO_SPANS_BYTES,
        MAX_CODE_THREADS,
        MAX_CODE_ROUNDS,
        MAX_CODE_ROUND_PATCH_BYTES,
        MAX_RECALL_RECEIPTS,
        MAX_RECALL_RECEIPT_ITEMS,
        MAX_ARCHIVED_SERVICE_RUNS,
        MAX_MEMORY_ACCEPTANCES,
        MAX_MEMORY_POLICY_ENABLEMENTS,
        MAX_DEV_CHANNEL_ENABLEMENTS,
        MAX_FINDING_ACKS,
        MAX_DEV_PROFILE_RECORDS_PER_NAMESPACE,
        MAX_DEV_PARENT_SELECTIONS,
        MAX_INSTANCE_KIND_RECORDS,
        MAX_DELIVERY_SURFACE_RECORDS,
        MAX_DELIVERY_SURFACE_SELECTIONS_PER_POINTER,
        MAX_FORMAL_REGISTRATION_VERSIONS,
        MAX_META_HOLDOUTS,
        MAX_HOST_CERTIFICATIONS,
        MAX_ROUTING_POLICIES,
        MAX_ROUTING_BINDINGS,
        MAX_ACTIVE_MODEL_SERVICES,
        MAX_BUDGET_LIMIT_AMENDS,
        MAX_AGENT_IDENTITIES,
        MAX_HOST_IDENTITIES,
        MAX_OBSERVER_IDENTITIES,
        MAX_TAINT_TRACE_ITEMS,
        MAX_STEP_SOURCE_RUNS,
        MAX_LINEAGE_DEPTH,
        MAX_LINEAGE_SOURCES,
    )
}

fn text<'a>(entry: &'a Value, key: &str) -> Result<&'a str, String> {
    entry[key]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("missing {key} in {entry}"))
}

fn list<'a>(value: &'a Value, key: &str) -> Result<&'a Vec<Value>, String> {
    value[key]
        .as_array()
        .filter(|a| !a.is_empty())
        .ok_or_else(|| format!("{key} is empty or not a list"))
}

/// name, constant, number, limit_name, cited tests. `None` tests are the pair
/// `<name>_is_accepted_just_below_the_limit` and `<name>_is_refused_at_the_limit`.
type Row = (
    &'static str,
    Option<&'static str>,
    Option<u64>,
    Option<&'static str>,
    Option<&'static [&'static str]>,
);

#[rustfmt::skip]
const PINNED: [Row; 51] = [
    ("memory_banks", Some("MAX_MEMORY_BANKS"), Some(100), Some("bank_count"), None),
    ("active_shared_records", Some("MAX_ACTIVE_SHARED_RECORDS"), Some(2_000), Some("active_records_shared"), Some(&["active_shared_records_is_accepted_just_below_the_limit", "active_shared_records_is_refused_at_the_limit", "active_shared_records_is_refused_when_other_skips_leave_nothing_to_write"])),
    ("active_session_records", Some("MAX_ACTIVE_SESSION_RECORDS"), Some(1_000), Some("active_records_session"), None),
    ("memory_records_total", Some("MAX_MEMORY_RECORDS"), Some(500_000), Some("records_total"), None),
    ("memory_diff_events", Some("MAX_MEMORY_DIFF_EVENTS"), Some(1_000_000), Some("diff_events"), Some(&["memory_diff_events_is_accepted_just_below_the_limit", "memory_diff_events_is_refused_at_the_limit", "memory_archive_and_cleanup_complete_at_the_event_bound"])),
    ("record_upstream_closure", Some("MAX_RECORD_UPSTREAM_NODES"), Some(9_000), None, Some(&["record_upstream_closure_is_accepted_just_below_the_limit", "record_upstream_closure_restarts_the_lineage_on_ingest", "record_upstream_closure_restarts_the_lineage_on_promotion", "record_upstream_closure_is_refused_at_the_limit"])),
    ("live_snapshots", Some("MAX_LIVE_SNAPSHOTS"), Some(100), Some("snapshots_live"), None),
    ("total_snapshots", Some("MAX_SNAPSHOTS"), Some(10_000), Some("snapshots_total"), Some(&["total_snapshots_is_accepted_just_below_the_limit", "total_snapshots_is_refused_at_the_limit", "expired_snapshots_cited_by_receipts_are_all_deleted", "a_new_snapshot_succeeds_after_the_expired_ones_are_deleted"])),
    ("memory_promotions", Some("MAX_MEMORY_PROMOTIONS"), Some(50_000), Some("promotions"), None),
    ("memory_ingests", Some("MAX_MEMORY_INGESTS"), Some(50_000), Some("ingests"), None),
    ("ingest_echo_spans_bytes", Some("MAX_ECHO_SPANS_BYTES"), Some(16_384), None, None),
    ("code_threads", Some("MAX_CODE_THREADS"), Some(20_000), None, None),
    ("code_rounds", Some("MAX_CODE_ROUNDS"), Some(20_000), None, None),
    ("code_round_patch_bytes", Some("MAX_CODE_ROUND_PATCH_BYTES"), Some(1_048_576), None, None),
    ("recall_receipts", Some("MAX_RECALL_RECEIPTS"), Some(100_000), Some("recall_receipts"), None),
    ("recall_receipt_items", Some("MAX_RECALL_RECEIPT_ITEMS"), Some(55), None, None),
    ("memory_token_postings", None, Some(5_712), None, Some(&["postings_per_record_stay_within_the_field_bound"])),
    ("runs", Some("MAX_RUNS"), Some(10_000), None, Some(&["prepare_refuses_the_run_past_mvp_capacity_and_writes_nothing", "run_ten_thousand_is_admitted_from_one_below", "run_past_ten_thousand_is_refused_with_zero_writes"])),
    ("events", Some("MAX_EVENTS"), Some(10_000), None, Some(&["result_versions_share_one_event_capacity"])),
    ("archived_service_runs", Some("MAX_ARCHIVED_SERVICE_RUNS"), Some(200_000), None, None),
    ("memory_acceptances", Some("MAX_MEMORY_ACCEPTANCES"), Some(50_000), Some("acceptances"), None),
    ("policy_enablements", Some("MAX_MEMORY_POLICY_ENABLEMENTS"), Some(1_000), Some("policy_enablements"), None),
    ("dev_channel_enablements", Some("MAX_DEV_CHANNEL_ENABLEMENTS"), Some(1_000), None, None),
    ("finding_acks", Some("MAX_FINDING_ACKS"), Some(10_000), None, Some(&["finding_acks_is_accepted_just_below_the_limit", "finding_acks_at_the_limit_drops_stale_records_and_is_accepted", "finding_acks_is_refused_when_every_record_is_still_a_candidate"])),
    ("dev_compiler_profiles", Some("MAX_DEV_PROFILE_RECORDS_PER_NAMESPACE"), Some(1), None, None),
    ("dev_empty_roots", Some("MAX_DEV_PROFILE_RECORDS_PER_NAMESPACE"), Some(1), None, None),
    ("dev_profile_selections", Some("MAX_DEV_PROFILE_RECORDS_PER_NAMESPACE"), Some(1), None, None),
    ("dev_parent_selections", Some("MAX_DEV_PARENT_SELECTIONS"), Some(1_200), None, None),
    ("instance_kind_records", Some("MAX_INSTANCE_KIND_RECORDS"), Some(1), None, None),
    ("delivery_surface_records", Some("MAX_DELIVERY_SURFACE_RECORDS"), Some(10_000), None, None),
    ("delivery_surface_selections", Some("MAX_DELIVERY_SURFACE_SELECTIONS_PER_POINTER"), Some(1), None, None),
    ("formal_registration_versions", Some("MAX_FORMAL_REGISTRATION_VERSIONS"), Some(1_000), None, None),
    ("meta_holdouts", Some("MAX_META_HOLDOUTS"), Some(10), None, None),
    ("candidate_and_bundle_records", None, None, None, Some(&["candidate_and_bundle_records_count_against_their_parent_items"])),
    ("formal_host_registrations", None, None, None, Some(&["formal_host_records_follow_the_external_service_bound"])),
    ("meta_trial_records", None, Some(16), None, Some(&["meta_trial_record_limit_is_enforced_when_frozen"])),
    ("environment_signatures", None, None, None, Some(&["environment_signature_is_one_per_formal_report"])),
    ("host_certifications", Some("MAX_HOST_CERTIFICATIONS"), Some(100), None, None),
    ("view_index_rows", None, None, None, Some(&["view_index_holds_one_row_per_candidate_and_report"])),
    ("routing_policies", Some("MAX_ROUTING_POLICIES"), Some(1_000), None, None),
    ("routing_bindings", Some("MAX_ROUTING_BINDINGS"), Some(10_000), None, None),
    ("active_model_services", Some("MAX_ACTIVE_MODEL_SERVICES"), Some(1_000), None, None),
    ("budget_limit_amends", Some("MAX_BUDGET_LIMIT_AMENDS"), Some(100), None, None),
    ("agent_identities", Some("MAX_AGENT_IDENTITIES"), Some(8), None, None),
    ("host_identities", Some("MAX_HOST_IDENTITIES"), Some(8), None, None),
    ("observer_identities", Some("MAX_OBSERVER_IDENTITIES"), Some(1), None, None),
    ("taint_trace_items", Some("MAX_TAINT_TRACE_ITEMS"), Some(10_000), None, None),
    ("step_source_runs", Some("MAX_STEP_SOURCE_RUNS"), Some(16), None, None),
    ("reflection_batch_traces", Some("MAX_TRACES_PER_BATCH"), Some(8), None, None),
    ("lineage_depth", Some("MAX_LINEAGE_DEPTH"), Some(16), None, None),
    ("lineage_sources", Some("MAX_LINEAGE_SOURCES"), Some(256), None, None),
];

/// Every planned test in `governance/planned-tests.json` that no capacity limit
/// entry cites directly, pinned so silently deleting any of them fails review.
const PINNED_STANDALONE_TESTS: [&str; 45] = [
    "memory_bank_counters_equal_the_row_counts",
    "memory_bank_counters_hold_around_snapshot_promotion_and_correction",
    "memory_tables_are_deleted_from_only_on_the_three_paths",
    "evo_prepare_descriptor_negotiates_protocol_version_two",
    "evo_prepare_v1_input_keeps_its_meaning",
    "prepare_v2_payload_hash_covers_only_the_client_request",
    "memory_bank_create_applies_and_audits_once",
    "memory_bank_create_refuses_with_zero_writes",
    "memory_bank_configure_applies_and_audits_once",
    "memory_bank_configure_refuses_with_zero_writes",
    "memory_bank_archive_applies_and_audits_once",
    "memory_bank_archive_refuses_with_zero_writes",
    "memory_records_archive_applies_and_audits_once",
    "memory_records_archive_refuses_with_zero_writes",
    "memory_cleanup_run_applies_and_audits_once",
    "memory_cleanup_run_refuses_with_zero_writes",
    "v1_health_enforces_auth_roles_zero_side_effects_and_exact_schema_fields",
    "v2_health_serves_every_field_to_the_four_roles_without_writing",
    "phase_two_names_are_refused_over_http_without_writing",
    "registry_matches_the_phase_two_table_exactly",
    "restore_scrub_erases_revoked_memory_content",
    "restore_scrub_refuses_without_a_trusted_revocation_anchor",
    "prepare_v2_request_digest_includes_memory_context",
    "prepare_injects_only_an_approved_or_enabled_memory_policy",
    "prepare_without_policy_or_arm_behaves_as_without_evolution",
    "v4_accepted_vectors",
    "a_missing_ninth_origin_is_invalid",
    "v3_vector_replays_and_its_bytes_are_unchanged",
    "strict_structure_and_origin_set",
    "each_version_reads_only_its_own_shape",
    "staging_accepts_a_v3_parent_with_a_v4_child",
    "ephemeral_eval_loads_the_arm_bundle_without_approval",
    "an_import_source_artifact_is_revocable",
    "a_memory_record_is_revocable_at_the_direct_entry",
    "a_service_run_is_revocable_at_the_direct_entry",
    "eligibility_and_collision_check_cover_three_source_kinds",
    "tombstone_dependency_is_found_for_memory_record",
    "cleanup_allowlist_recognises_service_run_and_memory_record",
    "capacity_frees_a_cleaned_memory_record_source",
    "upstream_walk_follows_memory_record_state",
    "restore_accepts_trusted_memory_record_tombstones",
    "service_run_archive_rewrites_only_eligible_runs",
    "archived_run_refuses_new_work_and_replays_old_ingest",
    "archived_run_stays_a_revocation_source",
    "archived_run_leaves_the_run_count",
];

fn check_pinned(limits: &[Value]) -> Result<(), String> {
    if limits.len() != PINNED.len() {
        return Err(format!("{} limits, {} pinned", limits.len(), PINNED.len()));
    }
    for (name, constant, number, limit_name, cited) in PINNED {
        let entry = limits
            .iter()
            .find(|e| e["name"] == name)
            .ok_or_else(|| format!("missing limit {name}"))?;
        let tests = match cited {
            Some(tests) => tests.iter().map(|t| t.to_string()).collect(),
            None => vec![
                format!("{name}_is_accepted_just_below_the_limit"),
                format!("{name}_is_refused_at_the_limit"),
            ],
        };
        for (key, pinned) in [
            ("constant", serde_json::json!(constant)),
            ("limit", serde_json::json!(number)),
            ("limit_name", serde_json::json!(limit_name)),
            ("tests", serde_json::json!(tests)),
        ] {
            if entry[key] != pinned {
                return Err(format!("{name}: {key} is not {pinned}"));
            }
        }
    }
    Ok(())
}

fn check(limits: &Value, planned: &Value) -> Result<(), String> {
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut tests = HashSet::new();
    for test in list(planned, "tests")? {
        let (file, function) = (text(test, "file")?, text(test, "function")?);
        text(test, "clause")?;
        list(test, "asserts")?;
        // The memory limit cases are accepted in two stages (plan2:A1-13).
        if test["acceptance"] == "plan2:A1-13" && !["A-1", "A-2"].contains(&text(test, "stage")?) {
            return Err(format!("{function}: unknown stage"));
        }
        // Function names are unique so that a limit can cite a test by name alone.
        if !tests.insert(function) {
            return Err(format!("duplicate test {function}"));
        }
        match text(test, "state")? {
            "planned" => {}
            "present" => {
                let source =
                    std::fs::read_to_string(repo.join(file)).map_err(|e| format!("{file}: {e}"))?;
                if !source.contains(&format!("fn {function}(")) {
                    return Err(format!("{function} is not in {file}"));
                }
            }
            state => return Err(format!("unknown state {state}")),
        }
    }

    let mut names = HashSet::new();
    let mut limit_names = Vec::new();
    let mut cited_tests = HashSet::new();
    for entry in list(limits, "limits")? {
        let name = text(entry, "name")?;
        if !names.insert(name) {
            return Err(format!("duplicate limit {name}"));
        }
        text(entry, "scope")?;
        text(entry, "on_full")?;
        text(entry, "freed_by")?;
        for days in ["days_one_identity", "days_eight_identities"] {
            let plain = entry[days].as_u64();
            if plain.is_none() {
                text(entry, "reached")?;
            }
            // With archiving on, a limit can only be reached later.
            let archived = &entry[format!("{days}_archived")];
            if !archived.is_null()
                && !matches!((archived.as_u64(), plain), (Some(a), Some(p)) if a > p)
            {
                return Err(format!("{name}: {days}_archived is not above {days}"));
            }
        }
        if !entry["raised_by"].is_null() || !entry["current"].is_null() {
            return Err(format!("{name}: stale raised_by/current override"));
        }
        match entry["constant"].as_str() {
            Some(constant_name) => {
                let value = constant(constant_name)
                    .ok_or_else(|| format!("{name}: unknown constant {constant_name}"))?;
                let limit = entry["limit"].as_u64().ok_or(format!("{name}: no limit"))?;
                if limit != value {
                    return Err(format!("{name}: {limit} disagrees with {value}"));
                }
            }
            None => {
                text(entry, "derived_from")?;
            }
        }
        for test in list(entry, "tests")? {
            let Some(test_name) = test.as_str() else {
                return Err(format!("{name}: unknown test {test}"));
            };
            if !tests.contains(test_name) {
                return Err(format!("{name}: unknown test {test}"));
            }
            cited_tests.insert(test_name);
        }
        if let Some(limit_name) = entry["limit_name"].as_str() {
            let known = MemoryLimit::ALL
                .iter()
                .find(|l| l.name() == limit_name)
                .ok_or_else(|| format!("{name}: unknown limit_name {limit_name}"))?;
            if entry["limit"].as_u64() != Some(known.limit()) {
                return Err(format!("{name}: {limit_name} has another bound"));
            }
            limit_names.push(limit_name);
        }
    }
    for limit in MemoryLimit::ALL {
        if limit_names.iter().filter(|n| **n == limit.name()).count() != 1 {
            return Err(format!("{} must appear exactly once", limit.name()));
        }
    }
    check_pinned(list(limits, "limits")?)?;
    let unreferenced: HashSet<&str> = tests.difference(&cited_tests).copied().collect();
    let pinned_standalone: HashSet<&str> = PINNED_STANDALONE_TESTS.into_iter().collect();
    if unreferenced != pinned_standalone {
        let mut missing: Vec<&str> = pinned_standalone
            .difference(&unreferenced)
            .copied()
            .collect();
        let mut extra: Vec<&str> = unreferenced
            .difference(&pinned_standalone)
            .copied()
            .collect();
        missing.sort_unstable();
        extra.sort_unstable();
        return Err(format!(
            "unreferenced planned tests drift: missing={missing:?} extra={extra:?}"
        ));
    }
    Ok(())
}

fn registers() -> (Value, Value) {
    (
        serde_json::from_str(LIMITS).unwrap(),
        serde_json::from_str(PLANNED).unwrap(),
    )
}

/// The registers with one field of the first limit replaced.
fn altered(key: &str, value: Value) -> Result<(), String> {
    let (mut limits, planned) = registers();
    limits["limits"][0][key] = value;
    check(&limits, &planned)
}

#[test]
fn registers_agree_with_the_code() {
    let (limits, planned) = registers();
    assert_eq!(limits["schema"], "rsia.capacity_limits.v1");
    assert_eq!(planned["schema"], "rsia.planned_tests.v1");
    check(&limits, &planned).unwrap();
}

#[test]
fn a_removed_constant_is_reported() {
    assert!(altered("constant", Value::Null).is_err());
}

#[test]
fn an_unknown_test_name_is_reported() {
    let error = altered("tests", serde_json::json!(["no_such_test"])).unwrap_err();
    assert!(error.contains("unknown test"), "{error}");
}

#[test]
fn a_wrong_value_is_reported() {
    let error = altered("limit", serde_json::json!(101)).unwrap_err();
    assert!(error.contains("disagrees"), "{error}");
}

/// The registers after one edit to the limit list.
fn edited(edit: impl FnOnce(&mut Vec<Value>)) -> String {
    let (mut limits, planned) = registers();
    edit(limits["limits"].as_array_mut().unwrap());
    check(&limits, &planned).unwrap_err()
}

fn at(limits: &[Value], name: &str) -> usize {
    limits.iter().position(|e| e["name"] == name).unwrap()
}

fn swap(limits: &mut [Value], first: &str, second: &str, key: &str) {
    let (a, b) = (at(limits, first), at(limits, second));
    let value = limits[a][key].take();
    limits[a][key] = std::mem::replace(&mut limits[b][key], value);
}

#[test]
fn a_removed_entry_without_limit_name_is_reported() {
    let error = edited(|l| {
        l.remove(at(l, "events"));
    });
    assert!(error.contains("pinned"), "{error}");
}

#[test]
fn swapped_constants_of_equal_value_are_reported() {
    let error = edited(|l| swap(l, "code_threads", "code_rounds", "constant"));
    assert!(error.contains("constant"), "{error}");
}

#[test]
fn swapped_limit_names_are_reported() {
    let error = edited(|l| swap(l, "memory_promotions", "memory_ingests", "limit_name"));
    assert!(error.contains("limit_name"), "{error}");
}

#[test]
fn a_changed_derived_number_is_reported() {
    let error = edited(|l| {
        let i = at(l, "memory_token_postings");
        l[i]["limit"] = 5713.into();
    });
    assert!(error.contains("limit is not"), "{error}");
}

#[test]
fn a_test_of_another_limit_is_reported() {
    let error = edited(|l| swap(l, "code_threads", "code_rounds", "tests"));
    assert!(error.contains("tests"), "{error}");
}

#[test]
fn run_days_are_recorded_with_and_without_archiving() {
    let (limits, _) = registers();
    let limits = limits["limits"].as_array().unwrap();
    let runs = &limits[at(limits, "runs")];
    for (key, days) in [
        ("days_one_identity", 454),
        ("days_eight_identities", 56),
        ("days_one_identity_archived", 4630),
        ("days_eight_identities_archived", 315),
    ] {
        assert_eq!(runs[key], days, "{key}");
    }
}

#[test]
fn a_present_test_that_is_not_in_its_file_is_reported() {
    let (limits, mut planned) = registers();
    planned["tests"][0]["state"] = "present".into();
    planned["tests"][0]["function"] = "absent_present_test_sentinel".into();
    let error = check(&limits, &planned).unwrap_err();
    assert!(error.contains("is not in"), "{error}");
}

#[test]
fn a_removed_unreferenced_planned_test_is_reported() {
    for target in [
        "memory_tables_are_deleted_from_only_on_the_three_paths",
        "memory_bank_counters_equal_the_row_counts",
        "memory_bank_counters_hold_around_snapshot_promotion_and_correction",
        "archived_run_leaves_the_run_count",
    ] {
        let (limits, mut planned) = registers();
        let list = planned["tests"].as_array_mut().unwrap();
        let before = list.len();
        list.retain(|entry| entry["function"] != target);
        assert_eq!(list.len(), before - 1, "{target}");
        let error = check(&limits, &planned).unwrap_err();
        assert!(
            error.contains("unreferenced planned tests drift") && error.contains(target),
            "{target}: {error}"
        );
    }
}

#[test]
fn an_unpinned_standalone_planned_test_is_reported() {
    let (limits, mut planned) = registers();
    planned["tests"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "file": "crates/evo-storage/tests/memory_capacity.rs",
            "function": "extra_unpinned_standalone_test",
            "clause": "plan2:A1-13",
            "state": "planned",
            "asserts": ["example"]
        }));
    let error = check(&limits, &planned).unwrap_err();
    assert!(
        error.contains("unreferenced planned tests drift")
            && error.contains("extra_unpinned_standalone_test"),
        "{error}"
    );
}

#[test]
fn a_stale_raised_by_entry_is_reported() {
    let error = edited(|l| {
        let i = at(l, "runs");
        l[i]["raised_by"] = "future".into();
        l[i]["current"] = 1000.into();
    });
    assert!(error.contains("raised_by"), "{error}");
}
