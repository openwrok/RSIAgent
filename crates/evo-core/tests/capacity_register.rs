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

fn check(limits: &Value, planned: &Value) -> Result<(), String> {
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut tests = HashSet::new();
    for test in list(planned, "tests")? {
        let (file, function) = (text(test, "file")?, text(test, "function")?);
        text(test, "clause")?;
        list(test, "asserts")?;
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
    for entry in list(limits, "limits")? {
        let name = text(entry, "name")?;
        if !names.insert(name) {
            return Err(format!("duplicate limit {name}"));
        }
        text(entry, "scope")?;
        text(entry, "on_full")?;
        text(entry, "freed_by")?;
        for days in ["days_one_identity", "days_eight_identities"] {
            if entry[days].as_u64().is_none() {
                text(entry, "reached")?;
            }
        }
        match entry["constant"].as_str() {
            Some(constant_name) => {
                let value = constant(constant_name)
                    .ok_or_else(|| format!("{name}: unknown constant {constant_name}"))?;
                let limit = entry["limit"].as_u64().ok_or(format!("{name}: no limit"))?;
                // A limit that a later change raises records the value still in code.
                let agrees = if entry["raised_by"].is_string() {
                    entry["current"].as_u64() == Some(value) && limit > value
                } else {
                    limit == value
                };
                if !agrees {
                    return Err(format!("{name}: {limit} disagrees with {value}"));
                }
            }
            None => {
                text(entry, "derived_from")?;
            }
        }
        for test in list(entry, "tests")? {
            if !test.as_str().is_some_and(|t| tests.contains(t)) {
                return Err(format!("{name}: unknown test {test}"));
            }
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

#[test]
fn a_present_test_that_is_not_in_its_file_is_reported() {
    let (limits, mut planned) = registers();
    planned["tests"][0]["state"] = "present".into();
    assert!(check(&limits, &planned).is_err());
}
