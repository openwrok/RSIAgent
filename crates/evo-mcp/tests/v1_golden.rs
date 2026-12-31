//! Freeze the actual router descriptors by name; router enumeration order is not promised.
use evo_core::contract::V1_TOOL_DESCRIPTOR_MAX;
use evo_mcp::tool_descriptors;
use serde_json::Value;
use std::{collections::BTreeMap, fs, path::PathBuf};

fn fixture(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/contracts/v1")
        .join(format!("tool_{name}.json"));
    fs::read(&path)
        .unwrap_or_else(|error| panic!("missing frozen v1 golden {}: {error}", path.display()))
}

fn check_descriptor(value: &Value, golden: &[u8]) -> Result<(), &'static str> {
    let bytes = serde_json::to_vec(value).unwrap();
    if bytes.len() > V1_TOOL_DESCRIPTOR_MAX {
        return Err("descriptor exceeds 2000 bytes");
    }
    if bytes != golden {
        return Err("descriptor differs from frozen golden");
    }
    Ok(())
}

#[test]
fn four_real_router_descriptors_match_frozen_bytes_and_budget() {
    assert_eq!(V1_TOOL_DESCRIPTOR_MAX, 2000);
    let tools = tool_descriptors().unwrap();
    assert_eq!(tools.len(), 4);
    let mut by_name = BTreeMap::new();
    for tool in tools {
        let name = tool["name"].as_str().unwrap().to_owned();
        assert!(by_name.insert(name, tool).is_none(), "duplicate tool name");
    }
    assert_eq!(
        by_name.keys().map(String::as_str).collect::<Vec<_>>(),
        ["evo_feedback", "evo_inspect", "evo_prepare", "evo_propose"]
    );
    for (name, descriptor) in by_name {
        let golden = fixture(&name);
        check_descriptor(&descriptor, &golden).unwrap();
        let round_trip: Value = serde_json::from_slice(&golden).unwrap();
        assert_eq!(serde_json::to_vec(&round_trip).unwrap(), golden);
    }
}

#[test]
fn descriptor_guard_detects_small_description_drift_and_over_budget_bytes() {
    let descriptor = tool_descriptors()
        .unwrap()
        .into_iter()
        .find(|tool| tool["name"] == "evo_prepare")
        .unwrap();
    let golden = fixture("evo_prepare");
    check_descriptor(&descriptor, &golden).unwrap();
    let mut changed = descriptor.clone();
    changed["description"] = Value::String("Changed wording".into());
    assert!(serde_json::to_vec(&changed).unwrap().len() <= 2000);
    assert_eq!(
        check_descriptor(&changed, &golden),
        Err("descriptor differs from frozen golden")
    );
    changed = descriptor;
    changed["description"] = Value::String(String::new());
    let overhead = serde_json::to_vec(&changed).unwrap().len();
    changed["description"] = Value::String("x".repeat(2000 - overhead));
    let exact = serde_json::to_vec(&changed).unwrap();
    assert_eq!(exact.len(), 2000);
    check_descriptor(&changed, &exact).unwrap();
    changed["description"] =
        Value::String(format!("{}x", changed["description"].as_str().unwrap()));
    assert_eq!(serde_json::to_vec(&changed).unwrap().len(), 2001);
    assert_eq!(
        check_descriptor(&changed, &golden),
        Err("descriptor exceeds 2000 bytes")
    );
}

#[test]
fn evo_mcp_descriptors_match_evo_mcp_schema_single_source_byte_for_byte() {
    let mcp_descriptors = tool_descriptors().expect("evo_mcp tool descriptors");
    let schema_descriptors =
        evo_mcp_schema::v1_tool_descriptors().expect("evo_mcp_schema v1 tool descriptors");
    assert_eq!(mcp_descriptors.len(), 4);
    assert_eq!(mcp_descriptors, schema_descriptors);
    assert_eq!(
        serde_json::to_vec(&mcp_descriptors).unwrap(),
        serde_json::to_vec(&schema_descriptors).unwrap(),
        "evo_mcp and evo_mcp_schema must produce byte-for-byte identical descriptor lists"
    );
}

#[test]
fn evo_mcp_uses_evo_mcp_schema_as_its_sole_descriptor_source() {
    // 1. Runtime source parity: evo_mcp::mcp_tool_source and current_tool_source
    //    must match evo_mcp_schema::v1_tool_source verbatim, including pinned producer_version.
    let expected = evo_mcp_schema::v1_tool_source().expect("evo_mcp_schema v1_tool_source");
    assert_eq!(expected.producer_id, "rmcp.ToolRouter.list_all");
    assert_eq!(expected.producer_version, "rmcp-3.9.0");
    assert_eq!(
        evo_mcp::mcp_tool_source().expect("evo_mcp mcp_tool_source"),
        expected
    );
    assert_eq!(
        evo_mcp::current_tool_source().expect("evo_mcp current_tool_source"),
        expected
    );

    // 2. Structural single-source guard over crates/evo-mcp/src/*.rs (non-test code):
    //    evo-mcp must obtain all four descriptors from evo_mcp_schema and validate
    //    via evo_mcp_schema::tool_source_from_tools, never hand-building Tool or ToolSourceV1.
    let src_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut prod_sources = String::new();
    let mut stack = vec![src_dir];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).expect("read evo-mcp/src") {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
                let raw = fs::read_to_string(&path).expect("read rs source");
                let prod = raw.split("#[cfg(test)]").next().unwrap_or(&raw);
                prod_sources.push_str(prod);
                prod_sources.push('\n');
            }
        }
    }

    for required in [
        "evo_mcp_schema::v1_prepare_tool()",
        "evo_mcp_schema::v1_feedback_tool()",
        "evo_mcp_schema::v1_propose_tool()",
        "evo_mcp_schema::v1_inspect_tool()",
        "evo_mcp_schema::tool_source_from_tools(",
    ] {
        assert!(
            prod_sources.contains(required),
            "crates/evo-mcp/src must delegate descriptor definition/validation via `{required}`"
        );
    }

    for forbidden in [
        "Tool::new(",
        "#[tool(",
        "#[tool_router",
        "schemars",
        "fixtures/contracts/v1",
    ] {
        assert!(
            !prod_sources.contains(forbidden),
            "crates/evo-mcp/src must not bypass evo-mcp-schema with `{forbidden}`"
        );
    }
    for line in prod_sources.lines() {
        let trimmed = line.trim();
        if trimmed.contains("ToolSourceV1 {") && !trimmed.contains("->") {
            panic!("crates/evo-mcp/src must not hand-construct ToolSourceV1 literal: `{trimmed}`");
        }
        if trimmed.contains("Tool {") && !trimmed.contains("->") {
            panic!("crates/evo-mcp/src must not hand-construct Tool literal: `{trimmed}`");
        }
    }
}
