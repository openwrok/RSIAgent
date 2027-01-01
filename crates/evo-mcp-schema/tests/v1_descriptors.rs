//! Contract tests for the single-source MCP v1 tool descriptors in
//! `evo-mcp-schema` (plan2:MT-07, plan2:D-16).

use evo_core::Error;
use evo_core::contract::{TOOL_SOURCE_SCHEMA, V1_TOOL_DESCRIPTOR_MAX};
use evo_mcp_schema::{
    MCP_TOOL_SOURCE_PRODUCER_ID, MCP_TOOL_SOURCE_PRODUCER_VERSION, TOOL_COUNT, reject_if_admin,
    tool_source_from_tools, v1_feedback_tool, v1_inspect_tool, v1_model_tools, v1_prepare_tool,
    v1_propose_tool, v1_tool_descriptors, v1_tool_source,
};
use rmcp::model::{ListToolsResult, Tool};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

fn golden_bytes(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/contracts/v1")
        .join(format!("tool_{name}.json"));
    fs::read(&path)
        .unwrap_or_else(|err| panic!("missing frozen v1 golden {}: {err}", path.display()))
}

#[test]
fn v1_model_tools_match_frozen_goldens_byte_for_byte_and_stay_under_budget() {
    assert_eq!(TOOL_COUNT, 4);
    assert_eq!(V1_TOOL_DESCRIPTOR_MAX, 2000);

    let tools = v1_model_tools();
    assert_eq!(tools.len(), 4);
    let names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
    assert_eq!(
        names,
        ["evo_feedback", "evo_inspect", "evo_prepare", "evo_propose"]
    );

    // Individual constructors match the collection entries byte-for-byte.
    let mut expected_by_name = BTreeMap::new();
    for tool in [
        v1_feedback_tool(),
        v1_inspect_tool(),
        v1_prepare_tool(),
        v1_propose_tool(),
    ] {
        expected_by_name.insert(tool.name.to_string(), serde_json::to_vec(&tool).unwrap());
    }

    for tool in &tools {
        let value = serde_json::to_value(tool).unwrap();
        let actual = serde_json::to_vec(&value).unwrap();
        assert!(
            actual.len() <= V1_TOOL_DESCRIPTOR_MAX,
            "tool {} exceeds 2000-byte budget ({} bytes)",
            tool.name,
            actual.len()
        );
        assert_eq!(
            serde_json::to_vec(tool).unwrap(),
            expected_by_name[tool.name.as_ref()]
        );
        assert_eq!(
            actual,
            golden_bytes(tool.name.as_ref()),
            "tool {} drifted from frozen v1 golden",
            tool.name
        );
    }

    let source = v1_tool_source().expect("v1_tool_source must validate");
    assert_eq!(source.schema_version, TOOL_SOURCE_SCHEMA);
    assert_eq!(source.domain, "mcp_protocol");
    assert_eq!(source.producer_id, "rmcp.ToolRouter.list_all");
    assert_eq!(source.producer_id, MCP_TOOL_SOURCE_PRODUCER_ID);
    assert_eq!(source.producer_version, "rmcp-3.9.0");
    assert_eq!(source.producer_version, MCP_TOOL_SOURCE_PRODUCER_VERSION);
    assert_eq!(source.definitions.len(), 4);
    assert_eq!(v1_tool_descriptors().unwrap(), source.definitions);

    // ListToolsResult serialization matches the exact four-tool list.
    let list_json: Value = serde_json::to_value(ListToolsResult {
        tools,
        ..Default::default()
    })
    .unwrap();
    let list_tools = list_json["tools"].as_array().unwrap();
    assert_eq!(list_tools.len(), 4);
    for (idx, name) in ["evo_feedback", "evo_inspect", "evo_prepare", "evo_propose"]
        .into_iter()
        .enumerate()
    {
        assert_eq!(
            serde_json::to_vec(&list_tools[idx]).unwrap(),
            golden_bytes(name)
        );
    }
}

#[test]
fn management_operations_are_excluded_and_invalid_tool_sets_are_rejected() {
    let tools = v1_model_tools();
    let names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();

    for forbidden in [
        "evaluation.start",
        "source.revoke",
        "cleanup.continue",
        "backup.create",
        "budget.root.amend",
        "control.review",
        "release.approve",
        "release.activate",
        "release.rollback",
    ] {
        assert!(
            !names.contains(&forbidden),
            "management operation {forbidden} must never appear in model tools"
        );
        assert!(
            reject_if_admin(forbidden).is_err(),
            "reject_if_admin must refuse {forbidden}"
        );
    }
    for allowed in ["evo_prepare", "evo_feedback", "evo_propose", "evo_inspect"] {
        assert!(reject_if_admin(allowed).is_ok());
    }

    // 1. Too few tools (3) -> rejected with Error::Internal.
    let mut short = v1_model_tools();
    short.pop();
    assert!(matches!(
        tool_source_from_tools(short),
        Err(Error::Internal)
    ));

    // 2. Too many tools (5) -> rejected with Error::Internal.
    let mut long = v1_model_tools();
    long.push(v1_prepare_tool());
    assert!(matches!(tool_source_from_tools(long), Err(Error::Internal)));

    // 3. Duplicate tool name with count == 4 -> rejected with Error::Internal.
    let dup = vec![
        v1_feedback_tool(),
        v1_inspect_tool(),
        v1_prepare_tool(),
        v1_prepare_tool(),
    ];
    assert!(matches!(tool_source_from_tools(dup), Err(Error::Internal)));

    // 4. Management tool name -> Error::Forbidden; unknown tool name -> Error::Internal.
    let admin_tool = Tool::new(
        "evaluation.start",
        "forbidden management op",
        Arc::new(serde_json::Map::new()),
    );
    let with_admin = vec![
        v1_feedback_tool(),
        v1_inspect_tool(),
        v1_prepare_tool(),
        admin_tool,
    ];
    assert!(matches!(
        tool_source_from_tools(with_admin),
        Err(Error::Forbidden)
    ));

    let unknown_tool = Tool::new(
        "evo_unknown",
        "unknown tool",
        Arc::new(serde_json::Map::new()),
    );
    let with_unknown = vec![
        v1_feedback_tool(),
        v1_inspect_tool(),
        v1_prepare_tool(),
        unknown_tool,
    ];
    assert!(matches!(
        tool_source_from_tools(with_unknown),
        Err(Error::Invalid(_))
    ));

    // 5. Over-budget descriptor (2,001 bytes) -> Error::Invalid; exact 2,000 bytes -> Ok.
    let mut exact_tool = v1_prepare_tool();
    exact_tool.description = Some(String::new().into());
    let overhead = serde_json::to_vec(&exact_tool).unwrap().len();
    exact_tool.description = Some("x".repeat(V1_TOOL_DESCRIPTOR_MAX - overhead).into());
    assert_eq!(
        serde_json::to_vec(&exact_tool).unwrap().len(),
        V1_TOOL_DESCRIPTOR_MAX
    );
    assert!(
        tool_source_from_tools(vec![
            v1_feedback_tool(),
            v1_inspect_tool(),
            exact_tool.clone(),
            v1_propose_tool(),
        ])
        .is_ok()
    );

    let mut oversized_tool = exact_tool;
    oversized_tool.description = Some(format!("{}x", oversized_tool.description.unwrap()).into());
    assert_eq!(
        serde_json::to_vec(&oversized_tool).unwrap().len(),
        V1_TOOL_DESCRIPTOR_MAX + 1
    );
    let err = tool_source_from_tools(vec![
        v1_feedback_tool(),
        v1_inspect_tool(),
        oversized_tool,
        v1_propose_tool(),
    ])
    .unwrap_err();
    assert!(
        matches!(err, Error::Invalid(_)),
        "unexpected error: {err:?}"
    );
}
