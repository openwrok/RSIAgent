//! Single source of truth for the bounded RSIA MCP model tool descriptors,
//! shared by both in-process `evo-mcp` and `evo-bridge` (plan2:MT-07, plan2:D-16).
//!
//! Management, approval, budget, and evaluation operations are never registered
//! as model tools.

use evo_core::contract::{
    TOOL_SOURCE_SCHEMA, ToolSourceV1, model_tool_names, reject_admin_as_model_tool,
};
use evo_core::{Error, Feedback, Inspect, Prepare, Proposal, Result as CoreResult};
use rmcp::handler::server::tool::schema_for_input;
use rmcp::model::Tool;
use serde_json::Value;
use std::collections::BTreeSet;

/// Fixed number of exposed RSIA model tools.
pub const TOOL_COUNT: usize = 4;

/// Producer metadata recorded in `ToolSourceV1` for MCP tool routers.
pub const MCP_TOOL_SOURCE_DOMAIN: &str = "mcp_protocol";
pub const MCP_TOOL_SOURCE_PRODUCER_ID: &str = "rmcp.ToolRouter.list_all";
pub const MCP_TOOL_SOURCE_PRODUCER_VERSION: &str = "rmcp-3.9.0";

pub const TOOL_EVO_PREPARE_NAME: &str = "evo_prepare";
pub const TOOL_EVO_PREPARE_DESCRIPTION: &str =
    "Prepare a fixed run snapshot and return only approved active skills";

pub const TOOL_EVO_FEEDBACK_NAME: &str = "evo_feedback";
pub const TOOL_EVO_FEEDBACK_DESCRIPTION: &str =
    "Record self-reported run feedback without treating it as independent scoring";

pub const TOOL_EVO_PROPOSE_NAME: &str = "evo_propose";
pub const TOOL_EVO_PROPOSE_DESCRIPTION: &str =
    "Submit a bounded proposal for validation; this never approves or releases it";

pub const TOOL_EVO_INSPECT_NAME: &str = "evo_inspect";
pub const TOOL_EVO_INSPECT_DESCRIPTION: &str =
    "Inspect an authorized redacted object in the caller's fixed scope";

/// Canonical names of the four bounded model tools.
#[must_use]
pub fn model_tools() -> &'static [&'static str] {
    model_tool_names()
}

/// Rejects management/administrative operation names when presented as model tools.
pub fn reject_if_admin(name: &str) -> CoreResult<()> {
    reject_admin_as_model_tool(name)
}

/// Single-source v1 descriptor for `evo_prepare`.
#[must_use]
pub fn v1_prepare_tool() -> Tool {
    Tool::new(
        TOOL_EVO_PREPARE_NAME,
        TOOL_EVO_PREPARE_DESCRIPTION,
        schema_for_input::<Prepare>().expect("Prepare input schema must be a JSON object"),
    )
}

/// Single-source v1 descriptor for `evo_feedback`.
#[must_use]
pub fn v1_feedback_tool() -> Tool {
    Tool::new(
        TOOL_EVO_FEEDBACK_NAME,
        TOOL_EVO_FEEDBACK_DESCRIPTION,
        schema_for_input::<Feedback>().expect("Feedback input schema must be a JSON object"),
    )
}

/// Single-source v1 descriptor for `evo_propose`.
#[must_use]
pub fn v1_propose_tool() -> Tool {
    Tool::new(
        TOOL_EVO_PROPOSE_NAME,
        TOOL_EVO_PROPOSE_DESCRIPTION,
        schema_for_input::<Proposal>().expect("Proposal input schema must be a JSON object"),
    )
}

/// Single-source v1 descriptor for `evo_inspect`.
#[must_use]
pub fn v1_inspect_tool() -> Tool {
    Tool::new(
        TOOL_EVO_INSPECT_NAME,
        TOOL_EVO_INSPECT_DESCRIPTION,
        schema_for_input::<Inspect>().expect("Inspect input schema must be a JSON object"),
    )
}

/// Returns all four v1 model tools sorted lexicographically by name, matching
/// `rmcp::handler::server::tool::ToolRouter::list_all` ordering (plan2:MT-07).
#[must_use]
pub fn v1_model_tools() -> Vec<Tool> {
    let mut tools = vec![
        v1_prepare_tool(),
        v1_feedback_tool(),
        v1_propose_tool(),
        v1_inspect_tool(),
    ];
    tools.sort_by(|a, b| a.name.cmp(&b.name));
    tools
}

/// Validates a set of MCP tools against the four-tool allowlist, uniqueness,
/// and 2,000-byte v1 descriptor budget, and builds the canonical `ToolSourceV1`.
pub fn tool_source_from_tools(tools: Vec<Tool>) -> CoreResult<ToolSourceV1> {
    if tools.len() != TOOL_COUNT {
        return Err(Error::Internal);
    }
    let mut seen = BTreeSet::new();
    for tool in &tools {
        let name = tool.name.as_ref();
        reject_admin_as_model_tool(name)?;
        if !seen.insert(name) {
            return Err(Error::Internal);
        }
    }
    let definitions = tools
        .into_iter()
        .map(|tool| serde_json::to_value(tool).map_err(|_| Error::Internal))
        .collect::<CoreResult<Vec<_>>>()?;
    let source = ToolSourceV1 {
        schema_version: TOOL_SOURCE_SCHEMA.into(),
        domain: MCP_TOOL_SOURCE_DOMAIN.into(),
        producer_id: MCP_TOOL_SOURCE_PRODUCER_ID.into(),
        producer_version: MCP_TOOL_SOURCE_PRODUCER_VERSION.into(),
        definitions,
    };
    source.validate()?;
    Ok(source)
}

/// Builds and validates the canonical v1 `ToolSourceV1` from the single-source descriptors.
pub fn v1_tool_source() -> CoreResult<ToolSourceV1> {
    tool_source_from_tools(v1_model_tools())
}

/// Returns the four serialized v1 tool descriptors from the single source of truth.
pub fn v1_tool_descriptors() -> CoreResult<Vec<Value>> {
    Ok(v1_tool_source()?.definitions)
}
