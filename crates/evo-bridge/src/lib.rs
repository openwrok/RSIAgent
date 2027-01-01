//! Bridge between agent hosts and a running `rsia serve`.
//!
//! So far: the hook command line, and the decisions of `rsia recall`.

pub mod bridge;
pub mod capture;
pub mod findings;
pub mod generic;
pub mod init;
pub mod mcp_config;
pub mod quote;
pub mod recall;
pub mod recall_gate;
pub mod scope;
