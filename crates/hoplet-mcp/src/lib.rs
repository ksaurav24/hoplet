//! Shared Model Context Protocol (MCP) framing, tool registry, domain
//! operations, and API client adapter used by both `hoplet mcp` (stdio) and
//! `hoplet-server` (`POST /mcp`).

pub mod api;
pub mod error;
pub mod ops;
pub mod prompts;
pub mod protocol;
pub mod resources;
pub mod tasks;
pub mod tools;
