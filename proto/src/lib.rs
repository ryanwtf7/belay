//! Shared types for Belay: scopes, tool envelopes, sessions, jobs, events, and
//! the daemon IPC protocol. No I/O.

#![forbid(unsafe_code)]

pub mod error;
pub mod event;
pub mod ids;
pub mod ipc;
pub mod job;
pub mod scope;
pub mod session;
pub mod tool;

pub use error::{ErrorCode, ToolError};
pub use scope::{Scope, ScopeSet};
pub use tool::ToolOutput;
