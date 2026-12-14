//! Shared types for Belay: scopes, tool envelopes, and error codes.
//!
//! This crate performs no I/O so it can be used by every binary and by tests.

#![forbid(unsafe_code)]

pub mod error;
pub mod scope;
pub mod tool;

pub use error::{ErrorCode, ToolError};
pub use scope::{Scope, ScopeSet};
pub use tool::ToolOutput;
