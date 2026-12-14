//! Core logic for Belay: configuration, policy, store, audit, agents, and
//! projects.

#![forbid(unsafe_code)]

pub mod agent;
pub mod audit;
pub mod config;
pub mod event;
pub mod fs;
pub mod git;
pub mod job;
pub mod policy;
pub mod projects;
pub mod redact;
pub mod session;
pub mod store;
pub mod system;

pub use audit::{AuditEntry, AuditLog, AuditVerify};
pub use config::Config;
pub use policy::{CommandDecision, Policy};
pub use store::Store;
