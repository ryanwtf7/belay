//! Core logic for Belay. In M0 this is the configuration layer; the store,
//! sessions, jobs, events, and policy modules land in later milestones.

#![forbid(unsafe_code)]

pub mod config;

pub use config::Config;
