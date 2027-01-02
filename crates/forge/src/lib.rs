//! `scl-forge` — `sc-forge`, a Gitea-compatible Git forge.
//!
//! The whole implementation is unix-only (it supervises `git` child processes
//! from F2 on); on other targets the crate is empty and the binary prints a
//! notice. Design: `docs/superpowers/specs/2026-10-22-p38-forge-design.md`.
#![cfg(unix)]
// The recorded repository object has ~70 keys; `json!` expands recursively over them.
#![recursion_limit = "256"]

pub mod admin;
pub mod api;
pub mod approvals;
pub mod auth;
pub mod b64;
pub mod cgi;
pub mod content_api;
pub mod content_write;
pub mod db;
mod events;
pub mod gitobj;
pub mod gitproc;
pub mod gitread;
pub mod gitwrite;
pub mod hook;
pub mod http;
pub mod lifecycle;
pub mod limits;
pub mod log;
pub mod maintenance;
pub mod merges;
pub mod names;
mod native;
pub mod orphans;
pub mod policy;
pub mod protection;
pub mod pulls;
pub mod pulls_api;
pub mod pushed;
mod quota;
pub mod refname;
pub mod registry;
pub mod repo_api;
pub mod repos;
pub mod reviews;
pub mod routes;
pub mod scope;
pub mod server;
pub mod signed_checks;
pub mod statuses;
pub mod store;
pub mod timefmt;
pub mod transport;
