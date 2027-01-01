//! Noctegis core engine.
//!
//! Phase 1 MVP components:
//! * [`egress`] / [`proxy`] — policy-enforcing local HTTP/CONNECT egress firewall
//! * [`decoy`] — per-app rotating decoy machine identities + local broker
//! * [`sandbox`] — rootless Linux sandbox for local AI agents and tools
//! * [`dlp`] — outbound secret detection for inspectable HTTP requests
//! * [`audit`] — append-only JSONL audit trail (metadata only)
//! * [`policy`] / [`home`] — configuration and Noctegis home layout
//!
//! Linux-only: the sandbox relies on Landlock and unprivileged user namespaces.

pub mod audit;
pub mod decoy;
pub mod dlp;
pub mod egress;
pub mod error;
pub mod home;
pub mod policy;
pub mod proxy;
pub mod sandbox;

pub use error::{Error, Result};
