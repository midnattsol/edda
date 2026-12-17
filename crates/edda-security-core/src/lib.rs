//! Reusable, host-agnostic execution security core.
//!
//! Provides Secret Shield redaction (`redact`), Protected Mode state and digests
//! (`protection`), generalized multi-host scopes (`scopes`), process-verified
//! execution identities (`identity`), the 19-hook execution coordinator and
//! single-use `HumanAuthorizationToken` (`execution`), and policy engine /
//! precedence resolution (`policy`).
//!
//! This crate intentionally has zero dependencies on `gpui`, `tokio`, PTYs,
//! or Edda's application shell.

pub mod execution;
pub mod identity;
pub mod policy;
pub mod protection;
pub mod redact;
pub mod scopes;
