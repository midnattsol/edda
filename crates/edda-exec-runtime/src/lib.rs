//! Reusable, host-agnostic execution runtime for Edda and compatible host applications.
//!
//! Provides:
//! - [`audit`]: Bounded non-blocking NDJSON async audit log with CRC32 integrity,
//!   startup torn-write tail recovery, size rotation, retention, filtered search,
//!   Secret Shield redacted export, and controlled deletion.
//! - [`process_supervision`]: Cross-platform event-driven process tree supervision
//!   with PID-reuse-safe `ProcessFingerprint` validation, descendant tracking,
//!   supervision-loss detection, and clean tree termination.
//! - [`fs_mediation`]: Canonical path resolution, symlink/junction escape & loop defense,
//!   case-sensitivity normalization, TOCTOU-safe `openat`/`O_NOFOLLOW` opens, and
//!   host config/secret path protection.
//! - [`credential_broker`]: Reference-only [`credential_broker::CredentialBroker`] with
//!   `BeforeSecretAccess` authorization gating, time-bounded revocable leases, and zero
//!   raw secret leakage.
//! - [`sandbox`]: Multiplatform [`sandbox::ExecutionSandbox`] (`Off`, `Observe`,
//!   `Restricted`, `Strict`) with encapsulated OS backends and network mediation.
//!
//! This crate intentionally has zero dependencies on `gpui`, `tokio`, PTYs,
//! or Edda's application shell.

pub mod audit;
pub mod credential_broker;
pub mod fs_mediation;
pub mod process_supervision;
pub mod sandbox;
