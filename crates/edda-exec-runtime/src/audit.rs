//! Bounded async NDJSON audit log with CRC32 integrity, startup torn-write
//! recovery, size rotation, retention pruning, filtered search, Secret Shield
//! redacted export, and controlled deletion.
//!
//! Host-isolated via `AuditConfig::audit_dir` so Edda, `edda-headless-host`,
//! and future hosts such as Cynamon maintain completely independent audit stores.

mod storage;
mod writer;

use storage::*;

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use edda_security_core::execution::{
    ExecutionAction, ExecutionCoverage, ExecutionDecision, ExecutionHookKind, ExecutionSessionId,
};
use edda_security_core::identity::{ActorId, ExecutionActorKind};
use edda_security_core::redact::redact_secrets;
use edda_security_core::scopes::{HostApplicationId, ScopeRef};
use serde::{Deserialize, Serialize};

pub const DEFAULT_AUDIT_CHANNEL_CAPACITY: usize = 1024;
pub const DEFAULT_MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
pub const DEFAULT_MAX_ROTATED_FILES: usize = 5;
pub const DEFAULT_MAX_AGE_SECS: u64 = 30 * 24 * 3600;
const ACTIVE_AUDIT_FILENAME: &str = "audit.ndjson";
const MAX_LINE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditError {
    Io(String),
    Serialization(String),
    ChannelClosed,
    Timeout,
}

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "audit I/O error: {msg}"),
            Self::Serialization(msg) => write!(f, "audit serialization error: {msg}"),
            Self::ChannelClosed => f.write_str("audit writer channel closed"),
            Self::Timeout => f.write_str("audit operation timed out"),
        }
    }
}

impl std::error::Error for AuditError {}

/// Classification of an audit event.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditEventKind {
    ExecutionEvaluated,
    AuthorizationIssued,
    AuthorizationConsumed,
    AuthorizationRejected,
    CoverageDegraded,
    ProcessRegistered,
    ProcessExited,
    SupervisionLost,
    SandboxApplied,
    SandboxRefused,
    SecretLeaseIssued,
    SecretAccessDenied,
    PolicyChanged,
    ConfigReloaded,
    RecoveryTruncated,
    AuditCleared,
    Custom(String),
}

impl AuditEventKind {
    pub fn as_str(&self) -> &str {
        match self {
            Self::ExecutionEvaluated => "execution_evaluated",
            Self::AuthorizationIssued => "authorization_issued",
            Self::AuthorizationConsumed => "authorization_consumed",
            Self::AuthorizationRejected => "authorization_rejected",
            Self::CoverageDegraded => "coverage_degraded",
            Self::ProcessRegistered => "process_registered",
            Self::ProcessExited => "process_exited",
            Self::SupervisionLost => "supervision_lost",
            Self::SandboxApplied => "sandbox_applied",
            Self::SandboxRefused => "sandbox_refused",
            Self::SecretLeaseIssued => "secret_lease_issued",
            Self::SecretAccessDenied => "secret_access_denied",
            Self::PolicyChanged => "policy_changed",
            Self::ConfigReloaded => "config_reloaded",
            Self::RecoveryTruncated => "recovery_truncated",
            Self::AuditCleared => "audit_cleared",
            Self::Custom(name) => name.as_str(),
        }
    }
}

/// Structured audit log record persisted as CRC32-verified NDJSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    #[serde(default)]
    pub seq: u64,
    #[serde(default)]
    pub timestamp_ms: u64,
    pub host_app_id: HostApplicationId,
    #[serde(default)]
    pub session_id: Option<ExecutionSessionId>,
    #[serde(default)]
    pub scope: Option<ScopeRef>,
    #[serde(default)]
    pub actor_id: Option<ActorId>,
    #[serde(default)]
    pub actor_kind: Option<ExecutionActorKind>,
    #[serde(default)]
    pub hook: Option<ExecutionHookKind>,
    #[serde(default)]
    pub action: Option<ExecutionAction>,
    #[serde(default)]
    pub decision: Option<ExecutionDecision>,
    #[serde(default)]
    pub coverage: Option<ExecutionCoverage>,
    pub event_kind: AuditEventKind,
    #[serde(default)]
    pub target_summary: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub outcome_code: Option<String>,
    #[serde(default)]
    pub duration_ms: Option<u64>,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

impl AuditRecord {
    pub fn new(host_app_id: impl Into<HostApplicationId>, event_kind: AuditEventKind) -> Self {
        Self {
            seq: 0,
            timestamp_ms: unix_now_ms(),
            host_app_id: host_app_id.into(),
            session_id: None,
            scope: None,
            actor_id: None,
            actor_kind: None,
            hook: None,
            action: None,
            decision: None,
            coverage: None,
            event_kind,
            target_summary: None,
            reason: None,
            outcome_code: None,
            duration_ms: None,
            metadata: BTreeMap::new(),
        }
    }

    /// Returns a Secret-Shield-redacted copy ensuring no raw tokens, passwords,
    /// API keys, or private keys are persisted or exported.
    pub fn redacted(mut self) -> Self {
        if let Some(target) = &mut self.target_summary {
            *target = redact_secrets(target).0;
        }
        if let Some(reason) = &mut self.reason {
            *reason = redact_secrets(reason).0;
        }
        if let Some(code) = &mut self.outcome_code {
            *code = redact_secrets(code).0;
        }
        if let Some(scope) = &mut self.scope {
            scope.id = redact_secrets(&scope.id).0;
        }
        if let Some(session_id) = &mut self.session_id {
            session_id.0 = redact_secrets(&session_id.0).0;
        }
        if let AuditEventKind::Custom(custom) = &mut self.event_kind {
            *custom = redact_secrets(custom).0;
        }
        for (k, v) in &mut self.metadata {
            if is_sensitive_metadata_key(k) && !is_safe_secret_reference(v) {
                *v = "[REDACTED]".to_owned();
            } else {
                *v = redact_secrets(v).0;
            }
        }
        self
    }

    fn matches_text_query(&self, needle_lower: &str) -> bool {
        let contains = |s: &str| s.to_ascii_lowercase().contains(needle_lower);
        if contains(self.host_app_id.as_str()) || contains(self.event_kind.as_str()) {
            return true;
        }
        if self
            .session_id
            .as_ref()
            .is_some_and(|s| contains(s.as_str()))
            || self.actor_id.as_ref().is_some_and(|a| contains(a.as_str()))
            || self.scope.as_ref().is_some_and(|s| contains(&s.id))
            || self.target_summary.as_deref().is_some_and(contains)
            || self.reason.as_deref().is_some_and(contains)
            || self.outcome_code.as_deref().is_some_and(contains)
        {
            return true;
        }
        self.metadata
            .iter()
            .any(|(k, v)| contains(k) || contains(v))
    }
}

fn is_sensitive_metadata_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "ref_id" | "secret_ref" | "secret_ref_id" | "lease_id"
    ) {
        return false;
    }
    lower.contains("secret")
        || lower.contains("token")
        || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("api_key")
        || lower.contains("apikey")
        || lower.contains("private_key")
        || lower.contains("credential")
        || lower.contains("bearer")
}

fn is_safe_secret_reference(val: &str) -> bool {
    let trimmed = val.trim();
    trimmed.starts_with("sec:") || trimmed.starts_with("[REDACTED")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct AuditLineEnvelope {
    seq: u64,
    crc32: u32,
    record: AuditRecord,
}

impl AuditLineEnvelope {
    fn encode(record: AuditRecord) -> Result<(String, u64), AuditError> {
        let payload = serde_json::to_vec(&record)
            .map_err(|e| AuditError::Serialization(format!("encode audit record: {e}")))?;
        let crc32 = crc32fast::hash(&payload);
        let seq = record.seq;
        let env = Self { seq, crc32, record };
        let mut line = serde_json::to_string(&env)
            .map_err(|e| AuditError::Serialization(format!("encode audit envelope: {e}")))?;
        line.push('\n');
        Ok((line, seq))
    }

    fn decode_and_verify(line: &str) -> Option<Self> {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            return None;
        }
        let env: Self = serde_json::from_str(trimmed).ok()?;
        if env.seq != env.record.seq {
            return None;
        }
        let payload = serde_json::to_vec(&env.record).ok()?;
        let computed = crc32fast::hash(&payload);
        if computed != env.crc32 {
            return None;
        }
        Some(env)
    }
}

/// Configuration for [`AuditLog`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditConfig {
    #[serde(default = "audit_enabled_default")]
    pub enabled: bool,
    pub audit_dir: PathBuf,
    pub host_app_id: HostApplicationId,
    pub max_file_bytes: u64,
    pub max_rotated_files: usize,
    pub max_age_secs: u64,
    pub channel_capacity: usize,
    pub redact_on_ingest: bool,
}

fn audit_enabled_default() -> bool {
    true
}

impl AuditConfig {
    pub fn new(audit_dir: PathBuf, host_app_id: impl Into<HostApplicationId>) -> Self {
        Self {
            enabled: true,
            audit_dir,
            host_app_id: host_app_id.into(),
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_rotated_files: DEFAULT_MAX_ROTATED_FILES,
            max_age_secs: DEFAULT_MAX_AGE_SECS,
            channel_capacity: DEFAULT_AUDIT_CHANNEL_CAPACITY,
            redact_on_ingest: true,
        }
    }
}

/// Search and filter criteria for querying [`AuditLog`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditFilter {
    #[serde(default)]
    pub host_app_id: Option<HostApplicationId>,
    #[serde(default)]
    pub session_id: Option<ExecutionSessionId>,
    #[serde(default)]
    pub scope: Option<ScopeRef>,
    #[serde(default)]
    pub actor_id: Option<ActorId>,
    #[serde(default)]
    pub actor_kind: Option<ExecutionActorKind>,
    #[serde(default)]
    pub hook: Option<ExecutionHookKind>,
    #[serde(default)]
    pub action: Option<ExecutionAction>,
    #[serde(default)]
    pub decision: Option<ExecutionDecision>,
    #[serde(default)]
    pub coverage: Option<ExecutionCoverage>,
    #[serde(default)]
    pub event_kind: Option<AuditEventKind>,
    #[serde(default)]
    pub since_ms: Option<u64>,
    #[serde(default)]
    pub until_ms: Option<u64>,
    #[serde(default)]
    pub text_query: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub newest_first: bool,
}

impl AuditFilter {
    pub fn matches(&self, rec: &AuditRecord) -> bool {
        if let Some(host) = &self.host_app_id
            && &rec.host_app_id != host
        {
            return false;
        }
        if let Some(ses) = &self.session_id
            && rec.session_id.as_ref() != Some(ses)
        {
            return false;
        }
        if let Some(scope) = &self.scope
            && rec.scope.as_ref() != Some(scope)
        {
            return false;
        }
        if let Some(actor_id) = &self.actor_id
            && rec.actor_id.as_ref() != Some(actor_id)
        {
            return false;
        }
        if let Some(actor_kind) = self.actor_kind
            && rec.actor_kind != Some(actor_kind)
        {
            return false;
        }
        if let Some(hook) = self.hook
            && rec.hook != Some(hook)
        {
            return false;
        }
        if let Some(action) = self.action
            && rec.action != Some(action)
        {
            return false;
        }
        if let Some(decision) = self.decision
            && rec.decision != Some(decision)
        {
            return false;
        }
        if let Some(coverage) = self.coverage
            && rec.coverage != Some(coverage)
        {
            return false;
        }
        if let Some(kind) = &self.event_kind
            && &rec.event_kind != kind
        {
            return false;
        }
        if let Some(since) = self.since_ms
            && rec.timestamp_ms < since
        {
            return false;
        }
        if let Some(until) = self.until_ms
            && rec.timestamp_ms > until
        {
            return false;
        }
        if let Some(query) = &self.text_query {
            let trimmed = query.trim();
            if !trimmed.is_empty() && !rec.matches_text_query(&trimmed.to_ascii_lowercase()) {
                return false;
            }
        }
        true
    }
}

/// Query result returned by [`AuditLog::query`], surfacing dropped event counts and
/// any skipped corrupted lines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditQueryResult {
    pub records: Vec<AuditRecord>,
    pub total_matched: usize,
    pub dropped_events_count: u64,
    pub corrupted_lines_skipped: u64,
}

/// Live operational statistics for an [`AuditLog`] instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditStats {
    pub active_file_bytes: u64,
    pub rotated_files_count: usize,
    pub total_records_written: u64,
    pub dropped_events_count: u64,
    pub recovered_torn_bytes: u64,
    pub next_seq: u64,
}

enum WriterCmd {
    Record(Box<AuditRecord>),
    Flush(SyncSender<()>),
    Clear(SyncSender<Result<u64, AuditError>>),
    PruneBefore {
        cutoff_ms: u64,
        reply: SyncSender<Result<usize, AuditError>>,
    },
}

#[derive(Default)]
struct SharedCounters {
    dropped_events_count: AtomicU64,
    total_records_written: AtomicU64,
    active_file_bytes: AtomicU64,
    recovered_torn_bytes: AtomicU64,
    next_seq: AtomicU64,
}

/// Non-blocking, bounded async NDJSON audit log backed by a dedicated background writer thread.
pub struct AuditLog {
    writer: std::sync::RwLock<AuditWriter>,
}

impl AuditLog {
    pub fn open(config: AuditConfig) -> Result<Self, AuditError> {
        Ok(Self {
            writer: std::sync::RwLock::new(AuditWriter::open(config)?),
        })
    }

    fn current(&self) -> std::sync::RwLockReadGuard<'_, AuditWriter> {
        self.writer
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// All producers retain the same handle. Drain the previous writer before
    /// reopening its file, including when several windows observe one reload.
    pub fn reconfigure(&self, config: AuditConfig) -> Result<(), AuditError> {
        let mut writer = self
            .writer
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if writer.config == config {
            return Ok(());
        }
        writer.shutdown();
        writer.config.enabled = false;
        *writer = AuditWriter::open(config)?;
        Ok(())
    }

    pub fn config(&self) -> AuditConfig {
        self.current().config.clone()
    }
    pub fn active_file_path(&self) -> PathBuf {
        self.current().active_file_path()
    }
    pub fn dropped_events_count(&self) -> u64 {
        self.current().dropped_events_count()
    }
    pub fn stats(&self) -> AuditStats {
        self.current().stats()
    }
    pub fn record(&self, record: AuditRecord) -> bool {
        self.writer
            .try_read()
            .is_ok_and(|w| w.config.enabled && w.record(record))
    }
    pub fn flush(&self) -> Result<(), AuditError> {
        self.current().flush()
    }
    pub fn flush_timeout(&self, timeout: Duration) -> Result<(), AuditError> {
        self.current().flush_timeout(timeout)
    }
    pub fn query(&self, filter: &AuditFilter) -> Result<AuditQueryResult, AuditError> {
        self.current().query(filter)
    }
    pub fn export_redacted_ndjson(&self, filter: &AuditFilter) -> Result<String, AuditError> {
        self.current().export_redacted_ndjson(filter)
    }
    pub fn export_redacted_to_path(
        &self,
        filter: &AuditFilter,
        dest: &Path,
    ) -> Result<usize, AuditError> {
        self.current().export_redacted_to_path(filter, dest)
    }
    pub fn clear(&self) -> Result<u64, AuditError> {
        self.current().clear()
    }
    pub fn prune_before(&self, cutoff_ms: u64) -> Result<usize, AuditError> {
        self.current().prune_before(cutoff_ms)
    }
    pub fn shutdown(&self) {
        self.current().shutdown()
    }
}

struct AuditWriter {
    config: AuditConfig,
    counters: Arc<SharedCounters>,
    sender: Mutex<Option<SyncSender<WriterCmd>>>,
    writer_thread: Mutex<Option<JoinHandle<()>>>,
}

struct TailRecoveryResult {
    valid_bytes: u64,
    truncated_bytes: u64,
    last_seq: u64,
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests;
