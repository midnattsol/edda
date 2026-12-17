//! Bounded async NDJSON audit log with CRC32 integrity, startup torn-write
//! recovery, size rotation, retention pruning, filtered search, Secret Shield
//! redacted export, and controlled deletion.
//!
//! Host-isolated via `AuditConfig::audit_dir` so Edda, `edda-headless-host`,
//! and future hosts such as Cynamon maintain completely independent audit stores.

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

impl AuditWriter {
    /// Opens (or initializes) an isolated audit log in `config.audit_dir`, performing
    /// startup torn-write tail recovery on the active NDJSON file before accepting new writes.
    pub fn open(config: AuditConfig) -> Result<Self, AuditError> {
        if !config.enabled {
            return Ok(Self {
                config,
                counters: Arc::default(),
                sender: Mutex::new(None),
                writer_thread: Mutex::new(None),
            });
        }
        ensure_dir_private(&config.audit_dir)
            .map_err(|e| AuditError::Io(format!("create audit dir: {e}")))?;

        let active_path = config.audit_dir.join(ACTIVE_AUDIT_FILENAME);
        let recovery = recover_active_tail(&active_path)?;

        let mut active_bytes = recovery.valid_bytes;
        let mut next_seq = recovery.last_seq.saturating_add(1).max(1);
        let mut total_written = 0u64;

        let mut writer = open_append_writer(&active_path)?;
        if recovery.truncated_bytes > 0 {
            let mut rec = AuditRecord::new(
                config.host_app_id.clone(),
                AuditEventKind::RecoveryTruncated,
            );
            rec.seq = next_seq;
            rec.reason = Some(format!(
                "Truncated {} torn/corrupted trailing byte(s) during audit startup recovery",
                recovery.truncated_bytes
            ));
            rec.outcome_code = Some("audit_torn_write_recovered".to_owned());
            rec.metadata.insert(
                "truncated_bytes".to_owned(),
                recovery.truncated_bytes.to_string(),
            );
            let (line, _) = AuditLineEnvelope::encode(rec)?;
            writer
                .write_all(line.as_bytes())
                .and_then(|()| writer.flush())
                .map_err(|e| AuditError::Io(format!("write recovery marker: {e}")))?;
            active_bytes = active_bytes.saturating_add(line.len() as u64);
            next_seq = next_seq.saturating_add(1);
            total_written = total_written.saturating_add(1);
        }

        let counters = Arc::new(SharedCounters {
            dropped_events_count: AtomicU64::new(0),
            total_records_written: AtomicU64::new(total_written),
            active_file_bytes: AtomicU64::new(active_bytes),
            recovered_torn_bytes: AtomicU64::new(recovery.truncated_bytes),
            next_seq: AtomicU64::new(next_seq),
        });

        let cap = config.channel_capacity.max(1);
        let (tx, rx) = std::sync::mpsc::sync_channel::<WriterCmd>(cap);

        let thread_cfg = config.clone();
        let thread_counters = Arc::clone(&counters);
        let handle = thread::Builder::new()
            .name("edda-audit-writer".to_owned())
            .spawn(move || {
                writer_loop(
                    thread_cfg,
                    active_path,
                    writer,
                    active_bytes,
                    next_seq,
                    thread_counters,
                    rx,
                );
            })
            .map_err(|e| AuditError::Io(format!("spawn audit writer thread: {e}")))?;

        Ok(Self {
            config,
            counters,
            sender: Mutex::new(Some(tx)),
            writer_thread: Mutex::new(Some(handle)),
        })
    }

    pub fn active_file_path(&self) -> PathBuf {
        self.config.audit_dir.join(ACTIVE_AUDIT_FILENAME)
    }

    pub fn dropped_events_count(&self) -> u64 {
        self.counters.dropped_events_count.load(Ordering::Acquire)
    }

    pub fn stats(&self) -> AuditStats {
        let rotated_files_count = list_rotated_files(&self.config.audit_dir)
            .map(|v| v.len())
            .unwrap_or(0);
        AuditStats {
            active_file_bytes: self.counters.active_file_bytes.load(Ordering::Acquire),
            rotated_files_count,
            total_records_written: self.counters.total_records_written.load(Ordering::Acquire),
            dropped_events_count: self.dropped_events_count(),
            recovered_torn_bytes: self.counters.recovered_torn_bytes.load(Ordering::Acquire),
            next_seq: self.counters.next_seq.load(Ordering::Acquire),
        }
    }

    /// Enqueues an audit record without ever blocking the caller (UI, input, or PTY thread).
    ///
    /// Returns `true` if queued, or `false` if the bounded channel is full (incrementing
    /// `dropped_events_count`) or the writer has already shut down.
    pub fn record(&self, record: AuditRecord) -> bool {
        let guard = self
            .sender
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(tx) = guard.as_ref() else {
            self.counters
                .dropped_events_count
                .fetch_add(1, Ordering::AcqRel);
            return false;
        };
        match tx.try_send(WriterCmd::Record(Box::new(record))) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                self.counters
                    .dropped_events_count
                    .fetch_add(1, Ordering::AcqRel);
                false
            }
        }
    }

    /// Waits until all records currently queued in the bounded channel have been written
    /// and flushed to disk.
    pub fn flush(&self) -> Result<(), AuditError> {
        self.flush_timeout(Duration::from_secs(5))
    }

    pub fn flush_timeout(&self, timeout: Duration) -> Result<(), AuditError> {
        let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel(1);
        {
            let guard = self
                .sender
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let tx = guard.as_ref().ok_or(AuditError::ChannelClosed)?;
            tx.send(WriterCmd::Flush(reply_tx))
                .map_err(|_| AuditError::ChannelClosed)?;
        }
        reply_rx
            .recv_timeout(timeout)
            .map_err(|_| AuditError::Timeout)
    }

    /// Queries persisted audit records across rotated and active files matching `filter`.
    pub fn query(&self, filter: &AuditFilter) -> Result<AuditQueryResult, AuditError> {
        let _ = self.flush();

        let mut files = list_rotated_files(&self.config.audit_dir)?;
        let active = self.active_file_path();
        if active.is_file() {
            files.push(active);
        }

        let mut matched = Vec::new();
        let mut corrupted_lines_skipped = 0u64;

        for path in files {
            let Ok(file) = File::open(&path) else {
                continue;
            };
            let mut reader = BufReader::new(file);
            let mut line = String::new();
            loop {
                line.clear();
                let n = read_bounded_line(&mut reader, &mut line, MAX_LINE_BYTES)
                    .map_err(|e| AuditError::Io(format!("read {}: {e}", path.display())))?;
                if n == 0 {
                    break;
                }
                if line.trim().is_empty() {
                    continue;
                }
                match AuditLineEnvelope::decode_and_verify(&line) {
                    Some(env) => {
                        let rec = env.record.redacted();
                        if filter.matches(&rec) {
                            matched.push(rec);
                        }
                    }
                    None => {
                        corrupted_lines_skipped = corrupted_lines_skipped.saturating_add(1);
                    }
                }
            }
        }

        let total_matched = matched.len();
        if filter.newest_first {
            matched.reverse();
        }
        if let Some(limit) = filter.limit {
            matched.truncate(limit);
        }

        Ok(AuditQueryResult {
            records: matched,
            total_matched,
            dropped_events_count: self.dropped_events_count(),
            corrupted_lines_skipped,
        })
    }

    /// Exports matching records as Secret-Shield-redacted NDJSON.
    pub fn export_redacted_ndjson(&self, filter: &AuditFilter) -> Result<String, AuditError> {
        let result = self.query(filter)?;
        let mut out = String::new();
        for rec in result.records {
            let redacted = rec.redacted();
            let line = serde_json::to_string(&redacted)
                .map_err(|e| AuditError::Serialization(format!("export record: {e}")))?;
            out.push_str(&line);
            out.push('\n');
        }
        Ok(out)
    }

    /// Atomically exports matching redacted records to `dest` (`0600` on Unix).
    /// Returns the number of exported records.
    pub fn export_redacted_to_path(
        &self,
        filter: &AuditFilter,
        dest: &Path,
    ) -> Result<usize, AuditError> {
        let result = self.query(filter)?;
        let count = result.records.len();
        let mut out = String::new();
        for rec in result.records {
            let line = serde_json::to_string(&rec.redacted())
                .map_err(|e| AuditError::Serialization(format!("export record: {e}")))?;
            out.push_str(&line);
            out.push('\n');
        }
        atomic_write_private(dest, out.as_bytes())?;
        Ok(count)
    }

    /// Clears all active and rotated audit log files safely through the writer thread.
    /// Returns the number of bytes removed.
    pub fn clear(&self) -> Result<u64, AuditError> {
        let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel(1);
        {
            let guard = self
                .sender
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let tx = guard.as_ref().ok_or(AuditError::ChannelClosed)?;
            tx.send(WriterCmd::Clear(reply_tx))
                .map_err(|_| AuditError::ChannelClosed)?;
        }
        reply_rx
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| AuditError::Timeout)?
    }

    /// Prunes records older than `cutoff_ms` across rotated and active files.
    /// Returns the count of removed records.
    pub fn prune_before(&self, cutoff_ms: u64) -> Result<usize, AuditError> {
        let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel(1);
        {
            let guard = self
                .sender
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let tx = guard.as_ref().ok_or(AuditError::ChannelClosed)?;
            tx.send(WriterCmd::PruneBefore {
                cutoff_ms,
                reply: reply_tx,
            })
            .map_err(|_| AuditError::ChannelClosed)?;
        }
        reply_rx
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| AuditError::Timeout)?
    }

    /// Gracefully flushes and stops the background writer thread by closing the channel.
    pub fn shutdown(&self) {
        let tx_opt = {
            let mut guard = self
                .sender
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.take()
        };
        drop(tx_opt);
        let handle_opt = {
            let mut guard = self
                .writer_thread
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.take()
        };
        if let Some(handle) = handle_opt {
            let _ = handle.join();
        }
    }
}

impl Drop for AuditWriter {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct TailRecoveryResult {
    valid_bytes: u64,
    truncated_bytes: u64,
    last_seq: u64,
}

fn recover_active_tail(path: &Path) -> Result<TailRecoveryResult, AuditError> {
    if !path.exists() {
        return Ok(TailRecoveryResult {
            valid_bytes: 0,
            truncated_bytes: 0,
            last_seq: 0,
        });
    }

    let file_len = std::fs::metadata(path)
        .map_err(|e| AuditError::Io(format!("stat {}: {e}", path.display())))?
        .len();
    if file_len == 0 {
        return Ok(TailRecoveryResult {
            valid_bytes: 0,
            truncated_bytes: 0,
            last_seq: 0,
        });
    }

    let mut valid_end: u64 = 0;
    let mut last_seq: u64 = 0;
    {
        let file = File::open(path)
            .map_err(|e| AuditError::Io(format!("open {}: {e}", path.display())))?;
        let mut reader = BufReader::new(file);
        let mut offset: u64 = 0;
        let mut buf = Vec::new();
        loop {
            buf.clear();
            let n = reader
                .read_until(b'\n', &mut buf)
                .map_err(|e| AuditError::Io(format!("scan {}: {e}", path.display())))?;
            if n == 0 {
                break;
            }
            let ends_with_newline = buf.last() == Some(&b'\n');
            if !ends_with_newline {
                // Incomplete trailing line from crash; stop here and truncate tail.
                break;
            }
            let Ok(line_str) = std::str::from_utf8(&buf) else {
                // Invalid UTF-8 at tail or line: if at tail, truncate from valid_end.
                break;
            };
            if line_str.trim().is_empty() {
                offset = offset.saturating_add(n as u64);
                valid_end = offset;
                continue;
            }
            if let Some(env) = AuditLineEnvelope::decode_and_verify(line_str) {
                offset = offset.saturating_add(n as u64);
                valid_end = offset;
                last_seq = env.seq;
            } else {
                // Check whether any valid lines follow; if none, this is a torn tail.
                let mut rest_has_valid = false;
                let mut peek = Vec::new();
                while let Ok(m) = reader.read_until(b'\n', &mut peek) {
                    if m == 0 {
                        break;
                    }
                    if peek.last() == Some(&b'\n')
                        && let Ok(s) = std::str::from_utf8(&peek)
                        && let Some(env) = AuditLineEnvelope::decode_and_verify(s)
                    {
                        rest_has_valid = true;
                        last_seq = env.seq;
                    }
                    offset = offset.saturating_add(m as u64);
                    peek.clear();
                }
                if rest_has_valid {
                    // Corrupted line in the middle: keep whole file through last valid newline,
                    // skipping only corrupted lines during query.
                    valid_end = file_len;
                }
                break;
            }
        }
    }

    let truncated_bytes = file_len.saturating_sub(valid_end);
    if truncated_bytes > 0 {
        let f = OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|e| AuditError::Io(format!("open truncate {}: {e}", path.display())))?;
        f.set_len(valid_end)
            .and_then(|()| f.sync_all())
            .map_err(|e| AuditError::Io(format!("truncate {}: {e}", path.display())))?;
    }

    Ok(TailRecoveryResult {
        valid_bytes: valid_end,
        truncated_bytes,
        last_seq,
    })
}

fn writer_loop(
    config: AuditConfig,
    active_path: PathBuf,
    initial_writer: BufWriter<File>,
    mut active_bytes: u64,
    mut next_seq: u64,
    counters: Arc<SharedCounters>,
    rx: std::sync::mpsc::Receiver<WriterCmd>,
) {
    let mut writer: Option<BufWriter<File>> = Some(initial_writer);
    while let Ok(cmd) = rx.recv() {
        match cmd {
            WriterCmd::Record(mut rec) => {
                if rec.timestamp_ms == 0 {
                    rec.timestamp_ms = unix_now_ms();
                }
                let mut rec = if config.redact_on_ingest {
                    rec.redacted()
                } else {
                    *rec
                };
                rec.seq = next_seq;
                let Ok((line, _)) = AuditLineEnvelope::encode(rec) else {
                    continue;
                };
                let line_len = line.len() as u64;
                if config.max_file_bytes > 0
                    && active_bytes > 0
                    && active_bytes.saturating_add(line_len) > config.max_file_bytes
                {
                    if let Some(mut w) = writer.take() {
                        let _ = w.flush();
                    }
                    let _ = rotate_active_file(&config, &active_path, next_seq);
                    match open_append_writer(&active_path) {
                        Ok(w) => {
                            writer = Some(w);
                            active_bytes = 0;
                        }
                        Err(_) => {
                            counters.dropped_events_count.fetch_add(1, Ordering::AcqRel);
                            continue;
                        }
                    }
                }
                if writer.is_none()
                    && let Ok(w) = open_append_writer(&active_path)
                {
                    writer = Some(w);
                    active_bytes = std::fs::metadata(&active_path).map_or(0, |m| m.len());
                }
                if let Some(w) = writer.as_mut()
                    && w.write_all(line.as_bytes()).is_ok()
                {
                    let _ = w.flush();
                    active_bytes = active_bytes.saturating_add(line_len);
                    next_seq = next_seq.saturating_add(1);
                    counters
                        .active_file_bytes
                        .store(active_bytes, Ordering::Release);
                    counters.next_seq.store(next_seq, Ordering::Release);
                    counters
                        .total_records_written
                        .fetch_add(1, Ordering::AcqRel);
                } else {
                    counters.dropped_events_count.fetch_add(1, Ordering::AcqRel);
                }
            }
            WriterCmd::Flush(reply) => {
                if let Some(w) = writer.as_mut() {
                    let _ = w.flush();
                }
                let _ = reply.send(());
            }
            WriterCmd::Clear(reply) => {
                if let Some(mut w) = writer.take() {
                    let _ = w.flush();
                }
                let res = perform_clear(&config.audit_dir, &active_path);
                match open_append_writer(&active_path) {
                    Ok(w) => writer = Some(w),
                    Err(e) => {
                        let _ = reply.send(Err(e));
                        break;
                    }
                }
                active_bytes = 0;
                counters.active_file_bytes.store(0, Ordering::Release);
                let _ = reply.send(res);
            }
            WriterCmd::PruneBefore { cutoff_ms, reply } => {
                if let Some(mut w) = writer.take() {
                    let _ = w.flush();
                }
                let res = perform_prune_before(&config.audit_dir, &active_path, cutoff_ms);
                active_bytes = std::fs::metadata(&active_path).map_or(0, |m| m.len());
                counters
                    .active_file_bytes
                    .store(active_bytes, Ordering::Release);
                match open_append_writer(&active_path) {
                    Ok(w) => writer = Some(w),
                    Err(e) => {
                        let _ = reply.send(Err(e));
                        break;
                    }
                }
                let _ = reply.send(res);
            }
        }
    }
    if let Some(mut w) = writer.take() {
        let _ = w.flush();
    }
}

fn rotate_active_file(
    config: &AuditConfig,
    active_path: &Path,
    seq: u64,
) -> Result<(), AuditError> {
    if active_path.exists() {
        let rotated_name = format!("audit.{:013}-{:010}.ndjson", unix_now_ms(), seq);
        let rotated_path = config.audit_dir.join(rotated_name);
        std::fs::rename(active_path, &rotated_path)
            .map_err(|e| AuditError::Io(format!("rotate audit file: {e}")))?;
    }
    enforce_retention(config)?;
    Ok(())
}

fn enforce_retention(config: &AuditConfig) -> Result<(), AuditError> {
    let mut rotated = list_rotated_files(&config.audit_dir)?;
    if config.max_age_secs > 0 {
        let now = SystemTime::now();
        let max_age = Duration::from_secs(config.max_age_secs);
        rotated.retain(|path| {
            let expired = std::fs::metadata(path)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|mtime| now.duration_since(mtime).ok())
                .is_some_and(|age| age > max_age);
            if expired {
                let _ = std::fs::remove_file(path);
                false
            } else {
                true
            }
        });
    }
    while rotated.len() > config.max_rotated_files {
        let oldest = rotated.remove(0);
        let _ = std::fs::remove_file(&oldest);
    }
    Ok(())
}

fn perform_clear(audit_dir: &Path, active_path: &Path) -> Result<u64, AuditError> {
    let mut removed_bytes = 0u64;
    for rotated in list_rotated_files(audit_dir)? {
        if let Ok(meta) = std::fs::metadata(&rotated) {
            removed_bytes = removed_bytes.saturating_add(meta.len());
        }
        std::fs::remove_file(&rotated)
            .map_err(|e| AuditError::Io(format!("remove {}: {e}", rotated.display())))?;
    }
    if active_path.exists() {
        if let Ok(meta) = std::fs::metadata(active_path) {
            removed_bytes = removed_bytes.saturating_add(meta.len());
        }
        let f = OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(active_path)
            .map_err(|e| AuditError::Io(format!("truncate {}: {e}", active_path.display())))?;
        f.sync_all()
            .map_err(|e| AuditError::Io(format!("sync {}: {e}", active_path.display())))?;
    }
    Ok(removed_bytes)
}

fn perform_prune_before(
    audit_dir: &Path,
    active_path: &Path,
    cutoff_ms: u64,
) -> Result<usize, AuditError> {
    let mut pruned = 0usize;
    let mut files = list_rotated_files(audit_dir)?;
    for path in files.drain(..) {
        let (kept_lines, removed) = filter_file_lines_after(&path, cutoff_ms)?;
        pruned = pruned.saturating_add(removed);
        if kept_lines.is_empty() {
            let _ = std::fs::remove_file(&path);
        } else if removed > 0 {
            let content = kept_lines.concat();
            atomic_write_private(&path, content.as_bytes())?;
        }
    }
    if active_path.exists() {
        let (kept_lines, removed) = filter_file_lines_after(active_path, cutoff_ms)?;
        pruned = pruned.saturating_add(removed);
        if removed > 0 {
            let content = kept_lines.concat();
            atomic_write_private(active_path, content.as_bytes())?;
        }
    }
    Ok(pruned)
}

fn filter_file_lines_after(
    path: &Path,
    cutoff_ms: u64,
) -> Result<(Vec<String>, usize), AuditError> {
    let file =
        File::open(path).map_err(|e| AuditError::Io(format!("open {}: {e}", path.display())))?;
    let mut reader = BufReader::new(file);
    let mut kept = Vec::new();
    let mut removed = 0usize;
    let mut line = String::new();
    loop {
        line.clear();
        let n = read_bounded_line(&mut reader, &mut line, MAX_LINE_BYTES)
            .map_err(|e| AuditError::Io(format!("read {}: {e}", path.display())))?;
        if n == 0 {
            break;
        }
        if line.trim().is_empty() {
            continue;
        }
        match AuditLineEnvelope::decode_and_verify(&line) {
            Some(env) if env.record.timestamp_ms < cutoff_ms => {
                removed = removed.saturating_add(1);
            }
            Some(_) => {
                if !line.ends_with('\n') {
                    line.push('\n');
                }
                kept.push(line.clone());
            }
            None => {
                removed = removed.saturating_add(1);
            }
        }
    }
    Ok((kept, removed))
}

fn list_rotated_files(audit_dir: &Path) -> Result<Vec<PathBuf>, AuditError> {
    if !audit_dir.exists() {
        return Ok(Vec::new());
    }
    let entries = std::fs::read_dir(audit_dir)
        .map_err(|e| AuditError::Io(format!("read dir {}: {e}", audit_dir.display())))?;
    let mut files = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if name.starts_with("audit.") && name.ends_with(".ndjson") && name != ACTIVE_AUDIT_FILENAME
        {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

fn open_append_writer(path: &Path) -> Result<BufWriter<File>, AuditError> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| AuditError::Io(format!("open {}: {e}", path.display())))?;
    let _ = file.seek(SeekFrom::End(0));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(BufWriter::new(file))
}

fn ensure_dir_private(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(path)
    }
}

fn atomic_write_private(path: &Path, bytes: &[u8]) -> Result<(), AuditError> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
    let parent = path
        .parent()
        .ok_or_else(|| AuditError::Io(format!("path {} has no parent", path.display())))?;
    ensure_dir_private(parent)
        .map_err(|e| AuditError::Io(format!("create {}: {e}", parent.display())))?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("audit.tmp");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| AuditError::Io(format!("open temp {}: {e}", tmp_path.display())))?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(AuditError::Io(format!(
            "write temp {}: {err}",
            tmp_path.display()
        )));
    }
    drop(file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
    }
    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(AuditError::Io(format!(
            "rename to {}: {err}",
            path.display()
        )));
    }
    Ok(())
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut String,
    max_bytes: usize,
) -> std::io::Result<usize> {
    let mut buf = Vec::new();
    let mut total = 0usize;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            break;
        }
        if let Some(nl) = available.iter().position(|&b| b == b'\n') {
            let take = nl + 1;
            if total + take <= max_bytes {
                buf.extend_from_slice(&available[..take]);
            }
            reader.consume(take);
            total += take;
            break;
        }
        let len = available.len();
        if total + len <= max_bytes {
            buf.extend_from_slice(available);
        }
        reader.consume(len);
        total += len;
        if total > max_bytes {
            // Drain until newline or EOF so subsequent lines stay aligned.
            while let Ok(more) = reader.fill_buf() {
                if more.is_empty() {
                    break;
                }
                if let Some(nl) = more.iter().position(|&b| b == b'\n') {
                    reader.consume(nl + 1);
                    break;
                }
                let mlen = more.len();
                reader.consume(mlen);
            }
            out.clear();
            return Ok(total);
        }
    }
    if total == 0 {
        return Ok(0);
    }
    match String::from_utf8(buf) {
        Ok(s) => *out = s,
        Err(_) => out.clear(),
    }
    Ok(total)
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh_temp_dir(label: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "edda-audit-test-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn disabled_audit_never_opens_a_file_and_reload_updates_shared_producers() {
        let dir = fresh_temp_dir("disabled");
        let mut cfg = AuditConfig::new(dir.join("audit"), "edda");
        cfg.enabled = false;
        let log = Arc::new(AuditLog::open(cfg.clone()).unwrap());
        let producer = Arc::clone(&log);
        let write = || producer.record(AuditRecord::new("edda", AuditEventKind::ProcessRegistered));
        assert!(!write());
        assert!(!cfg.audit_dir.exists());
        cfg.enabled = true;
        log.reconfigure(cfg.clone()).unwrap();
        assert!(write());
        cfg.enabled = false;
        log.reconfigure(cfg).unwrap();
        assert!(!write());
        assert_eq!(
            std::fs::read_to_string(log.active_file_path())
                .unwrap()
                .lines()
                .count(),
            1
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn async_audit_redacts_secrets_and_queries_by_filter() {
        let dir = fresh_temp_dir("redact-query");
        let cfg = AuditConfig::new(dir.clone(), "edda");
        let log = AuditLog::open(cfg).unwrap();

        let mut rec1 = AuditRecord::new("edda", AuditEventKind::ExecutionEvaluated);
        rec1.session_id = Some(ExecutionSessionId::new("ses-1"));
        rec1.scope = Some(ScopeRef::workspace("prod"));
        rec1.actor_id = Some(ActorId::new("agent:codex"));
        rec1.actor_kind = Some(ExecutionActorKind::AgentAdapter);
        rec1.hook = Some(ExecutionHookKind::BeforeToolCall);
        rec1.action = Some(ExecutionAction::ToolCall);
        rec1.decision = Some(ExecutionDecision::Confirm);
        rec1.coverage = Some(ExecutionCoverage::Cooperative);
        rec1.target_summary = Some("OPENAI_API_KEY=sk-proj-1234567890abcdefghijklmnop".to_owned());
        rec1.reason = Some("Token ghp_abcdefghijklmnopqrstuvwxyz123456 detected".to_owned());
        rec1.metadata
            .insert("raw_password".to_owned(), "hunter2".to_owned());
        rec1.metadata
            .insert("secret_ref".to_owned(), "sec:prod-db".to_owned());
        assert!(log.record(rec1));

        let mut rec2 = AuditRecord::new("edda", AuditEventKind::CoverageDegraded);
        rec2.session_id = Some(ExecutionSessionId::new("ses-2"));
        rec2.decision = Some(ExecutionDecision::Deny);
        rec2.coverage = Some(ExecutionCoverage::Degraded);
        rec2.reason = Some("Process escaped group".to_owned());
        assert!(log.record(rec2));

        log.flush().unwrap();

        // Raw file on disk must never contain secrets.
        let disk = std::fs::read_to_string(log.active_file_path()).unwrap();
        assert!(!disk.contains("sk-proj-1234567890"));
        assert!(!disk.contains("ghp_abcdef"));
        assert!(!disk.contains("hunter2"));
        assert!(disk.contains("sec:prod-db"));

        let res = log
            .query(&AuditFilter {
                decision: Some(ExecutionDecision::Confirm),
                text_query: Some("codex".to_owned()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(res.total_matched, 1);
        assert_eq!(res.records[0].seq, 1);
        assert_eq!(
            res.records[0]
                .metadata
                .get("raw_password")
                .map(String::as_str),
            Some("[REDACTED]")
        );

        let exported = log.export_redacted_ndjson(&AuditFilter::default()).unwrap();
        assert!(!exported.contains("sk-proj-1234567890"));
        assert!(!exported.contains("hunter2"));
        assert_eq!(exported.lines().count(), 2);

        let export_path = dir.join("export.ndjson");
        let count = log
            .export_redacted_to_path(&AuditFilter::default(), &export_path)
            .unwrap();
        assert_eq!(count, 2);
        assert!(export_path.is_file());

        drop(log);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn startup_torn_write_recovery_truncates_partial_tail_and_preserves_prior_records() {
        let dir = fresh_temp_dir("torn-tail");
        let cfg = AuditConfig::new(dir.clone(), "headless-workspace-host");
        {
            let log = AuditLog::open(cfg.clone()).unwrap();
            for i in 0..3 {
                let mut rec = AuditRecord::new(
                    "headless-workspace-host",
                    AuditEventKind::ExecutionEvaluated,
                );
                rec.reason = Some(format!("valid record {i}"));
                assert!(log.record(rec));
            }
            log.flush().unwrap();
        }

        // Simulate abrupt crash mid-write leaving a torn partial JSON line + CRC mismatch.
        let active_path = dir.join(ACTIVE_AUDIT_FILENAME);
        let mut f = OpenOptions::new().append(true).open(&active_path).unwrap();
        f.write_all(br#"{"seq":4,"crc32":12345,"record":{"host_app_id":"head"#)
            .unwrap();
        f.sync_all().unwrap();
        drop(f);

        let reopened = AuditLog::open(cfg).unwrap();
        let stats = reopened.stats();
        assert!(stats.recovered_torn_bytes > 0);

        let res = reopened.query(&AuditFilter::default()).unwrap();
        assert_eq!(res.records.len(), 4);
        assert_eq!(res.records[0].seq, 1);
        assert_eq!(res.records[2].seq, 3);
        assert_eq!(res.records[3].seq, 4);
        assert_eq!(res.records[3].event_kind, AuditEventKind::RecoveryTruncated);
        assert_eq!(res.corrupted_lines_skipped, 0);

        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotation_retention_clear_and_prune_work_cleanly() {
        let dir = fresh_temp_dir("rotate-retain");
        let mut cfg = AuditConfig::new(dir.clone(), "edda");
        cfg.max_file_bytes = 350;
        cfg.max_rotated_files = 2;
        let log = AuditLog::open(cfg).unwrap();

        for i in 0..15u64 {
            let mut rec = AuditRecord::new("edda", AuditEventKind::ExecutionEvaluated);
            rec.timestamp_ms = 1_000 + i * 100;
            rec.reason = Some(format!("event number {i} with padding payload"));
            assert!(log.record(rec));
        }
        log.flush().unwrap();

        let stats = log.stats();
        assert!(
            stats.rotated_files_count <= 2,
            "rotated files exceeded retention: {}",
            stats.rotated_files_count
        );
        assert!(stats.rotated_files_count >= 1);

        let all_before_prune = log.query(&AuditFilter::default()).unwrap();
        let min_ts = all_before_prune
            .records
            .iter()
            .map(|r| r.timestamp_ms)
            .min()
            .unwrap();
        let max_ts = all_before_prune
            .records
            .iter()
            .map(|r| r.timestamp_ms)
            .max()
            .unwrap();
        assert!(max_ts > min_ts);

        let cutoff = min_ts + 100;
        let pruned = log.prune_before(cutoff).unwrap();
        assert!(pruned > 0);
        let remaining = log.query(&AuditFilter::default()).unwrap();
        assert!(remaining.records.iter().all(|r| r.timestamp_ms >= cutoff));

        let cleared_bytes = log.clear().unwrap();
        assert!(cleared_bytes > 0);
        let after_clear = log.query(&AuditFilter::default()).unwrap();
        assert!(after_clear.records.is_empty());
        assert_eq!(log.stats().rotated_files_count, 0);

        drop(log);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bounded_channel_drops_non_blockingly_and_surfaces_dropped_count() {
        let dir = fresh_temp_dir("saturation");
        let mut cfg = AuditConfig::new(dir.clone(), "edda");
        cfg.channel_capacity = 2;

        // Test non-blocking drop semantics directly via full sync_channel.
        let (tx, _rx) = std::sync::mpsc::sync_channel::<WriterCmd>(2);
        let log = AuditWriter {
            config: cfg,
            counters: Arc::new(SharedCounters {
                dropped_events_count: AtomicU64::new(0),
                total_records_written: AtomicU64::new(0),
                active_file_bytes: AtomicU64::new(0),
                recovered_torn_bytes: AtomicU64::new(0),
                next_seq: AtomicU64::new(1),
            }),
            sender: Mutex::new(Some(tx)),
            writer_thread: Mutex::new(None),
        };

        assert!(log.record(AuditRecord::new("edda", AuditEventKind::ExecutionEvaluated)));
        assert!(log.record(AuditRecord::new("edda", AuditEventKind::ExecutionEvaluated)));
        // Third record must NOT block and must increment dropped_events_count.
        assert!(!log.record(AuditRecord::new("edda", AuditEventKind::ExecutionEvaluated)));
        assert!(!log.record(AuditRecord::new("edda", AuditEventKind::ExecutionEvaluated)));
        assert_eq!(log.dropped_events_count(), 2);
        assert_eq!(log.stats().dropped_events_count, 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_isolation_keeps_different_host_audit_dirs_separate() {
        let dir = fresh_temp_dir("host-isolation");
        let edda_log = AuditLog::open(AuditConfig::new(dir.join("edda"), "edda")).unwrap();
        let cynamon_log = AuditLog::open(AuditConfig::new(dir.join("cynamon"), "cynamon")).unwrap();

        edda_log.record(AuditRecord::new("edda", AuditEventKind::PolicyChanged));
        cynamon_log.record(AuditRecord::new("cynamon", AuditEventKind::SandboxApplied));
        edda_log.flush().unwrap();
        cynamon_log.flush().unwrap();

        let edda_res = edda_log.query(&AuditFilter::default()).unwrap();
        let cynamon_res = cynamon_log.query(&AuditFilter::default()).unwrap();
        assert_eq!(edda_res.records.len(), 1);
        assert_eq!(edda_res.records[0].host_app_id.as_str(), "edda");
        assert_eq!(cynamon_res.records.len(), 1);
        assert_eq!(cynamon_res.records[0].host_app_id.as_str(), "cynamon");

        drop(edda_log);
        drop(cynamon_log);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn skips_corrupted_middle_line_and_redacts_on_export_even_when_ingest_redaction_disabled() {
        let dir = fresh_temp_dir("corrupt-mid-export");
        let mut cfg = AuditConfig::new(dir.clone(), "edda");
        cfg.redact_on_ingest = false;
        let log = AuditLog::open(cfg.clone()).unwrap();

        let mut r1 = AuditRecord::new("edda", AuditEventKind::SecretLeaseIssued);
        r1.scope = Some(ScopeRef::workspace("alpha"));
        r1.actor_kind = Some(ExecutionActorKind::Plugin);
        r1.action = Some(ExecutionAction::SecretAccess);
        r1.coverage = Some(ExecutionCoverage::Enforced);
        r1.reason = Some("Authorization: Bearer super_secret_token_1234567890".to_owned());
        assert!(log.record(r1));
        assert!(log.record(AuditRecord::new("edda", AuditEventKind::ConfigReloaded)));
        let mut r3 = AuditRecord::new("edda", AuditEventKind::PolicyChanged);
        r3.scope = Some(ScopeRef::workspace("beta"));
        assert!(log.record(r3));
        log.flush().unwrap();
        let active_path = log.active_file_path();
        drop(log);

        // Corrupt line 2 (the middle line) while leaving line 1 and line 3 intact.
        let content = std::fs::read_to_string(&active_path).unwrap();
        let mut lines: Vec<String> = content.lines().map(str::to_owned).collect();
        assert_eq!(lines.len(), 3);
        lines[1] = lines[1].replace("\"config_reloaded\"", "\"tampered_event\"");
        std::fs::write(&active_path, format!("{}\n", lines.join("\n"))).unwrap();

        let reopened = AuditLog::open(cfg).unwrap();
        let res = reopened
            .query(&AuditFilter {
                newest_first: true,
                limit: Some(2),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(res.records.len(), 2);
        assert_eq!(res.corrupted_lines_skipped, 1);

        let exported = reopened
            .export_redacted_ndjson(&AuditFilter {
                scope: Some(ScopeRef::workspace("alpha")),
                actor_kind: Some(ExecutionActorKind::Plugin),
                action: Some(ExecutionAction::SecretAccess),
                coverage: Some(ExecutionCoverage::Enforced),
                ..Default::default()
            })
            .unwrap();
        assert!(exported.contains("[REDACTED_TOKEN]"));
        assert!(!exported.contains("super_secret_token_1234567890"));

        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
