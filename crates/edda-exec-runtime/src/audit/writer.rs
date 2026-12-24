use super::*;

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
