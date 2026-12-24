use super::*;

pub(super) fn recover_active_tail(path: &Path) -> Result<TailRecoveryResult, AuditError> {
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

pub(super) fn writer_loop(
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

pub(super) fn list_rotated_files(audit_dir: &Path) -> Result<Vec<PathBuf>, AuditError> {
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

pub(super) fn open_append_writer(path: &Path) -> Result<BufWriter<File>, AuditError> {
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

pub(super) fn ensure_dir_private(path: &Path) -> std::io::Result<()> {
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

pub(super) fn atomic_write_private(path: &Path, bytes: &[u8]) -> Result<(), AuditError> {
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

pub(super) fn read_bounded_line<R: BufRead>(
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
