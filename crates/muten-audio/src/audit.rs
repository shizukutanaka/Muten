//! Tamper-evident audit log: append-only JSON Lines with a SHA-256
//! hash chain, in the same spirit as muten-overlay's audit chain.
//!
//! Each line is `{"ts":…,"kind":…,"detail":{…},"prev":…,"hash":…}`
//! where `hash = SHA256(prev ‖ "\n" ‖ canonical_json({ts,kind,detail}))`
//! and the first line's `prev` is the literal `"GENESIS"`.
//!
//! Honest wording: this makes the log tamper-**evident**, not
//! tamper-**proof**. A local administrator can delete the whole file;
//! what they cannot do is quietly edit or remove an entry in the
//! middle without breaking every subsequent hash — *provided* someone
//! compares against a copy or a recorded head hash kept elsewhere
//! (e.g. forwarded to a file share by a scheduled task). [`verify_chain`]
//! performs that check.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Event kinds written to the audit log. The PIN itself, and any
/// candidate PIN, are **never** logged — a denied attempt records only
/// that it happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    AgentStarted,
    AgentStopped,
    PolicyLoaded,
    PolicyError,
    /// A centrally distributed policy was validated and applied; the
    /// detail records the source and the SHA-256 of the applied
    /// bytes, so which policy a machine took is traceable after the
    /// fact.
    PolicyUpdated,
    /// A policy refresh could not fetch its source at all (share or
    /// server unreachable, helper failed). The current policy stays
    /// in force — a distribution outage never lifts enforcement.
    PolicyFetchFailed,
    /// The agent muted the endpoint (startup, volume raised, grant
    /// expired, schedule started — the reason is in the detail).
    Muted,
    /// The endpoint was found unmuted without a grant (recorded just
    /// before the re-mute, so a raise is never silently swallowed).
    VolumeRaisedDetected,
    /// Sound was restored because a grant is active.
    UnmutedForGrant,
    UnmuteGranted,
    UnmuteDenied,
    GrantExpired,
    HelperError,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    pub ts_unix: i64,
    pub kind: EventKind,
    #[serde(default)]
    pub detail: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ChainedLine {
    ts_unix: i64,
    kind: EventKind,
    detail: serde_json::Value,
    prev: String,
    hash: String,
}

pub(crate) fn line_hash(
    prev: &str,
    ts_unix: i64,
    kind: EventKind,
    detail: &serde_json::Value,
) -> String {
    // Canonical form: serde_json serializes struct fields in declaration
    // order and map keys in insertion order; `detail` values built by
    // this crate use `serde_json::json!`, whose object is a BTreeMap
    // (sorted keys) unless the preserve_order feature is on — it is not.
    let canonical = serde_json::json!({
        "ts_unix": ts_unix,
        "kind": kind,
        "detail": detail,
    });
    let mut h = Sha256::new();
    h.update(prev.as_bytes());
    h.update(b"\n");
    h.update(canonical.to_string().as_bytes());
    hex::encode(h.finalize())
}

#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("audit chain broken at line {line}: {reason}")]
    Broken { line: usize, reason: String },
}

/// Append-only writer. Opening a log that already exists continues the
/// chain from its last line; a corrupt existing tail is an error, not
/// something to paper over.
///
/// The log has more than one writer by design: the long-running agent
/// holds an `AuditLog` for its lifetime while short-lived CLI processes
/// (unmute, fetch-policy) open the same path and append their own
/// events. Writers coordinate through a lock file, `<log>.lock`,
/// created atomically with `create_new`: `open` and every `append`
/// hold it while they scan/recover or sync/write, and `append`
/// re-syncs with the file under the lock, so an event always chains
/// onto the file's true current head — never onto a head cached at
/// open that another writer has since advanced (which used to fork
/// the chain and make every later `open` fail). A real advisory lock
/// (`flock`) is not available at this crate's MSRV without new
/// dependencies or unsafe code, so — as with muten-overlay's daemon
/// lock — the lock file does not clear itself if a holder is killed
/// mid-operation; the error then names the file and the remedy rather
/// than silently corrupting the chain.
pub struct AuditLog {
    path: PathBuf,
    head: String,
    /// File length as of the last scan or append by this handle; a
    /// different length at append time means another writer has been
    /// here and the chain must be re-synced before extending it.
    len: u64,
}

/// Largest single JSONL audit record the chain scanner will buffer: 64 MiB.
/// This matches the overlay audit-log resource bound. Audit records are
/// normally hundreds of bytes; the cap prevents one newline-free or hostile
/// line from scaling scanner memory without limit while still leaving ample
/// room for verbose helper-error details.
pub const MAX_AUDIT_LINE_BYTES: u64 = 64 * 1024 * 1024;

/// How long `open`/`append` wait for another writer's lock before
/// giving up: 200 retries at 10ms. The critical section is a scan plus
/// one write — well under a second for any realistic log — so a lock
/// that outlives the wait belongs to a holder that is no longer
/// running.
const LOCK_RETRY_LIMIT: u32 = 200;
const LOCK_RETRY_INTERVAL: Duration = Duration::from_millis(10);

/// RAII guard for the `<log>.lock` coordination file; the file is
/// removed on drop.
struct AuditLock {
    path: PathBuf,
}

impl Drop for AuditLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Take the coordination lock for the log at `path`. Returns
/// `Ok(None)` when the lock file cannot be created because the
/// directory is missing or not writable — in that state no writer can
/// append to the log either, so there is no chain to protect and the
/// caller proceeds (its own file operations surface the real error).
fn acquire_lock(path: &Path) -> Result<Option<AuditLock>, AuditError> {
    let mut lock_os = path.as_os_str().to_os_string();
    lock_os.push(".lock");
    let lock_path = PathBuf::from(lock_os);
    let mut attempts = 0;
    loop {
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
        {
            Ok(mut f) => {
                let _ = write!(f, "{}", std::process::id());
                return Ok(Some(AuditLock { path: lock_path }));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if attempts >= LOCK_RETRY_LIMIT {
                    let holder = std::fs::read_to_string(&lock_path).unwrap_or_default();
                    return Err(AuditError::Io(std::io::Error::new(
                        std::io::ErrorKind::WouldBlock,
                        format!(
                            "audit log {} is locked by another writer (lock file {}, pid {} recorded inside); if that process has genuinely exited and this is a stale lock left by an unclean shutdown, remove the lock file and retry",
                            path.display(),
                            lock_path.display(),
                            holder.trim(),
                        ),
                    )));
                }
                attempts += 1;
                std::thread::sleep(LOCK_RETRY_INTERVAL);
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    || e.kind() == std::io::ErrorKind::PermissionDenied =>
            {
                return Ok(None);
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// Scan `path`, applying the recovery `open` has always done (a torn
/// final line is truncated; a complete unterminated final line is
/// terminated), and return the chain head and the file's length after
/// any recovery. The caller must hold the coordination lock: recovery
/// mutates the file. A missing file is an empty chain.
fn scan_and_recover(path: &Path) -> Result<(String, u64), AuditError> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(("GENESIS".to_string(), 0));
        }
        Err(e) => return Err(e.into()),
    };

    let scan = scan_chain_stream(BufReader::new(file))?;
    if let Some(failure) = scan.failure {
        if failure.terminated || failure.end_offset != scan.file_len {
            if failure.invalid_utf8 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "stream did not contain valid UTF-8",
                )
                .into());
            }
            return Err(AuditError::Broken {
                line: failure.line,
                reason: failure.reason,
            });
        }

        // Only an unterminated final line may be recovered: everything
        // before it has already verified, and the partial bytes are the
        // signature of a crash during append rather than a complete edit.
        let f = std::fs::OpenOptions::new().write(true).open(path)?;
        f.set_len(failure.start_offset)?;
        eprintln!(
            "muten-audio: recovered torn audit tail in {} (resuming at {} events)",
            path.display(),
            scan.status.events
        );
        return Ok((scan.status.head, failure.start_offset));
    }

    if scan.file_len > 0 && !scan.ended_with_newline {
        // A complete final line without its newline is intact, but a
        // later append would concatenate onto it. Terminate it first.
        let mut f = std::fs::OpenOptions::new().append(true).open(path)?;
        writeln!(f)?;
        return Ok((scan.status.head, scan.file_len + 1));
    }
    Ok((scan.status.head, scan.file_len))
}

impl AuditLog {
    pub fn open(path: &Path) -> Result<AuditLog, AuditError> {
        let _lock = acquire_lock(path)?;
        let (head, len) = scan_and_recover(path)?;
        Ok(AuditLog {
            path: path.to_path_buf(),
            head,
            len,
        })
    }

    /// Append one event; returns the new chain head hash.
    ///
    /// Holds the coordination lock and first re-syncs with the file:
    /// if another writer appended (or the file vanished) since this
    /// handle last looked, the chain is re-scanned — with the same
    /// verification and torn-tail recovery as `open` — and the event
    /// chains onto the true head. Extending a chain that no longer
    /// verifies is an error, exactly as at `open`.
    pub fn append(&mut self, event: &Event) -> Result<String, AuditError> {
        let _lock = acquire_lock(&self.path)?;
        let changed = match std::fs::metadata(&self.path) {
            Ok(md) => md.len() != self.len,
            // Missing (rotation, cleanup) or unreadable: the re-scan
            // sorts out which, and surfaces any real error.
            Err(_) => true,
        };
        if changed {
            let (head, len) = scan_and_recover(&self.path)?;
            self.head = head;
            self.len = len;
        }
        let hash = line_hash(&self.head, event.ts_unix, event.kind, &event.detail);
        let line = ChainedLine {
            ts_unix: event.ts_unix,
            kind: event.kind,
            detail: event.detail.clone(),
            prev: self.head.clone(),
            hash: hash.clone(),
        };
        // One write for the whole line, newline included, so the bytes
        // of two events can never interleave into a single line.
        let mut bytes = serde_json::to_string(&line)?.into_bytes();
        bytes.push(b'\n');
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        f.write_all(&bytes)?;
        self.len += bytes.len() as u64;
        self.head = hash.clone();
        Ok(hash)
    }

    pub fn head(&self) -> &str {
        &self.head
    }
}

struct StreamScan {
    status: ChainStatus,
    failure: Option<StreamFailure>,
    file_len: u64,
    ended_with_newline: bool,
}

struct StreamFailure {
    line: usize,
    reason: String,
    start_offset: u64,
    end_offset: u64,
    terminated: bool,
    invalid_utf8: bool,
}

enum StreamLineFailure {
    Broken(String),
    InvalidUtf8,
}

fn validate_stream_line(raw: &[u8], prev: &str) -> Result<Option<String>, StreamLineFailure> {
    let text = std::str::from_utf8(raw).map_err(|_| StreamLineFailure::InvalidUtf8)?;
    if text.trim().is_empty() {
        return Ok(None);
    }
    let line: ChainedLine = serde_json::from_str(text)
        .map_err(|e| StreamLineFailure::Broken(format!("unparseable line: {e}")))?;
    if line.prev != prev {
        return Err(StreamLineFailure::Broken(
            "prev hash does not match the previous line".to_string(),
        ));
    }
    let expect = line_hash(&line.prev, line.ts_unix, line.kind, &line.detail);
    if expect != line.hash {
        return Err(StreamLineFailure::Broken(
            "hash mismatch (entry was edited)".to_string(),
        ));
    }
    Ok(Some(line.hash))
}

struct CappedAuditLine {
    len: u64,
    terminated: bool,
    over_limit: bool,
}

/// Read one newline-delimited record while copying at most
/// [`MAX_AUDIT_LINE_BYTES`] of content into `raw`. Unlike `read_until`, this
/// inspects each buffered chunk before appending it, so a newline-free input
/// cannot grow `raw` without bound. The rest of an over-limit line is still
/// consumed (without retaining it) so stream offsets and torn-tail detection
/// remain accurate.
fn read_capped_audit_line<R: BufRead>(
    reader: &mut R,
    raw: &mut Vec<u8>,
) -> std::io::Result<Option<CappedAuditLine>> {
    raw.clear();
    let mut total_len = 0u64;
    let mut content_len = 0u64;
    let mut over_limit = false;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if total_len == 0 {
                return Ok(None);
            }
            return Ok(Some(CappedAuditLine {
                len: total_len,
                terminated: false,
                over_limit,
            }));
        }
        let newline = available.iter().position(|b| *b == b'\n');
        let take = newline.map_or(available.len(), |i| i + 1);
        let content_take = newline.unwrap_or(take);
        total_len += take as u64;
        if !over_limit {
            if content_len + content_take as u64 > MAX_AUDIT_LINE_BYTES {
                over_limit = true;
            } else {
                raw.extend_from_slice(&available[..take]);
                content_len += content_take as u64;
            }
        }
        reader.consume(take);
        if newline.is_some() {
            return Ok(Some(CappedAuditLine {
                len: total_len,
                terminated: true,
                over_limit,
            }));
        }
    }
}

fn scan_chain_stream<R: BufRead>(mut reader: R) -> Result<StreamScan, AuditError> {
    let mut prev = "GENESIS".to_string();
    let mut count = 0usize;
    let mut line_no = 0usize;
    let mut offset = 0u64;
    let mut failure = None;
    let mut ended_with_newline = true;
    let mut raw = Vec::new();

    while let Some(line_read) = read_capped_audit_line(&mut reader, &mut raw)? {
        line_no += 1;
        let start_offset = offset;
        offset += line_read.len;
        let terminated = line_read.terminated;
        ended_with_newline = terminated;

        if failure.is_none() && line_read.over_limit {
            failure = Some(StreamFailure {
                line: line_no,
                reason: format!(
                    "line exceeds the 64 MiB audit-line cap ({MAX_AUDIT_LINE_BYTES} bytes)"
                ),
                start_offset,
                end_offset: offset,
                terminated,
                invalid_utf8: false,
            });
        }

        if failure.is_none() {
            match validate_stream_line(&raw, &prev) {
                Ok(Some(hash)) => {
                    prev = hash;
                    count += 1;
                }
                Ok(None) => {}
                Err(e) => {
                    let (reason, invalid_utf8) = match e {
                        StreamLineFailure::Broken(reason) => (reason, false),
                        StreamLineFailure::InvalidUtf8 => (String::new(), true),
                    };
                    failure = Some(StreamFailure {
                        line: line_no,
                        reason,
                        start_offset,
                        end_offset: offset,
                        terminated,
                        invalid_utf8,
                    });
                }
            }
        }
    }

    Ok(StreamScan {
        status: ChainStatus {
            events: count,
            head: prev,
        },
        failure,
        file_len: offset,
        ended_with_newline,
    })
}

/// Result of a successful chain verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainStatus {
    pub events: usize,
    pub head: String,
}

/// Verify a log streamed from any buffered reader. Unlike [`verify_chain`],
/// this never holds the whole log in memory, so status/verification of a
/// long-running agent's multi-megabyte log scales with one line rather than
/// with total log size. Empty input is a valid empty chain.
pub fn verify_chain_reader<R: BufRead>(reader: R) -> Result<ChainStatus, AuditError> {
    let scan = scan_chain_stream(reader)?;
    if let Some(failure) = scan.failure {
        let reason = if failure.invalid_utf8 {
            "stream did not contain valid UTF-8".to_string()
        } else {
            failure.reason
        };
        return Err(AuditError::Broken {
            line: failure.line,
            reason,
        });
    }
    Ok(scan.status)
}

/// Verify a whole log's text. Empty text is a valid empty chain.
pub fn verify_chain(text: &str) -> Result<ChainStatus, AuditError> {
    let mut prev = "GENESIS".to_string();
    let mut count = 0usize;
    for (i, raw) in text.lines().enumerate() {
        if raw.trim().is_empty() {
            continue;
        }
        let line: ChainedLine = serde_json::from_str(raw).map_err(|e| AuditError::Broken {
            line: i + 1,
            reason: format!("unparseable line: {e}"),
        })?;
        if line.prev != prev {
            return Err(AuditError::Broken {
                line: i + 1,
                reason: "prev hash does not match the previous line".into(),
            });
        }
        let expect = line_hash(&line.prev, line.ts_unix, line.kind, &line.detail);
        if expect != line.hash {
            return Err(AuditError::Broken {
                line: i + 1,
                reason: "hash mismatch (entry was edited)".into(),
            });
        }
        prev = line.hash;
        count += 1;
    }
    Ok(ChainStatus {
        events: count,
        head: prev,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(kind: EventKind) -> Event {
        Event {
            ts_unix: 1_700_000_000,
            kind,
            detail: serde_json::json!({"reason": "test"}),
        }
    }

    #[test]
    fn append_and_verify_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        {
            let mut log = AuditLog::open(&path).unwrap();
            log.append(&ev(EventKind::AgentStarted)).unwrap();
            log.append(&ev(EventKind::Muted)).unwrap();
        }
        // Reopening continues the chain instead of restarting it.
        let mut log = AuditLog::open(&path).unwrap();
        log.append(&ev(EventKind::AgentStopped)).unwrap();

        let text = std::fs::read_to_string(&path).unwrap();
        let status = verify_chain(&text).unwrap();
        assert_eq!(status.events, 3);
        assert_eq!(status.head, log.head());
    }

    #[test]
    fn edited_entry_breaks_the_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let mut log = AuditLog::open(&path).unwrap();
        log.append(&ev(EventKind::AgentStarted)).unwrap();
        log.append(&ev(EventKind::Muted)).unwrap();
        drop(log);

        let text = std::fs::read_to_string(&path).unwrap();
        let tampered = text.replace("\"test\"", "\"forged\"");
        assert!(verify_chain(&tampered).is_err());
    }

    #[test]
    fn removed_middle_entry_breaks_the_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let mut log = AuditLog::open(&path).unwrap();
        for _ in 0..3 {
            log.append(&ev(EventKind::Muted)).unwrap();
        }
        drop(log);
        let text = std::fs::read_to_string(&path).unwrap();
        let mut lines: Vec<&str> = text.lines().collect();
        lines.remove(1);
        assert!(verify_chain(&lines.join("\n")).is_err());
    }

    #[test]
    fn corrupt_existing_log_is_an_error_on_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        std::fs::write(&path, "{broken\n").unwrap();
        assert!(AuditLog::open(&path).is_err());
    }

    #[test]
    fn torn_tail_is_truncated_and_chain_continues() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let expected_head = {
            let mut log = AuditLog::open(&path).unwrap();
            log.append(&ev(EventKind::AgentStarted)).unwrap();
            log.append(&ev(EventKind::Muted)).unwrap()
        };
        let intact = std::fs::read(&path).unwrap();

        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        use std::io::Write as _;
        f.write_all(br#"{"ts_unix":1700000000,"kind":"#).unwrap();
        drop(f);

        let mut log = AuditLog::open(&path).unwrap();
        assert_eq!(log.head(), expected_head);
        assert_eq!(std::fs::read(&path).unwrap(), intact);

        log.append(&ev(EventKind::AgentStopped)).unwrap();
        let status = verify_chain(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(status.events, 3);
        assert_eq!(status.head, log.head());
    }

    #[test]
    fn newline_terminated_tampered_tail_is_an_error_and_file_is_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let mut log = AuditLog::open(&path).unwrap();
        log.append(&ev(EventKind::AgentStarted)).unwrap();
        drop(log);

        let text = std::fs::read_to_string(&path).unwrap();
        let tampered = text.replace("\"test\"", "\"forged\"");
        assert!(tampered.ends_with('\n'));
        std::fs::write(&path, &tampered).unwrap();

        assert!(AuditLog::open(&path).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), tampered);
    }

    #[test]
    fn broken_prefix_with_torn_tail_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let mut log = AuditLog::open(&path).unwrap();
        log.append(&ev(EventKind::AgentStarted)).unwrap();
        log.append(&ev(EventKind::Muted)).unwrap();
        drop(log);

        let text = std::fs::read_to_string(&path).unwrap();
        let mut tampered = text.replacen("\"test\"", "\"forged\"", 1);
        tampered.push_str("{partial");
        std::fs::write(&path, &tampered).unwrap();

        assert!(AuditLog::open(&path).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), tampered);
    }

    #[test]
    fn partial_only_file_recovers_as_empty_genesis_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        std::fs::write(&path, "{partial").unwrap();

        let log = AuditLog::open(&path).unwrap();
        assert_eq!(log.head(), "GENESIS");
        assert_eq!(std::fs::read(&path).unwrap(), b"");
    }

    #[test]
    fn verifiable_unterminated_final_line_is_newline_terminated() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let mut writer = AuditLog::open(&path).unwrap();
        writer.append(&ev(EventKind::AgentStarted)).unwrap();
        writer.append(&ev(EventKind::Muted)).unwrap();
        drop(writer);

        let intact = std::fs::read_to_string(&path).unwrap();
        let unterminated = intact.strip_suffix('\n').unwrap().to_string();
        std::fs::write(&path, unterminated).unwrap();

        let mut log = AuditLog::open(&path).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), intact);
        log.append(&ev(EventKind::AgentStopped)).unwrap();

        let status = verify_chain(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(status.events, 3);
        assert_eq!(status.head, log.head());
    }

    #[test]
    fn torn_tail_splitting_utf8_is_truncated() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let mut writer = AuditLog::open(&path).unwrap();
        writer.append(&ev(EventKind::AgentStarted)).unwrap();
        drop(writer);
        let intact = std::fs::read(&path).unwrap();

        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        use std::io::Write as _;
        f.write_all(b"{\"detail\":\"\xe3\x81").unwrap();
        drop(f);

        let log = AuditLog::open(&path).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), intact);
        assert_ne!(log.head(), "GENESIS");
    }

    #[test]
    fn streamed_verification_matches_text_verification() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let mut log = AuditLog::open(&path).unwrap();
        log.append(&Event {
            ts_unix: 1,
            kind: EventKind::AgentStarted,
            detail: serde_json::json!({}),
        })
        .unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert_eq!(
            verify_chain_reader(BufReader::new(bytes.as_slice())).unwrap(),
            verify_chain(&text).unwrap()
        );
    }

    #[test]
    fn streamed_verification_rejects_invalid_utf8_as_a_chain_problem() {
        let err = verify_chain_reader(BufReader::new(&b"\xff\xfe\n"[..])).unwrap_err();
        match err {
            AuditError::Broken { line, reason } => {
                assert_eq!(line, 1);
                assert!(reason.contains("UTF-8"), "reason: {reason}");
            }
            other => panic!("expected broken-chain error, got {other}"),
        }
    }

    #[test]
    fn empty_text_is_a_valid_empty_chain() {
        let status = verify_chain("").unwrap();
        assert_eq!(status.events, 0);
        assert_eq!(status.head, "GENESIS");
    }

    #[test]
    fn two_writers_interleaved_appends_keep_the_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        // The agent opens at startup and holds the handle for life.
        let mut agent = AuditLog::open(&path).unwrap();
        agent.append(&ev(EventKind::AgentStarted)).unwrap();
        // A CLI process opens the same log and appends its own event.
        let mut cli = AuditLog::open(&path).unwrap();
        cli.append(&ev(EventKind::UnmuteGranted)).unwrap();
        drop(cli);
        // The agent's next append must chain onto the CLI's event, not
        // onto the head it cached at startup (that used to fork the
        // chain and make every later open fail).
        agent.append(&ev(EventKind::UnmutedForGrant)).unwrap();
        // And a later CLI append still chains onto the agent's event.
        let mut cli = AuditLog::open(&path).unwrap();
        cli.append(&ev(EventKind::GrantExpired)).unwrap();

        let text = std::fs::read_to_string(&path).unwrap();
        let status = verify_chain(&text).unwrap();
        assert_eq!(status.events, 4);
        assert_eq!(status.head, cli.head());
        drop(cli);
        drop(agent);

        // A fresh open (agent restart) works and continues the chain.
        let mut log = AuditLog::open(&path).unwrap();
        log.append(&ev(EventKind::AgentStopped)).unwrap();
        let status = verify_chain(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(status.events, 5);
    }

    #[test]
    fn concurrent_writers_keep_the_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let p = path.clone();
                std::thread::spawn(move || {
                    let mut log = AuditLog::open(&p).unwrap();
                    for _ in 0..25 {
                        log.append(&ev(EventKind::Muted)).unwrap();
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let status = verify_chain(&text).unwrap();
        assert_eq!(status.events, 100);
    }

    #[test]
    fn held_lock_blocks_writers_until_removed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let mut log = AuditLog::open(&path).unwrap();
        log.append(&ev(EventKind::AgentStarted)).unwrap();
        // Normal operation leaves no lock file behind.
        let lock_path = dir.path().join("audit.log.lock");
        assert!(!lock_path.exists());
        // A lock left behind by a killed writer blocks with an error
        // that names the remedy, instead of corrupting the chain.
        std::fs::write(&lock_path, "4242").unwrap();
        let err = log.append(&ev(EventKind::Muted)).unwrap_err();
        assert!(err.to_string().contains("stale lock"), "{err}");
        assert!(AuditLog::open(&path).is_err());
        std::fs::remove_file(&lock_path).unwrap();
        log.append(&ev(EventKind::Muted)).unwrap();
        let status = verify_chain(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(status.events, 2);
    }

    #[test]
    fn append_after_external_delete_restarts_at_genesis() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let mut log = AuditLog::open(&path).unwrap();
        log.append(&ev(EventKind::AgentStarted)).unwrap();
        std::fs::remove_file(&path).unwrap();
        // The file vanished (rotation, cleanup): the next append starts
        // a fresh chain instead of chaining onto a head that no longer
        // exists in any file (which would not verify).
        log.append(&ev(EventKind::Muted)).unwrap();
        let status = verify_chain(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(status.events, 1);
        assert_eq!(status.head, log.head());
    }
}
