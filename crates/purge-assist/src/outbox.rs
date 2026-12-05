//! The outbox (docs/M6_PLAN.md §1.3; invariant A8): every request is written to
//! `%LOCALAPPDATA%\Purge\assistant\outbox.jsonl` before it is sent, and if it cannot be written nothing
//! is sent. One JSON line per request: the time, the service's address, the model, the kind of
//! request and the exact text that is sent (the HTTP body, or what a CLI gets on its standard input).
//! No key: a key travels in a header, which the outbox does not record. The file is capped at
//! [`MAX_OUTBOX_BYTES`], the oldest lines dropped first.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

/// The outbox's size limit.
pub const MAX_OUTBOX_BYTES: u64 = 20 * 1024 * 1024;

/// Why the outbox could not be written or read.
#[derive(Debug, thiserror::Error)]
pub enum OutboxError {
    /// A file system error.
    #[error("{what} {path}: {source}")]
    Io {
        /// What was being done.
        what: &'static str,
        /// The file or folder.
        path: String,
        /// The error.
        source: std::io::Error,
    },
    /// The entry alone is larger than the outbox's limit.
    #[error("the request is larger than the outbox's limit")]
    TooLarge,
}

/// One request as it was sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutboxEntry {
    /// When it was written, UTC (`2026-12-02T10:15:00Z`).
    pub time: String,
    /// The service's address (`https://api.anthropic.com`, `http://127.0.0.1:11434`, `cli:claude:…`).
    pub service: String,
    /// The model.
    pub model: String,
    /// `review`, `look`, `explain`, `ask`, or `models` for a model list (which has no body).
    pub kind: String,
    /// The exact text sent.
    pub body: String,
    /// Connects the request record to its later outcome.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt: Option<String>,
    /// What happened after the record was written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<Delivery>,
}

/// A recorded attempt's known outcome. An interrupted or older record can have no outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Delivery {
    /// A valid response was returned.
    Answered,
    /// Delivery failed because the destination was unavailable.
    Offline,
    /// The deadline expired.
    TimedOut,
    /// A local check prevented delivery.
    NotSent,
    /// The service responded or a CLI runtime refused after dispatch.
    Sent,
    /// The caller stopped waiting.
    Cancelled,
    /// The service or the response failed.
    Failed,
    /// Handed to the outside-client bridge.
    Shared,
    /// The outside client's proposal reached a terminal result in Purge.
    Processed,
}

impl Delivery {
    pub(crate) fn of<T>(result: &Result<T, crate::Failure>) -> Self {
        use crate::Failure;
        match result {
            Ok(_) => Self::Answered,
            Err(Failure::Offline { .. }) => Self::Offline,
            Err(Failure::TimedOut) => Self::TimedOut,
            Err(Failure::Cancelled) => Self::Cancelled,
            Err(
                Failure::ApprovalChanged
                | Failure::SettingsBusy
                | Failure::CliMissing { .. }
                | Failure::CliRefused(_)
                | Failure::CodexFeatureOn(_)
                | Failure::CodexFeatureUnverified(_),
            ) => Self::NotSent,
            Err(
                Failure::KeyRefused
                | Failure::Declined
                | Failure::Busy { .. }
                | Failure::Redirected { .. }
                | Failure::Service { .. }
                | Failure::ToolUse(_)
                | Failure::CodexItem(_),
            ) => Self::Sent,
            Err(_) => Self::Failed,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OutcomeRecord {
    completion_of: String,
    outcome: Delivery,
}

/// The durable outbox or sample-mode in-memory history.
#[derive(Debug)]
pub struct Outbox {
    storage: Storage,
    cap: u64,
}

#[derive(Debug)]
enum Storage {
    Disk(PathBuf, Arc<dyn OutboxFiles>),
    Memory(std::sync::Mutex<String>),
}

/// File operations for a durable outbox. The UI supplies its pinned Assistant directory.
pub trait OutboxFiles: std::fmt::Debug + Send + Sync {
    /// Checks that the outbox may still be written.
    fn check_current(&self) -> io::Result<()> {
        Ok(())
    }
    /// Opens or creates the permanent sidecar.
    fn open_lock(&self, path: &Path) -> io::Result<File>;
    /// Opens an existing outbox for reading.
    fn open_read(&self, path: &Path) -> io::Result<File>;
    /// Opens or creates the outbox, with writes at the end.
    fn open_append(&self, path: &Path) -> io::Result<File>;
    /// Publishes new contents through the temporary file.
    fn replace(&self, tmp: &Path, path: &Path, bytes: &[u8]) -> io::Result<()>;
    /// Removes a file if it exists.
    fn remove(&self, path: &Path) -> io::Result<()>;
}

#[derive(Debug)]
struct PathFiles;

impl OutboxFiles for PathFiles {
    fn open_lock(&self, path: &Path) -> io::Result<File> {
        if let Some(dir) = path.parent().filter(|path| !path.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)?;
        }
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
    }

    fn open_read(&self, path: &Path) -> io::Result<File> {
        File::open(path)
    }

    fn open_append(&self, path: &Path) -> io::Result<File> {
        OpenOptions::new().create(true).append(true).open(path)
    }

    fn replace(&self, tmp: &Path, path: &Path, bytes: &[u8]) -> io::Result<()> {
        std::fs::write(tmp, bytes)?;
        std::fs::rename(tmp, path)
    }

    fn remove(&self, path: &Path) -> io::Result<()> {
        match std::fs::remove_file(path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }
}

impl Outbox {
    /// The outbox at `path`, capped at [`MAX_OUTBOX_BYTES`].
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self::with_cap(path, MAX_OUTBOX_BYTES)
    }

    /// The outbox at `path` with another cap (tests).
    pub fn with_cap(path: impl Into<PathBuf>, cap: u64) -> Self {
        Self::with_files(path, cap, Arc::new(PathFiles))
    }

    /// An outbox using a caller-owned file backend and a path for its file names and diagnostics.
    pub fn with_files(path: impl Into<PathBuf>, cap: u64, files: Arc<dyn OutboxFiles>) -> Self {
        Self {
            storage: Storage::Disk(path.into(), files),
            cap,
        }
    }

    /// A sample outbox that never opens a file.
    pub fn memory() -> Self {
        Self {
            storage: Storage::Memory(std::sync::Mutex::new(String::new())),
            cap: MAX_OUTBOX_BYTES,
        }
    }

    /// `<local app data>\Purge\assistant\outbox.jsonl`.
    pub fn default_path(local_app_data: &Path) -> PathBuf {
        local_app_data
            .join("Purge")
            .join("assistant")
            .join("outbox.jsonl")
    }

    /// The file, for a durable outbox.
    pub fn path(&self) -> Option<&Path> {
        match &self.storage {
            Storage::Disk(path, _) => Some(path),
            Storage::Memory(_) => None,
        }
    }

    /// Records the exact redacted JSON before any handoff to the outside client.
    pub fn begin_outside(&self, kind: &str, body: String) -> Result<String, OutboxError> {
        self.begin(OutboxEntry {
            time: utc_now(),
            service: "Outside client".into(),
            model: String::new(),
            kind: kind.into(),
            body,
            attempt: None,
            outcome: None,
        })
    }

    /// Records the bridge transport's confirmed result.
    pub fn complete_outside(&self, attempt: String, outcome: Delivery) -> Result<(), OutboxError> {
        self.complete(attempt, outcome)
    }

    fn io(what: &'static str, path: &Path) -> impl FnOnce(std::io::Error) -> OutboxError {
        let path = path.display().to_string();
        move |source| OutboxError::Io { what, path, source }
    }

    /// Appends `entry`, dropping the oldest lines first when the file would pass its cap, and flushes
    /// it to disk. Only when this returns `Ok` may the request be sent.
    pub(crate) fn record(&self, entry: &OutboxEntry) -> Result<(), OutboxError> {
        self.append(entry)
    }

    pub(crate) fn begin(&self, mut entry: OutboxEntry) -> Result<String, OutboxError> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let ticks = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |time| time.as_nanos());
        let id = format!(
            "{}-{ticks}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        entry.attempt = Some(id.clone());
        self.record(&entry)?;
        Ok(id)
    }

    pub(crate) fn complete(
        &self,
        completion_of: String,
        outcome: Delivery,
    ) -> Result<(), OutboxError> {
        self.append(&OutcomeRecord {
            completion_of,
            outcome,
        })
    }

    fn append(&self, value: &impl Serialize) -> Result<(), OutboxError> {
        let mut line = serde_json::to_string(value).map_err(|e| OutboxError::Io {
            what: "writing",
            path: self
                .path()
                .map_or_else(|| "sample outbox".into(), |path| path.display().to_string()),
            source: std::io::Error::other(e),
        })?;
        line.push('\n');
        let len = line.len() as u64;
        if len > self.cap {
            return Err(OutboxError::TooLarge);
        }
        let (path, files) = match &self.storage {
            Storage::Disk(path, files) => (path, files.as_ref()),
            Storage::Memory(history) => {
                let mut history = history
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if history.len() as u64 + len > self.cap {
                    let start = retained_suffix(history.as_bytes(), self.cap - len);
                    history.drain(..start);
                }
                history.push_str(&line);
                return Ok(());
            }
        };
        let _guard = Self::lock(files, path, true)?;
        let size = match files.open_read(path).and_then(|file| file.metadata()) {
            Ok(m) => m.len(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
            Err(e) => return Err(Self::io("reading", path)(e)),
        };
        if size + len > self.cap {
            Self::trim(files, path, self.cap - len)?;
        }
        let mut file = files.open_append(path).map_err(Self::io("opening", path))?;
        files.check_current().map_err(Self::io("writing", path))?;
        file.write_all(line.as_bytes())
            .map_err(Self::io("writing", path))?;
        file.sync_data().map_err(Self::io("flushing", path))?;
        Ok(())
    }

    // The data file can be renamed or unlinked under this lock. The sidecar stays in place.
    fn lock(files: &dyn OutboxFiles, path: &Path, exclusive: bool) -> Result<File, OutboxError> {
        let path = path.with_extension("jsonl.lock");
        let file = files.open_lock(&path).map_err(Self::io("opening", &path))?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let result = if exclusive {
                file.try_lock()
            } else {
                file.try_lock_shared()
            };
            match result {
                Ok(()) => {
                    files.check_current().map_err(Self::io("locking", &path))?;
                    return Ok(file);
                }
                Err(std::fs::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(std::fs::TryLockError::WouldBlock) => {
                    return Err(Self::io("locking", &path)(
                        std::io::ErrorKind::TimedOut.into(),
                    ));
                }
                Err(std::fs::TryLockError::Error(error)) => {
                    return Err(Self::io("locking", &path)(error));
                }
            }
        }
    }

    /// Keeps the newest whole lines that fit in `room` bytes.
    fn trim(files: &dyn OutboxFiles, path: &Path, room: u64) -> Result<(), OutboxError> {
        let mut text = Vec::new();
        files
            .open_read(path)
            .and_then(|mut file| file.read_to_end(&mut text))
            .map_err(Self::io("reading", path))?;
        let tmp = path.with_extension("jsonl.tmp");
        files
            .replace(&tmp, path, &text[retained_suffix(&text, room)..])
            .map_err(Self::io("replacing", path))?;
        Ok(())
    }

    /// The entries, newest first; lines that cannot be read are skipped.
    ///
    /// # Errors
    ///
    /// The file exists and cannot be read.
    pub fn entries(&self) -> Result<Vec<OutboxEntry>, OutboxError> {
        let text = match &self.storage {
            Storage::Memory(history) => {
                return Ok(Self::decode_entries(
                    &history
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                ));
            }
            Storage::Disk(path, files) => {
                let _guard = Self::lock(files.as_ref(), path, false)?;
                match files.open_read(path).and_then(|mut file| {
                    let mut text = String::new();
                    file.read_to_string(&mut text)?;
                    Ok(text)
                }) {
                    Ok(t) => t,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
                    Err(e) => return Err(Self::io("reading", path)(e)),
                }
            }
        };
        Ok(Self::decode_entries(&text))
    }

    fn decode_entries(text: &str) -> Vec<OutboxEntry> {
        let mut out = Vec::new();
        let mut outcomes = std::collections::HashMap::new();
        for line in text.lines().rev() {
            if let Ok(mut entry) = serde_json::from_str::<OutboxEntry>(line) {
                if let Some(id) = &entry.attempt {
                    entry.outcome = outcomes.remove(id).or(entry.outcome);
                }
                out.push(entry);
            } else if let Ok(record) = serde_json::from_str::<OutcomeRecord>(line) {
                outcomes
                    .entry(record.completion_of)
                    .or_insert(record.outcome);
            }
        }
        out
    }

    /// Empties the outbox ("Clear").
    ///
    /// # Errors
    ///
    /// The file exists and cannot be removed.
    pub fn clear(&self) -> Result<(), OutboxError> {
        let (path, files) = match &self.storage {
            Storage::Disk(path, files) => (path, files.as_ref()),
            Storage::Memory(history) => {
                history
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clear();
                return Ok(());
            }
        };
        let _guard = Self::lock(files, path, true)?;
        for path in [path.with_extension("jsonl.tmp"), path.clone()] {
            files.remove(&path).map_err(Self::io("removing", &path))?;
        }
        Ok(())
    }
}

/// Byte offset of the oldest whole line that fits in the remaining space.
fn retained_suffix(text: &[u8], room: u64) -> usize {
    let mut end = text.len();
    while end > 0 {
        let start = text[..end - 1]
            .iter()
            .rposition(|b| *b == b'\n')
            .map_or(0, |i| i + 1);
        if (text.len() - start) as u64 > room {
            break;
        }
        end = start;
    }
    end
}

/// `now` as `YYYY-MM-DDTHH:MM:SSZ` (UTC).
pub(crate) fn utc_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    utc_text(secs)
}

/// Seconds since 1970 as `YYYY-MM-DDTHH:MM:SSZ` (the civil-from-days algorithm).
pub(crate) fn utc_text(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_outcomes_and_clear_use_only_memory() {
        let outbox = Outbox::memory();
        assert!(outbox.path().is_none());
        let attempt = outbox.begin(entry(1, "sample body")).unwrap();
        outbox.complete(attempt, Delivery::Answered).unwrap();
        let entries = outbox.entries().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].body, "sample body");
        assert_eq!(entries[0].outcome, Some(Delivery::Answered));
        outbox.clear().unwrap();
        assert!(outbox.entries().unwrap().is_empty());
    }

    fn entry(n: usize, body: &str) -> OutboxEntry {
        OutboxEntry {
            time: utc_text(0),
            service: "http://127.0.0.1:1".into(),
            model: format!("m{n}"),
            kind: "review".into(),
            body: body.into(),
            attempt: None,
            outcome: None,
        }
    }

    #[test]
    fn separate_outboxes_share_a_lock_that_survives_clearing() {
        let dir = temp_dir("sidecar");
        let path = dir.join("outbox.jsonl");
        let first = Outbox::new(path.clone());
        let other = Outbox::new(path.clone());
        first.record(&entry(1, "old")).unwrap();
        let lock = Outbox::lock(&PathFiles, &path, true).unwrap();
        let same = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path.with_extension("jsonl.lock"))
            .unwrap();
        assert!(matches!(
            same.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        drop(lock);
        other.clear().unwrap();
        assert!(first.entries().unwrap().is_empty());
        assert!(same.try_lock().is_ok());
        drop(same);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn clear_removes_interrupted_compaction_and_the_journal() {
        let dir = temp_dir("clear-compaction");
        let path = dir.join("outbox.jsonl");
        let outbox = Outbox::new(path.clone());
        outbox.record(&entry(1, "old")).unwrap();
        let temporary = path.with_extension("jsonl.tmp");
        std::fs::copy(&path, &temporary).unwrap();
        outbox.clear().unwrap();
        assert!(!temporary.exists());
        assert!(!path.exists());
        assert!(path.with_extension("jsonl.lock").exists());
        assert!(outbox.entries().unwrap().is_empty());
        std::fs::write(&temporary, "interrupted compaction").unwrap();
        outbox.clear().unwrap();
        assert!(!temporary.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn outcomes_follow_the_attempt_with_identical_bodies_and_out_of_order_completion() {
        let dir = temp_dir("outcomes");
        let path = dir.join("outbox.jsonl");
        let outbox = Outbox::new(path.clone());
        let older = outbox.begin(entry(1, "same body")).unwrap();
        let newer = outbox.begin(entry(1, "same body")).unwrap();
        outbox.complete(newer, Delivery::Offline).unwrap();
        outbox.complete(older, Delivery::Answered).unwrap();
        let entries = Outbox::new(path).entries().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].outcome, Some(Delivery::Offline));
        assert_eq!(entries[1].outcome, Some(Delivery::Answered));
        assert_eq!(entries[1].body, "same body");
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "purge-assist-outbox-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn utc_text_writes_known_dates() {
        assert_eq!(utc_text(0), "1970-01-01T00:00:00Z");
        assert_eq!(utc_text(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(utc_text(1_796_169_600 + 3_661), "2026-12-02T01:01:01Z");
    }

    #[test]
    fn entries_come_back_newest_first_with_the_exact_body() {
        let dir = temp_dir("order");
        let outbox = Outbox::new(dir.join("a").join("outbox.jsonl"));
        let body = "{\"x\":\"line\\nbreak \u{2603} \\\"q\\\"\"}\n";
        outbox.record(&entry(1, "first")).unwrap();
        outbox.record(&entry(2, body)).unwrap();
        let back = outbox.entries().unwrap();
        assert_eq!(back.len(), 2);
        assert_eq!(back[0].body, body);
        assert_eq!(back[1].body, "first");
        outbox.clear().unwrap();
        assert!(outbox.entries().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_oldest_lines_go_first_when_the_cap_is_reached() {
        let dir = temp_dir("cap");
        let one = serde_json::to_string(&entry(0, &"x".repeat(100)))
            .unwrap()
            .len() as u64
            + 1;
        let outbox = Outbox::with_cap(dir.join("outbox.jsonl"), one * 3);
        for n in 0..7 {
            outbox.record(&entry(n, &"x".repeat(100))).unwrap();
        }
        let back = outbox.entries().unwrap();
        let models: Vec<&str> = back.iter().map(|e| e.model.as_str()).collect();
        assert_eq!(models, ["m6", "m5", "m4"]);
        assert!(std::fs::metadata(outbox.path().unwrap()).unwrap().len() <= one * 3);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_entry_over_the_cap_is_refused() {
        let dir = temp_dir("big");
        let outbox = Outbox::with_cap(dir.join("outbox.jsonl"), 50);
        assert!(matches!(
            outbox.record(&entry(0, &"x".repeat(100))),
            Err(OutboxError::TooLarge)
        ));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_unwritable_outbox_is_an_error() {
        let dir = temp_dir("blocked");
        // The outbox's folder is a file: nothing can be created below it.
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, b"").unwrap();
        let outbox = Outbox::new(blocker.join("outbox.jsonl"));
        assert!(outbox.record(&entry(0, "x")).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}
