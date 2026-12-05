//! The rig's panic: S-F of M3_DESIGN 8.3 ("Before the toolkit dialog can be the default"). A
//! panic on the window's thread, caused on purpose while the toolkit's loop runs and a dialog is up,
//! so that the VM mode `m3-consent -ConsentUi toolkit` (vm/RIG.md 14, phases `sf-*`) sees what the
//! panic hook of [`super::service::UiThread::run`] does with a real window and a real elevated
//! broker: the request declined, the toolkit marked dead, the window hidden, the thread stopped,
//! the broker serving on with the TaskDialog.
//!
//! **Where it is.** Only in a build with the cargo feature `rig-panic`, the rig's, which turns on
//! `toolkit-consent` and nothing else. Release and preview builds use `toolkit-consent` alone.
//! `tests/staging_marker.rs` checks the binaries for
//! [`PANIC_FILE`]: there with `rig-panic`, absent without.
//!
//! **What it covers.** One panic site: the top of the window's `draw`, in a frame winit asked for,
//! where the thread holds no lock of winit, AccessKit or softbuffer. A panic deeper in (inside the
//! toolkit's painter, AccessKit's tree update or softbuffer's present) would find such a lock held
//! when the hook hides the window; it is still fail-closed, since the hook marks the toolkit dead
//! and declines before it hides anything, but this test does not show it.
//!
//! **Who can cause it** (T1 to T8 of M3_DESIGN 4). Not the command line, which whoever starts the
//! broker writes (a medium Purge.exe, an edited shortcut), and not the environment, which is the
//! caller's (T7; the broker replaces it with the machine's at start). Only [`PANIC_FILE`] in the
//! broker's own directory, which the start checks found writable by administrators alone
//! (`start::check`, exit 21 otherwise), and only when the file itself and every directory above it
//! are (`purge_win::sid::is_admin_only_writable`); anything else about it (missing, too long, not
//! the two numbers in range) is no trigger. It is read once, when the broker starts. A medium
//! process can create no file there; an administrator who can is past every boundary the dialog
//! guards. And what it causes is what any panic of that thread causes: the dialog up is
//! [`Outcome::Declined`](purge_win::taskdialog::Outcome::Declined), the later ones are
//! TaskDialogs. It never approves, and it runs nothing.

use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::Value;

/// The trigger's file name, in the broker's own directory.
pub const PANIC_FILE: &str = "rig-consent-panic.json";

/// What the panic says, for the rig's logs.
pub const PANIC_MESSAGE: &str = "the rig's consent panic (S-F)";

/// The Application log's event id (source `Purge`, information) of the line the broker writes
/// when it found the trigger: the rig sees from it that the panic was armed. (Timing lines are 100,
/// failures the exit codes.)
pub const EVENT_ID: u32 = 101;

const _: () = assert!(
    EVENT_ID != purge_rpc::timing::TIMING_EVENT_ID
        && EVENT_ID != purge_rpc::timing::CONSENT_DECLINED_EVENT_ID
);

/// The most bytes of the file read: two numbers fit many times over.
const MAX_BYTES: u64 = 4096;

/// The highest dialog number taken.
pub const MAX_DIALOG: u64 = 1000;

/// The longest wait after the dialog is on screen.
pub const MAX_AFTER: Duration = Duration::from_secs(600);

/// When the window's thread panics: during the first frame of the `dialog`-th dialog the window
/// shows (counted from 1, in this process) that is drawn at least `after_shown` after the dialog
/// was on screen (`state::Prompt::opened_at`, the moment the arming delay counts from).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RigPanic {
    /// Which dialog, from 1.
    pub dialog: u32,
    /// How long after it was on screen.
    pub after_shown: Duration,
}

impl RigPanic {
    /// The file's text: exactly `{"dialog": <1..=1000>, "after_shown_ms": <0..=600000>}`. Anything
    /// else is `None`.
    pub fn parse(text: &str) -> Option<RigPanic> {
        let Ok(Value::Object(map)) = serde_json::from_str::<Value>(text) else {
            return None;
        };
        if map.len() != 2 {
            return None;
        }
        let dialog = map.get("dialog")?.as_u64()?;
        let after = map.get("after_shown_ms")?.as_u64()?;
        if !(1..=MAX_DIALOG).contains(&dialog) || after > MAX_AFTER.as_millis() as u64 {
            return None;
        }
        Some(RigPanic {
            dialog: u32::try_from(dialog).ok()?,
            after_shown: Duration::from_millis(after),
        })
    }

    /// [`PANIC_FILE`] in `dir` (the broker's own directory, as the start checks found it), when it
    /// and every directory above it can be changed by administrators alone. `None` otherwise, and
    /// when it is missing, unreadable or not as [`RigPanic::parse`] wants.
    pub fn read(dir: &Path) -> Option<RigPanic> {
        let path = dir.join(PANIC_FILE);
        if !matches!(purge_win::sid::is_admin_only_writable(&path), Ok(true)) {
            return None;
        }
        let mut text = String::new();
        std::fs::File::open(&path)
            .ok()?
            .take(MAX_BYTES)
            .read_to_string(&mut text)
            .ok()?;
        RigPanic::parse(&text)
    }

    /// The line the broker writes to the event log when it found the trigger.
    pub fn armed_line(&self) -> String {
        format!(
            "purge-broker (rig build): {PANIC_FILE} read: the window's thread panics {} ms after dialog {} is on screen",
            self.after_shown.as_millis(),
            self.dialog
        )
    }

    /// When the window's thread must panic, for the dialog the window counted as its `nth` (0: not
    /// on screen yet), on screen since `opened`: `None` when it is another dialog.
    pub fn due(&self, nth: u32, opened: Instant) -> Option<Instant> {
        (nth == self.dialog).then(|| opened + self.after_shown)
    }
}

/// The panic itself, on the window's thread.
#[cold]
pub fn panic_now(nth: u32) -> ! {
    panic!("{PANIC_MESSAGE}: dialog {nth}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_holds_exactly_the_two_numbers_in_range() {
        assert_eq!(
            RigPanic::parse(r#"{"dialog": 1, "after_shown_ms": 20000}"#),
            Some(RigPanic {
                dialog: 1,
                after_shown: Duration::from_secs(20)
            })
        );
        assert_eq!(
            RigPanic::parse(r#"{"after_shown_ms":0,"dialog":1000}"#).map(|r| r.dialog),
            Some(1000)
        );
        for bad in [
            "",
            "1",
            "[]",
            "{}",
            r#"{"dialog": 1}"#,
            r#"{"after_shown_ms": 5}"#,
            r#"{"dialog": 0, "after_shown_ms": 5}"#,
            r#"{"dialog": 1001, "after_shown_ms": 5}"#,
            r#"{"dialog": -1, "after_shown_ms": 5}"#,
            r#"{"dialog": 1.5, "after_shown_ms": 5}"#,
            r#"{"dialog": "1", "after_shown_ms": 5}"#,
            r#"{"dialog": 1, "after_shown_ms": 600001}"#,
            r#"{"dialog": 1, "after_shown_ms": 5, "more": 1}"#,
            r#"{"dialog": 1, "after_shown_ms": 5} trailing"#,
        ] {
            assert_eq!(RigPanic::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn it_is_due_for_its_dialog_only() {
        let rig = RigPanic {
            dialog: 2,
            after_shown: Duration::from_millis(1500),
        };
        let t0 = Instant::now();
        assert_eq!(rig.due(0, t0), None, "not on screen yet");
        assert_eq!(rig.due(1, t0), None);
        assert_eq!(rig.due(3, t0), None);
        assert_eq!(rig.due(2, t0), Some(t0 + Duration::from_millis(1500)));
    }

    /// A file a user can write is no trigger, however well it reads: a temporary directory of the
    /// user running the tests is not admin-only. Neither is a missing file.
    #[test]
    fn a_file_a_user_can_write_or_none_is_no_trigger() {
        let dir = std::env::temp_dir().join(format!("purge-rig-panic-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(RigPanic::read(&dir), None, "no file");
        std::fs::write(
            dir.join(PANIC_FILE),
            r#"{"dialog": 1, "after_shown_ms": 0}"#,
        )
        .unwrap();
        assert!(RigPanic::parse(&std::fs::read_to_string(dir.join(PANIC_FILE)).unwrap()).is_some());
        assert_eq!(RigPanic::read(&dir), None, "a user can write it");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_armed_line_names_the_file_and_the_numbers() {
        let rig = RigPanic {
            dialog: 1,
            after_shown: Duration::from_secs(45),
        };
        assert_eq!(
            rig.armed_line(),
            "purge-broker (rig build): rig-consent-panic.json read: the window's thread panics 45000 ms after dialog 1 is on screen"
        );
    }

    #[test]
    #[should_panic(expected = "the rig's consent panic (S-F): dialog 3")]
    fn the_panic_names_itself() {
        panic_now(3);
    }
}
