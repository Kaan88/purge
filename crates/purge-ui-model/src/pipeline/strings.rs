//! Every user-visible text of the pipeline models, word for word as the WinUI app had them (they were
//! reviewed): `UninstallPipeline.cs`, `RemovedLeftovers.cs` and `UninstallView.xaml.cs`.

// ---- shared bars ----------------------------------------------------------------------------------

/// Bar title: the launch reported a standard account.
pub const NOT_ADMIN_TITLE: &str = "Administrator permission is not available.";
/// Bar title: the broker did not start.
pub const CANNOT_START_TITLE: &str = "The administrator part could not start.";
/// Bar title: the broker answered an error.
pub const REFUSED_TITLE: &str = "The administrator part refused the request.";
/// Bar title: the broker's link ended.
pub const BROKER_ENDED_TITLE: &str = "The administrator part ended.";
/// Bar title: anything else.
pub const WENT_WRONG_TITLE: &str = "Something went wrong.";

// ---- the pipeline ---------------------------------------------------------------------------------

/// The page's guide line before anything ran.
pub const GUIDE: &str = "Purge records the program, runs the program's own uninstaller, checks that it is gone, then scans for what it left.";

/// Record step: the broker is starting.
pub const STARTING_BROKER: &str = "Starting the administrator part";
/// Record step: the launch was cancelled or declined.
pub const NOT_STARTED_NO_PERMISSION: &str = "Not started: administrator permission was not given";
/// Record step: a standard account.
pub const ADMIN_ACCOUNT_NEEDED: &str = "An administrator account is needed";
/// Record step: the broker did not start.
pub const BROKER_DID_NOT_START: &str = "The administrator part did not start";
/// Record step: the medium route's engine named the broker route.
pub const ROUTES_DISAGREE: &str = "The two parts disagree about the route";
/// Record step done, medium route.
pub const RECORDED_MEDIUM: &str = "Recorded; its uninstaller runs at your level";
/// Record step done, broker route.
pub const RECORDED_BROKER: &str = "Recorded by the administrator part";

/// Record step phase: the default line.
pub const PHASE_RECORDING: &str = "Recording what the program registered";
/// Record step phase: the snapshot before the uninstall.
pub const PHASE_SNAPSHOT: &str = "Taking a snapshot of this PC to compare with after the uninstall. This usually takes 10 to 20 seconds.";
/// Record step phase: the baseline.
pub const PHASE_BASELINE: &str = "Loading what a clean Windows looks like";
/// Record step phase: the inventory.
pub const PHASE_FINDING: &str = "Finding the program";

/// The route chip: broker.
pub const ROUTE_ADMIN: &str = "Administrator";
/// The route chip: medium.
pub const ROUTE_USER: &str = "This user's level";

/// Run step: waiting for the broker's dialog.
pub const WAITING_FOR_PROMPT: &str = "Waiting for the Purge security prompt. Nothing has run yet.";
/// Run step: medium route, quiet.
pub const RUNNING_QUIET: &str = "Running its quiet uninstaller";
/// Run step: medium route.
pub const RUNNING: &str = "Running its uninstaller";
/// Run step: the broker's dialog was declined.
pub const DECLINED_STEP: &str = "Not started: the security prompt was declined";
/// Run step: wrong route.
pub const WRONG_PART_STEP: &str = "The wrong part was asked";

/// Run step while the broker's dialog is up.
pub fn consent_shown(code: &str) -> String {
    format!("Confirm in the Purge security prompt (code {code}). Nothing has run yet.")
}

/// Check step: gone.
pub const CONFIRMED_GONE: &str = "Confirmed gone";
/// Check step: not gone.
pub const PARTS_REMAIN: &str = "Some parts remain";
/// Check step: not gone yet because the uninstaller scheduled removal after a restart.
pub const PARTS_REMAIN_REBOOT: &str = "Removal finishes after restart";
/// Check step after a failed broker run, when the cleanup is forced.
pub const NOT_CHECKED_FAILED: &str = "Not checked: the uninstaller failed";
/// Post-exit ARP grace wait: action button to end the wait early.
pub const ACTION_STOP_WAITING: &str = "Stop waiting";
/// Post-exit ARP grace wait: stepper detail once "Stop waiting" was clicked.
pub const STOPPING_WAIT: &str = "Stopping wait\u{2026}";
/// Post-exit ARP grace wait: status line in the waiting banner.
pub const WAIT_ARP_BANNER: &str =
    "Uninstaller finished \u{b7} waiting for Windows to update its list";
/// Post-exit ARP grace wait: hint beside "Stop waiting".
pub const WAIT_ARP_HINT: &str = "You can stop waiting to check for leftovers now.";
/// Post-exit ARP grace wait: text shown after "Stop waiting" is clicked.
pub const WAIT_ARP_STOPPING: &str = "Stopping the wait and checking what is left\u{2026}";
/// Post-exit ARP grace wait: plain line shown when `uninstall.stop_wait` could not stop the wait
/// (send failure, older server error, or `stopped: false`).
pub const STOP_WAIT_CONTINUED: &str = "Could not stop waiting; the wait continues.";
/// Run log line when the server confirms "Stop waiting".
pub const LOG_STOP_WAITING: &str =
    "Stopped waiting for Windows to update the installed programs list.";
/// Find step running.
pub const LOOKING_FOR_LEFTOVERS: &str = "Looking for what it left";
/// Ready step.
pub const READY_FOR_REVIEW: &str = "Ready for review";

/// The confirm dialog's steps.
pub fn confirm_steps(medium: bool) -> Vec<String> {
    vec![
        "Record what the program registered".into(),
        if medium {
            "Run its uninstaller at your level".into()
        } else {
            "Run its uninstaller as administrator".into()
        },
        "Check that it is gone".into(),
        "Find its leftovers".into(),
        "Review the list before anything moves".into(),
    ]
}

/// Bar: the confirm dialog said Not now.
pub const CANCELLED_TITLE: &str = "Uninstall cancelled.";
/// Bar: the confirm dialog said Not now.
pub const CANCELLED_MESSAGE: &str = "Nothing was changed. The program was only recorded.";
/// Bar: the launch was cancelled or declined.
pub const NOT_GIVEN_TITLE: &str = "Administrator permission was not given.";
/// Bar: "Not now" at Purge's explanation.
pub const NOT_GIVEN_NOT_NOW: &str =
    "Not started: you chose Not now, so Purge did not ask Windows. Nothing was changed.";
/// Bar: No at the Windows prompt.
pub const NOT_GIVEN_PROMPT_CANCELLED: &str =
    "Not started: the Windows prompt was cancelled. Nothing was changed.";
/// Bar: the broker's dialog was declined.
pub const DECLINED_TITLE: &str = "You declined in the Purge security prompt.";
/// Bar: the broker's dialog was declined.
pub const DECLINED_MESSAGE: &str =
    "Nothing was run. The program was only recorded. You can ask again.";
/// Bar: still installed.
pub const STILL_INSTALLED_TITLE: &str = "The program is still installed.";
/// Bar: still installed.
pub const STILL_INSTALLED_MESSAGE: &str = "The broker's own check found parts of it. The leftover scan runs in the forced mode until you say so.";
/// Bar: the uninstaller failed.
pub const UNINSTALLER_FAILED_TITLE: &str = "The uninstaller failed.";
/// Bar: wrong route.
pub const WRONG_PART_TITLE: &str = "The wrong part was asked to run this.";
/// Bar: a restart.
pub const RESTART_TITLE: &str = "A restart is needed.";
/// Bar: a restart.
pub const RESTART_MESSAGE: &str = "The uninstaller asked Windows to finish after the next restart. Purge does not restart the PC.";
/// Bar: the uninstaller exited with the ARP entry still present and scheduled removal for reboot.
pub const REBOOT_FINISHES_TITLE: &str = "The uninstaller finishes after a restart.";
/// Bar: reboot-pending removal message.
pub const REBOOT_FINISHES_MESSAGE: &str = "Windows will finish removing this program after the next restart. Purge does not restart the PC, and checks what is left in forced mode meanwhile.";
/// Bar: cancelled.
pub const STOPPED_TITLE: &str = "Uninstall stopped.";
/// Bar: cancelled.
pub const STOPPED_MESSAGE: &str = "Nothing more will run until you retry.";
/// The bar's message when an idle run's broker session was ended (another page took it).
pub const BROKER_ENDED_IDLE: &str = "It was closed while this uninstall waited.";
/// The link error of a step that needs the broker after its session ended.
pub const BROKER_NOT_RUNNING: &str = "The administrator part is not running.";
/// After the broker link's sentence.
pub const BROKER_ENDED_TAIL: &str = " Purge can start it again and record the program again.";
/// Bar title: the engine's link ended.
pub const ENGINE_ENDED_TITLE: &str = "Purge's engine ended.";
/// After the engine link's sentence.
pub const ENGINE_ENDED_TAIL: &str =
    " Restart Purge; the program's own uninstaller may already have run.";
/// Bar title: the engine answered an error.
pub const ENGINE_REFUSED_TITLE: &str = "The engine refused the request.";
/// The prepare answered no program.
pub const NO_PROGRAM_RECORDED: &str = "The administrator part recorded no program.";

/// Bar: the uninstaller failed, with the forced cleanup offered.
pub fn uninstaller_failed(exit_code: Option<u32>) -> String {
    let code = exit_code
        .map(|c| format!("The uninstaller ended with exit code {c}. "))
        .unwrap_or_default();
    format!(
        "{code}You can run the forced cleanup: Purge scans for what the program left and leaves the list for you to review, with nothing pre-selected. Or run the uninstaller again."
    )
}

/// Bar: wrong route; `broker` is the route the program belongs to.
pub fn wrong_part(broker: bool) -> String {
    let place = if broker {
        "the administrator part"
    } else {
        "the user's level"
    };
    format!(
        "The program's uninstaller belongs to {place}. Nothing ran; Purge refuses a program of the other route."
    )
}

// ---- the "removed outside Purge" check --------------------------------------------------------------

/// The group's header.
pub fn removed_header(count: usize, max_shown: usize, live: bool) -> String {
    let more = if count > max_shown {
        format!(" (showing {max_shown})")
    } else {
        String::new()
    };
    format!(
        "REMOVED OUTSIDE PURGE · {count}{more}{}",
        if live { "" } else { "   SAMPLE DATA" }
    )
}

/// Progress before the scan's first phase.
pub const REMOVED_SCAN_STARTING: &str = "Starting the scan";
/// Bar: the check was stopped.
pub const REMOVED_STOPPED_TITLE: &str = "Check stopped.";
/// Bar: the check was stopped.
pub const REMOVED_STOPPED_MESSAGE: &str = "Nothing was changed.";
/// After the broker link's sentence.
pub const REMOVED_LINK_TAIL: &str = " Nothing was changed; you can check again.";
/// Bar: the launch was cancelled or declined.
pub const REMOVED_NOT_GIVEN_TITLE: &str = "Not checked: administrator permission was not given.";
/// Bar: "Not now" at Purge's explanation.
pub const REMOVED_NOT_NOW_MESSAGE: &str =
    "You chose Not now, so Purge did not ask Windows. Nothing was changed.";
/// Bar: No at the Windows prompt.
pub const REMOVED_PROMPT_CANCELLED_MESSAGE: &str =
    "The Windows prompt was cancelled. Nothing was changed.";
/// Bar: no record after an approved prompt.
pub const NO_RECORD_MESSAGE: &str = "Nothing was scanned or changed.";

/// Bar title: no record after an approved prompt.
pub fn no_record_title(program_name: &str) -> String {
    format!(
        "Purge has no record of {}.",
        if program_name.is_empty() {
            "this program"
        } else {
            program_name
        }
    )
}

// ---- the Uninstall page -----------------------------------------------------------------------------

/// The stepper's titles, in step order.
pub const STEP_TITLES: [&str; 5] = [
    "Record what it registered",
    "Run its own uninstaller",
    "Check that it is gone",
    "Find its leftovers",
    "Ready for review",
];

/// The run log's line when Windows approved the administrator part for this run.
pub const LOG_ELEVATION_APPROVED: &str = "Windows approved elevation for this run.";

/// The run log's line once the record step is in (mockup rev 4: "Purge recorded 412 installation
/// entries.").
pub fn log_recorded(n: u64) -> String {
    if n == 1 {
        "Purge recorded 1 installation entry.".to_owned()
    } else {
        format!("Purge recorded {n} installation entries.")
    }
}

/// The stepper's "Installer data" line: what the record step read of the uninstaller.
pub fn installer_data(quiet: bool, signed: bool) -> String {
    format!(
        "{} · {}",
        if quiet {
            "Quiet uninstaller"
        } else {
            "Interactive uninstaller"
        },
        if signed { "signed" } else { "not signed" }
    )
}

/// A step's state in the run log's words, for a step that reports no line of its own.
pub fn step_state_word(state: super::StepState) -> &'static str {
    match state {
        super::StepState::Pending => "not started",
        super::StepState::Active => "started",
        super::StepState::Done => "done",
        super::StepState::Warning => "done, with a warning",
        super::StepState::Failed => "failed",
        super::StepState::Skipped => "skipped",
    }
}

/// The glyph of a done step.
pub const GLYPH_DONE: &str = "\u{2713}";
/// The glyph of the active step.
pub const GLYPH_ACTIVE: &str = "\u{25CF}";
/// The glyph of a warning step.
pub const GLYPH_WARNING: &str = "\u{0021}";
/// The glyph of a failed step.
pub const GLYPH_FAILED: &str = "\u{00D7}";
/// The glyph of a pending step.
pub const GLYPH_PENDING: &str = "\u{25CB}";

/// The tooltip (and bar) of an action that waits for a removed program's leftovers check.
pub const CHECK_RUNNING_HINT: &str =
    "A leftovers check is running on the Programs page. Try again when it has finished.";
/// The bar while that check runs.
pub const WAITING_FOR_CHECK_TITLE: &str = "Waiting for a leftovers check.";

/// The subtitle with nothing started.
pub const NOTHING_RUNNING: &str = "Nothing is running";
/// The program card with nothing started.
pub const NO_PROGRAM_SELECTED: &str = "No program selected";
/// The route chip before the route is known.
pub const ROUTE_WAITING: &str = "Waiting";
/// Route detail: nothing started.
pub const ROUTE_PICK: &str = "Pick a program in Programs and choose Uninstall.";
/// Route detail: the launch was cancelled or declined.
pub const ROUTE_NOT_GIVEN: &str = "Not started: administrator permission was not given.";
/// Route detail: the launch runs.
pub const ROUTE_ASKING: &str = "Purge is asking for administrator permission.";
/// Route detail: the record runs.
pub const ROUTE_RECORDING: &str = "Purge is recording the program.";
/// Route detail: not started.
pub const ROUTE_NOT_STARTED: &str = "Not started.";

/// Route detail once the route is known.
pub fn route_detail(route: &str, ran: bool) -> String {
    // "as administrator", "at this user's level" (UI_TODO 2026-12-04 step 4 item 3: it said
    // "ran at administrator").
    let route = if route == ROUTE_ADMIN {
        "as administrator".to_owned()
    } else {
        format!("at {}", route.to_lowercase())
    };
    if ran {
        format!("Its uninstaller ran {route}.")
    } else {
        format!("Its uninstaller will run {route}.")
    }
}

/// The signer line.
pub fn signer_text(signer: Option<&str>) -> String {
    match signer {
        Some(s) if !s.is_empty() => format!("Signed by {s}"),
        _ => "No signature Purge can name.".into(),
    }
}

/// The quiet note before the program is recorded.
pub const QUIET_NOTE_UNKNOWN: &str = "Purge reads whether this program has a quiet uninstaller when it records it. Quiet mode is used when it has one.";
/// The quiet note with a quiet uninstaller.
pub const QUIET_NOTE_AVAILABLE: &str = "Quiet mode skips the program's own dialogs. Purge never answers \"Keep my settings?\" for you.";
/// The quiet note without one.
pub const QUIET_NOTE_NONE: &str =
    "This program names no quiet uninstaller, so its own dialogs will appear.";

/// The restore-point choices, in [`purge_rpc::methods::RestorePoint`] order (Off, HighRisk, Always).
pub const RESTORE_POINT_CHOICES: [&str; 3] = ["Off", "High-risk changes only (default)", "Always"];

/// The running card.
pub fn running_text(names: &[String], processes: usize) -> String {
    let what = if names.is_empty() {
        "A program".to_owned()
    } else {
        names.join(", ")
    };
    let running = if processes == 1 {
        " is still running".to_owned()
    } else {
        format!(" ({processes} processes) is still running")
    };
    // An observation that blocks nothing: the vendor uninstaller usually closes its own program.
    format!(
        "{what}{running} from the program's folder. Its uninstaller may close it. Save any open work."
    )
}

/// The footer with nothing started is [`GUIDE`]; this is the footer once the scan is in.
pub const FOOTER_READY: &str = "The scan is in. The leftovers page shows what Purge found; nothing moves until you confirm there.";
/// The footer while the pipeline runs.
pub const FOOTER_RUNNING: &str =
    "Purge moves nothing to quarantine until you confirm the list on the leftovers page.";

/// Bar action: forced cleanup.
pub const ACTION_FORCE: &str = "Run forced cleanup";
/// Bar action: retry after a cancelled or declined prompt.
pub const ACTION_TRY_AGAIN: &str = "Try again";
/// Bar action: retry after a failure.
pub const ACTION_RETRY: &str = "Retry";
/// Bar action: start over.
pub const ACTION_START_OVER: &str = "Start over";
/// Bar action: the scan the user is asked about (M4 F7).
pub const ACTION_FIND_LEFTOVERS: &str = "Find leftovers";
/// The title of the bar that waits for "Find leftovers".
pub const ASK_TITLE: &str = "The uninstaller has finished.";
/// Its message.
pub const ASK_MESSAGE: &str = "Purge has not looked for leftovers yet: you chose to be asked. Choose Find leftovers within ten minutes, before the administrator part ends; another uninstall started first drops this one's leftovers.";
/// The Find leftovers step's line while it waits.
pub const WAITS_FOR_FIND: &str = "Waiting for you: choose Find leftovers.";
/// The footer while it waits.
pub const FOOTER_ASK: &str =
    "Nothing has been moved. Purge looks for leftovers when you choose Find leftovers.";
/// The administrator part ended while the scan waited for the user.
pub const ENDED_BEFORE_LEFTOVERS: &str =
    "The administrator part ended before the leftovers were looked for. Nothing was moved.";
/// Bar action: show the held or handed scan.
pub const ACTION_SHOW_LEFTOVERS: &str = "Show leftovers";

/// Bar title: a scan waits for the Leftovers page.
pub const HELD_TITLE: &str = "The scan is ready.";

/// Bar message: a scan waits for the Leftovers page.
pub fn held_message(changing: bool) -> String {
    let why = if changing {
        "The Leftovers page is still applying another change, so this scan waits here and opens there when that change has finished. "
    } else {
        "The Leftovers page has finished its change and shows its outcome, so this scan waits until you show it there. "
    };
    format!(
        "{why}It is kept for about 10 minutes; after that, start the uninstall again. Nothing was moved."
    )
}

/// Bar title: the held scan went to the Leftovers page while the user was elsewhere.
pub const HANDED_TITLE: &str = "The scan is on the Leftovers page.";

/// Bar message: the held scan went to the Leftovers page.
pub fn handed_message(name: &str) -> String {
    format!(
        "The Leftovers page finished its change, so the scan of {name} went there. Nothing was moved."
    )
}

/// Bar title: a held scan was closed.
pub const DROPPED_TITLE: &str = "The waiting scan was closed.";

/// Bar message: a held scan was closed.
pub fn dropped_message(name: &str, rerun: bool) -> String {
    if rerun {
        format!(
            "The uninstall of {name} ran again, so its scan that waited for the Leftovers page was closed. Nothing was moved."
        )
    } else {
        format!(
            "A new uninstall started, so the scan of {name} that waited for the Leftovers page was closed. Nothing was moved."
        )
    }
}

/// A held scan's program when it has no name.
pub const THE_LAST_PROGRAM: &str = "the last program";

/// Why "Uninstall next" waits: a step runs.
pub const NEXT_WAITS_STEP: &str = "Waits until this program's step has finished.";
/// Why "Uninstall next" waits: a review is open (starting the next would orphan it).
pub const NEXT_WAITS_REVIEW: &str =
    "Waits until this review is done: move the selected items or skip the review.";
/// Why "Uninstall next" waits: the Leftovers page changes.
pub const NEXT_WAITS_LEFTOVERS: &str = "Waits until the Leftovers page has finished its change.";
/// Why "Uninstall next" waits: a scan is held.
pub const NEXT_WAITS_HELD: &str = "Waits until this program's scan has gone to the Leftovers page.";

/// Why "Uninstall next" waits: "Pause after this one" holds the queue.
pub const NEXT_WAITS_PAUSED: &str = "The queue is paused. Choose Resume queue to go on.";

/// The run header's actions (mockup rev 4 `running`).
pub const PAUSE_QUEUE: &str = "Pause after this one";
/// "Pause after this one" once chosen.
pub const RESUME_QUEUE: &str = "Resume queue";
/// The subtle header action that drops the programs after this one.
pub const CANCEL_REMAINING: &str = "Cancel remaining\u{2026}";
/// Its confirmation's title.
pub const CANCEL_REMAINING_TITLE: &str = "Cancel the remaining queue?";
/// Its confirmation's primary.
pub const CANCEL_REMAINING_OK: &str = "Cancel remaining";

/// Its confirmation's body: the current uninstall finishes; the named programs leave the queue
/// (DESIGN_1_0: name the queued targets it drops).
pub fn cancel_remaining_body(names: &[String]) -> String {
    let who = match names {
        [] => "No program".to_owned(),
        [one] => one.clone(),
        more => {
            let (last, rest) = more.split_last().expect("two or more");
            format!("{} and {last}", rest.join(", "))
        }
    };
    format!("The current uninstall will finish. {who} will be removed from the queue.")
}

/// The run header's subtitle: where the queue is, and the one elevation this run saw (DESIGN_1_0:
/// never a promise for the batch).
pub fn run_subtitle(position: Option<(usize, usize)>, cancelled: bool, elevated: bool) -> String {
    let queue = if cancelled {
        Some("Remaining queue cancelled".to_owned())
    } else {
        position.map(|(i, n)| format!("{i} of {n} in the queue"))
    };
    match (queue, elevated) {
        (Some(q), true) => format!("{q} \u{b7} one admin prompt this run"),
        (Some(q), false) => q,
        (None, true) => "One admin prompt this run".to_owned(),
        (None, false) => String::new(),
    }
}

/// The Queue card's line for the program running now, by its step.
pub const NOW_RECORDING: &str = "Recording what it registered";
/// The uninstaller exited and Purge waits for Windows to update its installed list.
pub const NOW_WAITING_WINDOWS: &str = "Waiting for Windows";
/// The program's leftovers are scanned.
pub const NOW_SCANNING: &str = "Scanning for leftovers";
/// The scan is in.
pub const NOW_REVIEW: &str = "Leftovers review";
/// Before its run, or after a stop.
pub const NOW_WAITING: &str = "Waiting for you";

/// The Next card's line.
pub fn next_text(name: &str, position: usize, count: usize) -> String {
    format!("Next: {name} ({position} of {count}).")
}

/// The Next card's detail.
pub const NEXT_DETAIL: &str = "It gets its own confirmation, prompts and leftover scan. Review this program's leftovers first if you like; the next one starts only when you choose.";

/// The next program without a name, in a sentence.
pub const THE_NEXT_PROGRAM: &str = "the next program";
/// The next program without a name, at the start of a line.
pub const THE_NEXT_PROGRAM_CAP: &str = "The next program";

/// The confirm dialog: its title.
pub fn confirm_title(name: &str) -> String {
    format!("Uninstall {name}?")
}

/// The confirm dialog's texts.
pub mod confirm {
    /// Above the steps.
    pub const PURGE_WILL: &str = "Purge will:";
    /// The command's label.
    pub const COMMAND: &str = "Command";
    /// The command shown with the quiet switch off when the program's own (interactive) command
    /// is not known.
    pub const COMMAND_NOT_KNOWN: &str =
        "The program's own uninstall command is not known; only its quiet command is.";
    /// The quiet switch's accessible name.
    pub const QUIET_SWITCH_NAME: &str = "Use quiet mode when available";
    /// The quiet row with a quiet uninstaller.
    pub const USE_QUIET: &str = "Use quiet mode";
    /// The quiet row without one.
    pub const NO_QUIET: &str = "This program has no quiet uninstaller";
    /// Below the quiet row without a quiet command.
    pub const OWN_DIALOGS: &str = "Its own dialogs will appear.";
    /// The restore-point box's accessible name.
    pub const RESTORE_NAME: &str = "Restore point at the cleanup step";
    /// The restore-point box's label.
    pub const RESTORE_LABEL: &str = "Restore point for the cleanup step";
    /// The dialog's last line.
    pub const CONFIRM_LEFTOVERS: &str =
        "Purge moves nothing to quarantine until you confirm the leftovers list.";
    /// The primary button.
    pub const UNINSTALL: &str = "Uninstall";
    /// The close button (the default).
    pub const NOT_NOW: &str = "Not now";
    /// The secondary button, with running processes.
    pub const CHECK_AGAIN: &str = "Check again";

    /// Below the quiet row with a quiet command. The command itself is shown once, in the
    /// command box above, and follows the switch (DESIGN_1_0 step 2: "the exact active command
    /// once"; audit 33: no second quiet copy).
    pub const QUIET_LINE: &str =
        "With quiet mode on, the command above is its quiet uninstaller's: no dialogs of its own.";

    /// The running processes line: an observation that blocks nothing (DESIGN_1_0 step 2). The
    /// vendor uninstaller usually closes its own program; Purge's Uninstall step leaves that to
    /// it.
    pub fn still_running(names: &[String]) -> String {
        match names {
            [] => String::new(),
            [one] => {
                format!("{one} is still open. Its uninstaller may close it. Save any open work.")
            }
            more => {
                let (last, rest) = more.split_last().expect("two or more");
                format!(
                    "{} and {last} are still open. Its uninstaller may close them. Save any open work.",
                    rest.join(", ")
                )
            }
        }
    }
}

// ---- forced removal (M4 F1, F2; docs/M4_PLAN.md package M4-FORCE-UI) -------------------------------

/// The glyph of a skipped step.
pub const GLYPH_SKIPPED: &str = "\u{2212}";

/// Why a program's uninstaller cannot run: the entry registers no command.
pub const NO_UNINSTALLER_REGISTERED: &str = "No uninstaller is registered.";
/// Why a program's uninstaller cannot run: the command names a file that is gone.
pub const UNINSTALLER_MISSING: &str = "Its uninstaller is missing.";

/// The sentence for a broker's [`purge_rpc::methods::UninstallerState`]; empty for one that can run.
pub fn no_uninstaller_reason(state: purge_rpc::methods::UninstallerState) -> &'static str {
    use purge_rpc::methods::UninstallerState as U;
    match state {
        U::Present => "",
        U::NoCommand => NO_UNINSTALLER_REGISTERED,
        U::FileMissing => UNINSTALLER_MISSING,
    }
}

/// Bar title: an Uninstall of a program whose uninstaller cannot run.
pub const NO_UNINSTALLER_TITLE: &str = "Its uninstaller cannot run.";
/// Bar message after the reason.
pub const NO_UNINSTALLER_TAIL: &str =
    "Nothing was run. Force remove lists what it left, with nothing ticked for you.";
/// The bar's button that opens the force-remove dialog.
pub const ACTION_FORCE_REMOVE: &str = "Force remove…";

/// The force-remove dialog's title for a program.
pub fn force_title(program_name: &str) -> String {
    if program_name.is_empty() {
        "Force remove this program?".to_owned()
    } else {
        format!("Force remove {program_name}?")
    }
}
/// The folder dialog's title.
pub const FORCE_FOLDER_TITLE: &str = "Force remove a folder";
/// What a program's forced removal does.
pub const FORCE_TEXT: &str = "Purge records what the program registered and does not run its uninstaller. \
     It then lists what it finds with nothing ticked: you tick what goes to quarantine, and you can put it all back.";
/// What a folder's forced removal does.
pub const FORCE_FOLDER_TEXT: &str = "For a program that has no uninstaller, such as a portable app. Purge reads the folder \
     and lists it and what the program left elsewhere, with nothing ticked: you tick what goes to quarantine, and you can put it all back.";
/// The folder field's label (and accessible name).
pub const FORCE_PATH_LABEL: &str = "Folder to force remove";
/// The folder field's placeholder.
pub const FORCE_PATH_PLACEHOLDER: &str = r"For example D:\PortableApps\Tool";
/// The mandatory tick box.
pub const FORCE_UNDERSTAND: &str = "I understand that this skips the program's own uninstaller and that nothing will be ticked for me";
/// The primary button.
pub const FORCE_PRIMARY: &str = "Force remove";
/// The Assistant's entry into the forced-scan review.
pub const FORCE_ASSIST_SCAN_TEXT: &str = "Purge lists program files and possible leftovers for review. The scan runs no uninstaller and removes nothing. To remove anything, tick the items you choose in the review and confirm the cleanup.";
/// The close button.
pub const FORCE_NOT_NOW: &str = "Not now";
/// The field is empty.
pub const FORCE_PATH_EMPTY: &str = "Type the folder to force remove.";
/// The field does not hold a local folder path (checked before anything is sent).
pub const FORCE_PATH_NOT_LOCAL: &str =
    r"Type a folder on a drive of this PC, such as D:\PortableApps\Tool.";

/// The stepper of a program's forced removal: step 2 is skipped, never failed.
pub const FORCE_STEP_TITLES: [&str; 5] = [
    "Record what it registered",
    "Uninstaller not run (forced removal)",
    "Check that it is gone",
    "Find its leftovers",
    "Ready for review",
];
/// The short names of those steps (D2's strip).
pub const FORCE_STEP_SHORT: [&str; 5] = [
    "Record",
    "Not run",
    "Not checked",
    "Find leftovers",
    "Ready",
];
/// The stepper of a folder's forced removal.
pub const FOLDER_STEP_TITLES: [&str; 2] = ["Reading the folder", "Finding leftovers"];
/// Their short names.
pub const FOLDER_STEP_SHORT: [&str; 2] = ["Read folder", "Find leftovers"];
/// The short names of an uninstall's steps (D2's strip).
pub const STEP_SHORT: [&str; 5] = [
    "Record",
    "Uninstaller",
    "Check gone",
    "Find leftovers",
    "Ready",
];

/// Step 2 of a forced removal.
pub const FORCE_NOT_RUN: &str = "Skipped: you chose a forced removal";
/// Step 3 of a forced removal.
pub const FORCE_NOT_CHECKED: &str = "Skipped: its uninstaller was not run";
/// Step 1 of a folder: the broker checks it before it reads anything.
pub const FOLDER_CHECKING: &str = "Checking that Purge may force remove this folder";
/// Step 1 of a folder that was refused.
pub fn folder_refused_step(message: &str) -> String {
    format!("Refused: {message}")
}
/// Step 1 of a folder while the broker's side is not built.
pub const FOLDER_NOT_AVAILABLE_STEP: &str = "Not started: not available yet in this version";

/// Bar title: the broker refused the folder.
pub const FOLDER_REFUSED_TITLE: &str = "Purge cannot force remove this folder.";
/// Bar title: the broker's side of the forced removal is not built yet.
pub const NOT_AVAILABLE_TITLE: &str = "Not available yet.";

/// A refusal's sentence when the broker gave no message, by its reason code.
pub fn refusal_text(refused: &purge_rpc::methods::PathRefusal) -> String {
    use purge_rpc::methods::PathRefusal as R;
    match refused {
        R::DenyListed => "This is a Windows folder.".to_owned(),
        R::OtherApp { name } => {
            format!("This folder belongs to {name}, which is installed. Use Uninstall.")
        }
        R::KnownFolder => {
            "A folder of yours, such as Documents, cannot be force removed.".to_owned()
        }
        R::NotAFolder => "This is not a folder on this PC.".to_owned(),
        R::NotCanonical => "Type the folder's full name as Windows shows it.".to_owned(),
    }
}

/// The route detail of a forced removal.
pub const FORCE_ROUTE: &str = "Forced removal: Purge does not run an uninstaller.";
/// The footer of a forced removal.
pub const FORCE_FOOTER: &str = "A forced removal ticks nothing for you. Purge lists what it finds; you choose on the next page.";
/// The subtitle's suffix of a forced removal.
pub const FORCE_SUBTITLE: &str = "forced removal";
/// The quiet note of a forced removal: there is nothing to run quietly.
pub const FORCE_QUIET_NOTE: &str =
    "A forced removal runs no uninstaller, so there is no quiet mode.";
/// The side note of a forced removal.
pub const FORCE_SIDE_NOTE: &str = "A forced removal runs nothing and removes nothing by itself: you tick what goes to quarantine on the next page.";
