//! Every user-visible string of the Leftovers page, word for word the WinUI app's
//! (`LeftoversModel.cs`, `LeftoversRow.cs`, `LeftoversView.xaml.cs`), in one place.

#![allow(missing_docs)]

use purge_model::exec::session::{Locker, LockerAction, LockerDisposition};
use purge_rpc::methods::LockerOffer;
use purge_rpc::methods::{DeleteAfter, DeleteAfterOutcome};

/// Heading of the Leftovers holder decision (the generic form).
pub const LOCKER_TITLE: &str = "These programs are using items you picked";

/// The holder choice's heading, by how many holders there are (mockup rev 4: "Firefox is using a
/// selected file").
pub fn locker_title(offers: &[LockerOffer]) -> String {
    match offers {
        [one] => format!("{} is using a selected file", one.locker.name),
        [] => LOCKER_TITLE.to_owned(),
        more => format!("{} programs are using selected files", more.len()),
    }
}

/// The page's subtitle while the holder choice is open (audit 23).
pub const LOCKER_SUBTITLE: &str = "Choose how to handle files that are in use";
/// The holder choice's line under its heading.
pub const LOCKER_SAVE_WORK: &str = "Save open work before closing a program that holds a file.";
/// Its facts' labels and the restart fact.
pub const LOCKER_HOLDER: &str = "Holder";
pub const LOCKER_HOLDERS: &str = "Holders";
pub const LOCKER_AT_RESTART: &str = "At restart";
pub const LOCKER_RESTART_FACT: &str =
    "Free items move now. Eligible locked files are scheduled for the next Windows restart.";
/// The link back to the review: no request is sent.
pub const BACK_TO_REVIEW: &str = "Back to review";

/// A holder as the choice's fact names it: "Firefox Update Service · service".
pub fn locker_fact(offer: &LockerOffer) -> String {
    let kind = if offer.locker.service.is_some() {
        "service"
    } else {
        "program"
    };
    match &offer.refusal {
        Some(why) => format!(
            "{} \u{b7} {kind} \u{b7} stays open: {why}",
            offer.locker.name
        ),
        None => format!("{} \u{b7} {kind}", offer.locker.name),
    }
}
/// Default Leftovers choice, followed by the broker's confirmation.
pub const CLOSE_LOCKERS: &str = "Close them and move";
/// Leave running programs alone and use the restart fallback where possible.
pub const REBOOT_LOCKERS: &str = "Move at the next restart instead";
/// What to expect from the two choices.
pub const LOCKER_DETAIL: &str = "Save any open work before closing programs. Purge can move items that are free now and schedule eligible locked files for the next restart.";

fn locker_name(locker: &Locker) -> String {
    match &locker.service {
        Some(service) => format!("{} (service {service})", locker.name),
        None => format!("{} (PID {})", locker.name, locker.pid),
    }
}

/// Names one holder and tells the user if it is protected.
pub fn locker_offer(offer: &LockerOffer) -> String {
    let name = locker_name(&offer.locker);
    match &offer.refusal {
        Some(why) => format!("{name} will stay open. {why}."),
        None => name,
    }
}

/// Closure results shared by Leftovers and History.
pub fn locker_outcomes(actions: &[LockerAction]) -> Vec<String> {
    let closed = actions
        .iter()
        .filter(|action| {
            matches!(
                action.disposition,
                LockerDisposition::Graceful | LockerDisposition::Forced
            )
        })
        .count();
    let mut lines = Vec::new();
    if closed > 0 {
        lines.push(format!(
            "Closed {closed} {}",
            if closed == 1 {
                "program or service"
            } else {
                "programs and services"
            }
        ));
    }
    lines.extend(actions.iter().map(|action| {
        let name = locker_name(&action.locker);
        match &action.disposition {
            LockerDisposition::Graceful => format!("{name} closed gracefully."),
            LockerDisposition::Forced => format!("{name} closed during the forced pass."),
            LockerDisposition::NotClosed { reason } => {
                format!("{name} was not confirmed closed. {reason}.")
            }
            LockerDisposition::Unresolved { reason } => {
                format!("Closure of {name} is unresolved. {reason}.")
            }
            LockerDisposition::Attempting { .. } | LockerDisposition::Interrupted { .. } => {
                format!("Closure of {name} was interrupted before Purge could confirm it closed.")
            }
        }
    }));
    lines
}

// ---- The move -------------------------------------------------------------------------------

/// The tick box of "delete after".
pub const DELETE_AFTER_TEXT: &str = "Delete files after moving to quarantine";

/// What the tick box means, for its tooltip.
pub const DELETE_AFTER_HELP: &str = "Purge still moves the items to quarantine first, so the move is checked and recorded as always. \
     Then a second security prompt names the quarantined files and asks whether to delete them for good. \
     Deleted files cannot be put back. Registry changes keep their backups and can still be undone.";

/// The footer line instead of its one-prompt hint while "delete after" is ticked.
pub const TWO_PROMPTS_HINT: &str = "Two security prompts: the move, then permanent file deletion";
pub const ONE_PROMPT_HINT: &str = "You\u{2019}ll confirm in the Purge security prompt";
pub const SAMPLE_HINT: &str = "Sample data: nothing can be moved";
pub const SAMPLE_MOVE_TIP: &str = "Sample data: nothing can be moved.";

pub fn move_text(delete_after: bool, selected: usize) -> String {
    match (delete_after, selected) {
        (true, n) => format!("Move {n}, then delete files…"),
        (false, 1) => "Move 1 item to quarantine…".into(),
        (false, n) => format!("Move {n} items to quarantine…"),
    }
}

pub const NOTHING_MOVED_YET: &str = "Nothing has been moved yet.";
pub const PREPARING_PLAN: &str = "Preparing the plan…";
pub const CONFIRM_MOVE: &str = "Confirm in the Purge security prompt.";
pub const CONFIRM_MOVE_DETAIL: &str =
    "Nothing has been moved yet. The prompt names the items and shows the same code.";
pub const CONFIRM_MOVE_DETAIL_DELETE: &str = "Nothing has been moved yet. The prompt names the items and shows the same code. \
     It approves the move only; a second prompt then asks about deleting.";
pub const CONFIRM_DELETE: &str = "Confirm the delete in the second Purge security prompt.";
pub const CONFIRM_DELETE_DETAIL: &str =
    "The items are in quarantine. Nothing has been deleted yet.";
pub const MOVE_DECLINED: &str = "Nothing was moved: the prompt was cancelled.";
pub const MOVE_NOT_STARTED: &str = "The move was not started.";
pub const MOVE_NEVER_SENT: &str =
    "Nothing was moved: the administrator part had already ended, so the move never started.";
pub const MOVE_INTERRUPTED: &str = "The administrator part ended during the move. Purge cannot tell which items were moved. \
     Check History & undo before trying again; nothing is claimed here.";
pub const PLAN_REFUSED: &str = "The plan was refused.";

pub fn refused_some(refused: usize, chosen: usize) -> String {
    format!(
        "{refused} of {chosen} selected items cannot be quarantined; they are shown unticked. Nothing has been moved."
    )
}

// ---- The scan -------------------------------------------------------------------------------

pub const READING_SCAN: &str = "Reading the scan";
pub const STARTING_SCAN: &str = "Starting the scan";
pub const SCAN_NOT_LOADED: &str = "The scan was not loaded.";
pub const SCAN_CANCELLED: &str = "The scan was cancelled.";
pub const SHOW_LINK_ENDED: &str = "The administrator part ended before the scan could be shown. ";
pub const SCAN_LINK_ENDED: &str = "The administrator part ended before the scan finished. ";
pub const RESCAN_UNCHANGED: &str = "Scanned again. The list is unchanged; your ticks were kept.";

pub fn rescan_changed(new_items: usize, gone: usize, gone_ticked: usize) -> String {
    format!(
        "Scanned again. {new_items} new {}, {gone} gone ({gone_ticked} of them ticked); your ticks were kept by item id.",
        if new_items == 1 { "item" } else { "items" }
    )
}

// ---- Groups ---------------------------------------------------------------------------------

pub const GROUP_FILES: &str = "Files & folders";
pub const GROUP_REGISTRY: &str = "Registry";
pub const GROUP_ASSOCIATIONS: &str = "File associations & protocols";
pub const GROUP_SHELL: &str = "Shell & COM";
pub const GROUP_SERVICES: &str = "Services, tasks & other";
pub const GROUP_FIREWALL: &str = "Firewall rules";
pub const GROUP_PACKAGES: &str = "Packages";
pub const GROUP_PRIVACY: &str = "Privacy traces";
pub const GROUP_PROTECTED: &str = "Protected — never removed";
pub const GROUP_REPORT_ONLY: &str = "Report only — shown, never removed";

/// The eight list groups, in the order the list shows them.
pub const GROUP_ORDER: [&str; 8] = [
    GROUP_FILES,
    GROUP_REGISTRY,
    GROUP_ASSOCIATIONS,
    GROUP_SHELL,
    GROUP_SERVICES,
    GROUP_FIREWALL,
    GROUP_PACKAGES,
    GROUP_PRIVACY,
];

/// Why a group's box is disabled: nothing in it can be selected (mockup rev 4: "Protected items
/// cannot be selected").
pub fn group_tick_tip(kind: super::GroupKind) -> &'static str {
    match kind {
        super::GroupKind::Protected => "Protected items cannot be selected",
        super::GroupKind::ReportOnly => "Report-only items are shown, never removed",
        super::GroupKind::OtherUsers => "Other users' items are shown, never removed",
        _ => "Nothing in this group can be selected",
    }
}

/// Why a group's box is disabled when its rows each keep their own tick (user data, or
/// suggestions Purge never preselects; DESIGN_1_0 step 6).
pub const GROUP_TICK_OWN: &str = "Tick these items one by one: each keeps its own check";

/// A group of items without measured bytes: "1 entry", "4 entries" (mockup rev 4).
pub fn entries(n: usize) -> String {
    if n == 1 {
        "1 entry".to_owned()
    } else {
        format!("{n} entries")
    }
}

/// What a group box said when it showed hidden weak matches instead of ticking (mockup rev 4:
/// "Weak match revealed").
pub fn weak_revealed(n: usize) -> (String, String) {
    if n == 1 {
        (
            "Weak match revealed".to_owned(),
            "Review the newly visible item, then tick the group to include it.".to_owned(),
        )
    } else {
        (
            format!("{n} weak matches revealed"),
            "Review the newly visible items, then tick the group to include them.".to_owned(),
        )
    }
}

pub fn group_count(shown: usize, hidden: usize) -> String {
    if hidden > 0 {
        format!("{shown} ({hidden} hidden)")
    } else {
        shown.to_string()
    }
}

pub fn of_selected(checked: usize, all: usize) -> String {
    format!("{checked} of {all} selected")
}

pub fn of(checked: usize, all: usize) -> String {
    format!("{checked} of {all}")
}

pub const EXPAND_ALL: &str = "Expand all";
pub const COLLAPSE_ALL: &str = "Collapse all";

/// "Show weak matches (1)" while they are hidden, "Hide weak matches" while they show (mockup
/// rev 4: the count says what showing would add).
pub fn weak_button(showing: bool, weak: usize) -> String {
    if showing {
        "Hide weak matches".to_owned()
    } else {
        format!("Show weak matches ({weak})")
    }
}

// ---- Items ----------------------------------------------------------------------------------

pub const WHY_SAFE: &str = "Safe: nothing points to another installed app";
pub const WHY_LIKELY: &str = "Likely: matched by the app's own records";
pub const WHY_WEAK: &str = "Weak: the name matches only";
pub const WHY_PROTECTED: &str = "Protected: kept for information";
pub const WEAK_NOTE: &str = "Name matches only; never ticked for you.";
pub const CANNOT_QUARANTINE: &str = "Cannot be quarantined: ";
pub const SHARED_WITH: &str = "Shared with ";

pub const NEVER_REMOVED: &str = "Never removed";
pub const CANNOT_BE_QUARANTINED: &str = "Cannot be quarantined";
pub const TICKED: &str = "Ticked";
pub const NOT_TICKED: &str = "Not ticked";
pub const NEVER_REMOVES_IT: &str = "Purge never removes it";
pub const MOVED_RESTORABLE: &str = "Moved to quarantine, restorable from History & undo";
pub const NO_CONTENTS: &str = "—";

pub const BAND_PROTECTED: &str = "Protected";
pub const CANNOT_BE_TICKED: &str = "cannot be ticked";
pub const A11Y_TICKED: &str = "ticked";
pub const A11Y_NOT_TICKED: &str = "not ticked";
pub const A11Y_USER_DATA: &str = ", user data";

// ---- Footer and band chips ------------------------------------------------------------------

pub fn verdict(selected: usize, size: &str) -> String {
    format!(
        "{selected} {} · {size}",
        if selected == 1 { "item" } else { "items" }
    )
}

pub fn part(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

pub const FILE_ITEM: (&str, &str) = ("file item", "file items");
pub const REGISTRY_ITEM: (&str, &str) = ("registry item", "registry items");
pub const TASK_ITEM: (&str, &str) = ("task", "tasks");

/// The footer's primary with nothing ticked (mockup rev 4), disabled.
pub const SELECT_TO_MOVE: &str = "Select items to move";
/// The footer's Skip and its confirmation.
pub const SKIP: &str = "Skip";
pub const SKIP_TITLE: &str = "Skip this review?";
pub const SKIP_BODY: &str = "Leave the scan without moving any selected items.";
pub const SKIP_OK: &str = "Skip review";
/// "Always keep"'s confirmation (mockup rev 4).
pub const KEEP_ASK_TITLE: &str = "Always keep this item?";
pub const KEEP_ASK_BODY: &str =
    "It will be left out of future selections. Manage keep rules in Settings.";
/// The question's body naming the item: "{name} will be left out of future selections. …".
pub fn keep_ask_body(name: &str) -> String {
    if name.is_empty() {
        return KEEP_ASK_BODY.to_owned();
    }
    format!("{name} will be left out of future selections. Manage keep rules in Settings.")
}
pub const KEEP_ASK_OK: &str = "Keep this item";
/// After the receipt's counts when files moved and none was deleted.
pub const MOVED_RECOVERY: &str = ". Put back restores what this cleanup still holds; it does not reinstall the program. History shows original locations and what you can still put back.";
pub const SKIPPED_TITLE: &str = "Review skipped";
pub const SKIPPED_TEXT: &str = "No items moved during this review.";

// ---- Result ---------------------------------------------------------------------------------

pub const STILL_IN_USE: &str = "still in use";
pub const NOT_CLOSED: &str = "The session was not recorded completely";
pub const NOT_CLOSED_DETAIL: &str = ". History & undo offers recovery.";
pub const MOVE_FINISHED: &str = "The move finished";

pub fn held_line(name: &str, lockers: &str) -> String {
    format!("{name} — held by {lockers}")
}

/// Whether a held item may be one Purge does not move at the next restart: a shortcut in the
/// all-users Start Menu (`ProgramData\Microsoft\Windows\Start Menu`) or on the Public Desktop,
/// whose folder a program running as the user can change or replace before the restart
/// (DECISIONS 2026-12-04 F2). The result does not say why an item was held, so the line words
/// this as possible, never certain; the per-user Start Menu is left out.
pub fn boot_move_refused(path: &str) -> bool {
    let p = path.to_ascii_lowercase().replace('/', "\\");
    p.contains(r"\programdata\microsoft\windows\start menu\")
        || p.contains(r"\users\public\desktop\")
}

/// A held item in the all-users Start Menu or on the Public Desktop: why it may stay, and that
/// closing its holder and retrying works (DECISIONS 2026-12-04 F2). `holders` are the holders'
/// names, no process ids; with none named the line says "the program using it".
pub fn held_shared_line(name: &str, holders: &[String]) -> String {
    let close = if holders.is_empty() {
        "Close the program using it".to_owned()
    } else {
        format!("Close {}", holders.join(", "))
    };
    format!(
        "{name} stays where it is: it is in use, and Purge may not move it at the next restart, because a program running as you could change or replace its folder before then. {close}, then choose Try the held items again."
    )
}

pub fn failed_line(n: u32) -> String {
    format!("{n} could not be moved. They are listed in History & undo.")
}

pub fn reboot_line(n: u32) -> String {
    format!("{n} scheduled for the next restart.")
}

pub fn skipped_line(n: u32) -> String {
    format!("{n} were left alone.")
}

pub fn restore_point(sequence: i64) -> String {
    format!("Restore point {sequence} made before the move.")
}

/// The undo button after a delete step that deleted something, or the usual one.
pub const REVIEW_REMAINING: &str = "Review remaining changes in History…";
pub const UNDO_ALL: &str = "Put back all";

const KEPT: &str = "can be put back while Purge still holds the files; they become eligible for deletion after 30 days";

/// The result line of the delete step. A failed walk may leave a partially deleted folder that
/// cannot be restored; History records the outcome of each item.
pub fn describe_delete_after(step: Option<&DeleteAfter>, other_changes: bool) -> String {
    let Some(step) = step else {
        // An answer without the step (a broker that does not know the request): nothing was deleted.
        return format!("The delete step did not run. What was moved is in quarantine and {KEPT}.");
    };
    let (n, k) = (step.purged, step.kept);
    match step.outcome {
        DeleteAfterOutcome::Deleted => {
            let other = if other_changes {
                " Registry and other changes of this cleanup can still be undone."
            } else {
                ""
            };
            format!(
                "Then deleted for good, as you asked: {n} quarantined {}. That cannot be undone.{other}",
                if n == 1 { "item" } else { "items" }
            )
        }
        // `kept` counts every item not fully deleted, including one whose walk stopped part-way
        // with some of its files already gone, so none of them is said to be untouched.
        DeleteAfterOutcome::Partial => format!(
            "Finished deleting {n} {} for good. See History for each item's outcome; {} {} not fully deleted.",
            if n == 1 { "item" } else { "items" },
            crate::vault::text::items(k),
            if k == 1 { "was" } else { "were" }
        ),
        DeleteAfterOutcome::Declined => format!(
            "Nothing was deleted: the delete prompt was cancelled. What was moved is in quarantine and {KEPT}."
        ),
        DeleteAfterOutcome::Nothing => {
            "Nothing was deleted: this cleanup left nothing in quarantine that can be deleted now."
                .into()
        }
        // The broker says Failed when no item was fully deleted; a walk that stopped part-way may
        // still have removed some files.
        DeleteAfterOutcome::Failed if n == 0 => {
            "The delete did not complete, and no item was fully deleted. Some files may already be gone; see History for each item's outcome."
                .into()
        }
        DeleteAfterOutcome::Failed => format!(
            "The delete did not complete. {} deleted for good; files of the others may already be gone. See History for each item's outcome.",
            crate::vault::text::items(n)
        ),
    }
}

// ---- Undo and retry -------------------------------------------------------------------------

/// The waiting title of "Put back all" while the broker's restore prompt is the next thing to answer.
pub const UNDO_WAITING_TITLE: &str = "Confirm putting it back in the Purge security prompt.";
/// The waiting title of "Put back all" while a new broker is being started (admin explanation, UAC).
pub const UNDO_STARTING_TITLE: &str = "Starting the administrator part to put it back…";
/// The page's answer when the admin explanation or UAC was declined for "Put back all".
pub const UNDO_NOT_PERMITTED: &str = "Not put back: administrator permission was not given.";
pub const NOTHING_PUT_BACK_YET: &str = "Nothing has been put back yet.";
pub const ASKS_PERMISSION_FIRST: &str =
    "Nothing has been put back yet. Purge asks for administrator permission first.";
pub const OPEN_HISTORY: &str = "Open History & undo to put back what this cleanup still holds.";
pub const UNDO_DECLINED: &str = "Nothing was put back: the prompt was cancelled.";
pub const UNDO_NEVER_SENT: &str = "Nothing was put back: the administrator part had already ended. Open History & undo to put it back.";
pub const UNDO_INTERRUPTED: &str = "The administrator part ended while putting things back. Purge cannot tell what was put back; \
     check History & undo.";
pub const UNDO_NOT_STARTED: &str = "Not put back: the administrator part could not be started. ";
pub const PUT_BACK_CONFLICTS: &str = "Put back, with conflicts";
pub const PUT_BACK: &str = "Put back";
pub const ALL_BACK: &str = "Everything this session moved is back where it was.";

pub fn conflicts_detail(n: usize) -> String {
    format!("{n} items could not be put back; they are listed below.")
}

pub const CONFIRM_RETRY: &str = "Confirm the retry in the Purge security prompt.";
pub const RETRY_MOVED: &str = "The held items were tried again and moved.";
/// The retry ran without a prompt: the broker found nothing held any more (another page, or the
/// next start, had already settled them), so nothing was tried.
pub const RETRY_NOTHING_HELD: &str =
    "Nothing was held any more, so nothing was tried again. See History & undo.";
pub const RETRY_STILL_HELD: &str =
    "The held items were tried again; some are still in use. See History & undo.";
pub const RETRY_DECLINED: &str = "Nothing was tried: the prompt was cancelled.";
/// The waiting title of the retry while a new broker is being started (admin explanation, UAC).
pub const RETRY_STARTING_TITLE: &str =
    "Starting the administrator part to try the held items again…";
pub const RETRY_ASKS_PERMISSION_FIRST: &str =
    "Nothing has been tried yet. Purge asks for administrator permission first.";
pub const RETRY_NOT_PERMITTED: &str = "Nothing was tried: administrator permission was not given.";
pub const RETRY_NOT_STARTED: &str =
    "Nothing was tried: the administrator part could not be started. ";
pub const RETRY_NEVER_SENT: &str = "Nothing was tried: the administrator part had already ended. \
     History & undo shows what this cleanup still holds.";
pub const RETRY_INTERRUPTED: &str = "The administrator part ended during the retry. Purge cannot tell what was moved; \
     check History & undo.";

// ---- Broker errors --------------------------------------------------------------------------

pub fn cap_exceeded(volume: &str, needed: u64, used: u64, cap: u64) -> String {
    format!(
        "The quarantine would pass its cap on {volume}: {needed} bytes are needed, {used} of {cap} are in use."
    )
}

pub const NEEDS_RECOVERY: &str =
    "An interrupted cleanup comes first. Finish or roll it back from History & undo.";
pub const GONE: &str = "This scan has expired. Scan again to get a current list.";
pub const BUSY: &str = "The administrator part is running another change. Wait for it to finish.";
pub const STORE_INTEGRITY: &str = "The quarantine store failed its check. ";
pub const PLAN_REFUSED_PREFIX: &str = "The plan was refused. ";

// ---- The page -------------------------------------------------------------------------------

/// The empty page's words: where an uninstall starts, and where a program removed without Purge is checked.
pub const NO_SCAN_TITLE: &str = "No scan yet";
pub const NO_SCAN_TEXT: &str = "Start an uninstall on the Programs page; Purge shows this page after the uninstaller has run. A program removed \
     without Purge can be checked from Programs, under \"Needs attention\".";
pub const LINK_GONE_TITLE: &str = "The administrator part ended";
pub const LINK_GONE_TEXT: &str = "The scan cannot be shown because its broker link is gone. Start the uninstall again from the Uninstall pipeline page.";
/// The empty panel after the link ended during a review or a scan (review SF2): what WinUI's page
/// offered when its broker went away, with the program named.
pub fn review_ended(name: &str, stored: bool) -> String {
    let name = if name.is_empty() { "the program" } else { name };
    let again = if stored {
        format!("Check {name} again from Programs, under \"Needs attention\".")
    } else {
        "Start the uninstall again from the Uninstall pipeline page, or check the program from \
         Programs, under \"Needs attention\"."
            .to_owned()
    };
    format!(
        "The leftovers review of {name} cannot go on because its broker link is gone. \
         Nothing was moved. {again}"
    )
}
pub const INTERRUPTED_TITLE: &str = "A change was interrupted";
pub const INTERRUPTED_FALLBACK: &str = "The administrator part ended.";

pub const TITLE: &str = "Leftovers";

pub fn title_of(name: &str) -> String {
    format!("Leftovers of {name}")
}

pub const SUB_SCANNING: &str = "Scanning…";
pub const SUB_SCANNING_PREFIX: &str = "Scanning: ";
pub const SUB_WAITING: &str = "Waiting for your decision in the Purge security prompt";
pub const SUB_RESULT: &str = "The result is in · restorable from History & undo";
pub const SUB_UNDONE: &str = "Put back";
pub const SUB_INTERRUPTED: &str = "Interrupted · check History & undo";
pub const SUB_REVIEW: &str = "Review the list";
pub const SUB_EMPTY: &str = "No scan yet";
pub const MODE_POST: &str = "Post-uninstall scan";
pub const MODE_FORCED: &str = "Forced scan";
/// The mode line of a scan from Purge's record of a program removed outside it (M4 F3).
pub const MODE_STORED: &str = "External scan";

pub fn review_subtitle(mode: &str, items: usize) -> String {
    format!("{mode} · {items} items")
}

pub const NO_CODE: &str = "—";

/// The waiting panel's facts (mockup "Security prompt").
pub const FACT_SELECTION: &str = "Selection";
pub const FACT_LOCKER_CHOICE: &str = "Locker choice";

/// "8 items from the review · 6 pre-selected by Purge, 2 ticked by you": the plan's scope and
/// who selected it (DESIGN_1_0 step 9: name the selection origin, never "safe").
pub fn selection_fact(c: &purge_rpc::methods::PlanCounts) -> String {
    let n = c.items;
    let noun = if n == 1 { "item" } else { "items" };
    let mut origin = Vec::new();
    if c.preselected > 0 {
        origin.push(format!("{} pre-selected by Purge", c.preselected));
    }
    if c.ticked > 0 {
        origin.push(format!("{} ticked by you", c.ticked));
    }
    if origin.is_empty() {
        format!("{n} {noun} from the review")
    } else {
        format!("{n} {noun} from the review \u{b7} {}", origin.join(", "))
    }
}

/// The holder choice the move was sent with.
pub fn locker_choice(close: bool) -> &'static str {
    if close {
        "Close the listed holders"
    } else {
        "Schedule eligible locked files at restart"
    }
}

pub fn attention_header(n: usize) -> String {
    format!("Items that need attention ({n})")
}

// ---- Bars -----------------------------------------------------------------------------------

pub const BAR_REFUSED_OR_FAILED: &str = "The administrator part refused or failed.";
pub const BAR_SOME_REFUSED: &str = "Some selected items cannot be quarantined.";

pub fn and_more(n: usize) -> String {
    format!(" · and {n} more")
}

pub const BAR_BASELINE_TITLE: &str = "The local baseline finished building.";
pub const BAR_BASELINE_TEXT: &str =
    "Scan again to apply what the new baseline learned. Your ticks are kept by item id.";
pub const BAR_SCAN_AGAIN: &str = "Scan again";
pub const BAR_RESCANNED: &str = "Scanned again.";
pub const BAR_SAMPLE_TITLE: &str = "Sample data.";
pub const BAR_SAMPLE_TEXT: &str =
    "This list is an example, not a scan of this PC. Nothing can be moved from it.";
pub const BAR_FORCED_TITLE: &str = "Nothing is ticked for you.";
pub const BAR_FORCED_TEXT: &str = "The uninstaller failed or Purge could not check that the program is gone, so this is a forced scan: \
     Purge ticks nothing, not even Safe items. Tick what you want moved.";

/// The forced bar's text after a forced removal the user chose (M4 F1, F2), in place of
/// [`BAR_FORCED_TEXT`].
pub const BAR_FORCED_CHOSEN_TEXT: &str =
    "You chose a forced removal, so nothing is ticked for you.";

/// The second bar of a program's forced removal while Windows Installer still lists it (M4 F1):
/// its rows are Protected (`MsiProductStillRegistered`).
pub fn bar_msi_kept(name: &str) -> String {
    format!(
        "Windows Installer still lists {name}; its registration is kept. Use Uninstall to remove it."
    )
}

/// The bar of a scan from Purge's record of a program removed outside it (M4 F3,
/// `records::external_bar`).
pub const BAR_EXTERNAL_TITLE: &str = "Removed outside Purge.";

/// Its message: where the list comes from, with the record's date when it is known.
pub fn bar_external_text(recorded_on: Option<&str>) -> String {
    match recorded_on {
        Some(day) => format!("This list comes from Purge's record of {day}."),
        None => "This list comes from what Purge recorded of it before it was removed.".into(),
    }
}

pub fn bar_held_title(name: &str) -> String {
    format!("A scan of {name} is waiting for this page.")
}

pub const BAR_HELD_CHANGING: &str = "It opens here when this change has finished, but not over its outcome: while you are on this page it \
     waits until you go to another page or choose Show the scan.";
pub const BAR_HELD_IDLE: &str = "It takes this page's place when you go to another page, or now with Show the scan, so you can read \
     this page first.";
pub const BAR_SHOW_SCAN: &str = "Show the scan";

pub fn bar_next_title(next: &str) -> String {
    format!("Next to uninstall: {next}.")
}

pub const BAR_NEXT_TEXT: &str =
    "Finish here first if you like. It starts from the Uninstall page when you choose.";
pub const BAR_GO_UNINSTALL: &str = "Go to Uninstall";

// ---- M4-LEFTOVERS-UI (docs/M4_PLAN.md F4, F5, F6) ----------------------------------------------

/// The opt-in group of empty keys nobody claims (X-SYSTIDY): collapsed, unticked, no group box.
pub const GROUP_TIDY_UP: &str = "Tidy-up";
/// The section of other users' leftovers (M4 F5): shown only, never ticked.
pub const GROUP_OTHER_USERS: &str = "Other users";

/// A Tidy-up row's reason line.
pub const WHY_TIDY_UP: &str = "An empty key the program left; nothing else uses it";
/// A kept row's reason line.
pub const WHY_KEPT: &str = "Kept by your rule";

/// An other user's row's reason line.
pub fn why_other_user(user: &str) -> String {
    format!("In {user}'s profile")
}

/// The detail pane's note of an other user's row (M4 F5).
pub fn note_other_user(user: &str) -> String {
    format!(
        "In {user}'s profile. Purge does not change other users' files; that user can remove it by running Purge."
    )
}

/// The name an other user's row has when the broker did not name the user.
pub const ANOTHER_USER: &str = "another user";

/// The detail pane's note of a row found by a scanner new in this version (I5).
pub const NOTE_NEW_SCANNER: &str = "Not ticked: this kind of leftover is new in this version.";
/// The detail pane's note of a row a knowledge pack found or marks (I6).
pub const NOTE_KB_PACK: &str =
    "Found or marked by a knowledge pack. Packs only suggest: Purge never ticks it for you.";
/// The detail pane's note of a Tidy-up row.
pub const NOTE_TIDY_UP: &str = "Tidy-up: an empty key the program left that nothing else claims. Purge never ticks it; tick it yourself to tidy up.";
/// The detail pane's note of a kept row.
pub const NOTE_KEPT: &str = "Kept by your rule: Purge never ticks it and it cannot be ticked. Remove the rule in Settings, under Always keep.";
/// Why the tree containing a kept item cannot be selected.
pub const WHY_CONTAINS_KEPT: &str = "Kept: it contains an item covered by an Always keep rule.";

/// The detail pane's preselect line of a row that cannot be ticked.
pub const KEPT_STATE: &str = "Kept by your rule";
pub const SHOWN_ONLY: &str = "Shown only, never removed";

/// "Always keep this" (`KeepAlwaysButton`).
pub const KEEP_ALWAYS: &str = "Always keep this";
/// The keep restrictions would exceed the broker request limit.
pub const KEEP_REQUEST_TOO_LARGE: &str = "The Always keep rules are too large for one plan.";

/// The report-only hint's link (`DHintSettingsLink`).
pub const OPEN_SETTINGS: &str = "Open Settings";

pub const HINT_DEFENDER: &str = "Purge does not change Microsoft Defender's exclusions. If you no longer need this one, remove it in Windows Security, under Virus & threat protection settings, Exclusions.";
pub const HINT_NETWORK: &str = "Windows keeps this network record. Purge does not remove it; you can forget an unused network in Settings, under Network & internet.";
pub const HINT_CLICKONCE: &str = "ClickOnce apps are removed by Windows. Uninstall the app in Settings, under Apps; Windows then removes its store folder.";
pub const HINT_USER_CHOICE: &str = "Windows keeps your default-app choice. Choose another default app in Settings, under Apps, Default apps.";
pub const HINT_INSTALLER: &str =
    "This folder belongs to Windows Installer, which Purge does not change.";
pub const HINT_LINK: &str = "A link named like the program's. Purge does not remove links yet; delete it yourself if it no longer works.";
/// What a screen reader says of a kept row's state.
pub const A11Y_KEPT: &str = "kept by your rule, cannot be ticked";
/// Why a Protected row's box is disabled.
pub const UNTICKABLE_PROTECTED: &str = "Protected items cannot be selected";
/// Why another user's row's box is disabled.
pub const UNTICKABLE_OTHER_USER: &str = "Another user's leftover: Purge does not move it";
/// Why a report-only row's box is disabled.
pub const UNTICKABLE_REPORT_ONLY: &str = "Shown for your information: Purge does not move it";
/// The chip of a kept row.
pub const CHIP_KEPT: &str = "Kept";
/// M5-UI: the detail pane's "Found by" of an item the watch of the uninstaller found.
pub const FOUND_BY_WATCHING: &str = "Watching the uninstaller";

pub const ASSISTANT_TICK_POLICY: &str = "The Assistant only advises and never ticks items.";
pub const INITIALLY_TICKED: &str = "Purge ticked this item at first.";
pub const ASSISTANT_UNTICKED: &str = "An Assistant warning cleared the tick.";
pub const ASSISTANT_SUGGESTION_UNTICKED: &str =
    "Suggested by the Assistant: Purge never pre-ticks these";
pub const SAFE_UNTICKED: &str = "This item requires a manual tick.";
pub const LIKELY_UNTICKED: &str = "The evidence falls short of the Safe rating.";
pub const WEAK_UNTICKED: &str = "Purge found only a weak link to this program.";
