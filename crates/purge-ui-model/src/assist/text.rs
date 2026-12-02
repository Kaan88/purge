//! Every user-visible string of the assistant (docs/M6_PLAN.md §1.2, §1.4): the Settings card, the
//! pane, its cards and the notes on items, in one place. The model's own words are never here: an
//! answer is shown as plain text under [`ANSWER_LABEL`], and a note is one of the fixed sentences of
//! [`note_line`].

#![allow(missing_docs)]

use purge_model::agent::{FlagReason, PROBE_FORM, PROBE_MISSING, PROBE_NO_EVIDENCE};
use purge_model::{AdviceReason, AdviceVerdict};

// ---- Settings, card "Assistant" ---------------------------------------------------------------

pub const CARD_TITLE: &str = "Assistant";
pub const CARD_DETAIL: &str = "An optional helper for the leftover list. It gives opinions and suggests places to look; \
     it never removes or ticks anything.";
pub const MODE_OFF: &str = "Off";
pub const MODE_LOCAL: &str = "Local model";
pub const MODE_ONLINE: &str = "Online service";
pub const MODE_CLIENT: &str = "Outside client";
pub const ADDRESS_LABEL: &str = "Address";
pub const CLI_PATH_LABEL: &str = "Program";
pub const FIND_CLI: &str = "Find";
pub const MODEL_LABEL: &str = "Model";
pub const KEY_LABEL: &str = "API key";
pub const KEY_SAVE: &str = "Save";
pub const KEY_REMOVE: &str = "Remove";
pub const KEY_SAVED: &str = "A key is saved in Windows Credential Manager.";
pub const KEY_NONE: &str = "No key saved.";
pub const TEST_BUTTON: &str = "Test";
pub const PREVIEW_SWITCH: &str = "Show me what will be sent, every time";
pub const PREVIEW_LOCAL: &str = "Requests stay on this PC, so there is nothing to preview.";
pub const OPEN_OUTBOX: &str = "See what was sent";
pub const COPY_MCP_CONFIG: &str = "Copy MCP config";
pub const NO_CLIENT: &str = "No client connected";
pub const CLIENT_CONNECTED: &str = "A client is connected";
pub const ADD_ENDPOINT: &str = "Add a service";
pub const REMOVE_ENDPOINT: &str = "Remove this service";
pub const NO_ONLINE_SERVICE: &str = "Add an online service first.";

pub fn test_answered(millis: u64) -> String {
    format!("Answered in {}.{} s", millis / 1000, (millis % 1000) / 100)
}

pub fn test_no_answer(address: &str) -> String {
    format!("No answer from {address}")
}

pub const TEST_KEY_REFUSED: &str = "The key was refused";
pub const TEST_CLI_MISSING: &str = "The program was not found at that path";
pub const TEST_CLI_NO_TOOLS: &str =
    "This version of the program cannot be run without its tools, so Purge will not use it";

// Address checks.
pub const ADDRESS_EMPTY: &str = "Enter the service's address.";
pub const ADDRESS_SCHEME: &str = "The address must start with https:// (or http:// for this PC).";
pub const ADDRESS_PLAIN_ONLINE: &str = "Use https:// for a service that is not on this PC: the key and the list must not travel in clear text.";
pub const ADDRESS_CREDENTIALS: &str = "Leave the user name and password out of the address.";
pub const ADDRESS_HOST: &str = "The address has no host name.";
pub const CLI_PATH_RELATIVE: &str =
    "Give the program's full path, for example C:\\Tools\\claude.exe.";
pub const CLI_PATH_EXE: &str = "The program must be an .exe file.";

// The consent dialog.
pub fn consent_title(service: &str) -> String {
    format!("Send leftover lists to {service}?")
}

pub const CONSENT_SENT: &str = "What is sent: the program's name, publisher and version, and for each leftover item its kind, \
     its place written as %APPDATA%\\… or similar, its band, size and age as rough steps, and why Purge kept or offered it. \
     When you ask a question, your own words are included as shown in the preview.";
pub const CONSENT_NEVER: &str = "The leftover list never includes file contents, registry data, your user name, the computer's name, \
     account ids, e-mail addresses, full paths, or the list of your other programs.";
pub const CONSENT_TERMS: &str = "What the service keeps is decided by its own terms. Purge keeps a copy of every request in the outbox.";
pub const CONSENT_ALLOW: &str = "Allow";
pub const CONSENT_NOT_NOW: &str = "Not now";

pub fn client_consent_title(app: &str) -> String {
    format!("Let the outside client read the leftover list of {app}?")
}

// ---- The pane ---------------------------------------------------------------------------------

pub const TOGGLE: &str = "Assistant";
pub const PANE_HEAD: &str = "Assistant · suggestions only";
pub const CHIP_LOCAL: &str = "On this PC";
pub const CHIP_ONLINE: &str = "Online";
pub const CHIP_CLIENT: &str = "Outside client";
pub const REVIEW_BUTTON: &str = "Review unproven items";
pub const LOOK_BUTTON: &str = "Suggest places to look";
pub const ASK_ITEM_BUTTON: &str = "Ask about this item";
pub const ASK_BUTTON: &str = "Ask";
pub const PROMPT_PLACEHOLDER: &str = "Ask about this list";
pub const STOP_BUTTON: &str = "Stop";
pub const OUTBOX_LINK: &str = "See what was sent";
pub const AI_BADGE: &str = "AI";

pub const NOT_SET_UP: &str = "The assistant is not set up.";
pub const OPEN_SETTINGS: &str = "Set it up in Settings";
pub const IDLE: &str = "Ask for a review, places to look, or about an item. Nothing is removed or ticked by the assistant.";
pub const PREPARING: &str = "Preparing the request…";
pub const PREVIEW_UP: &str = "Check the request before it is sent.";
pub const WAITING: &str = "Waiting for the assistant…";
pub const WAITING_ENGINE: &str = "Purge is checking the assistant's suggestions…";
pub const DONE: &str = "Done. Every suggestion went through Purge's own rules.";

pub fn failed_offline(address: &str) -> String {
    format!("No answer from {address}. The rest of Purge works without it.")
}

pub const FAILED_KEY_REFUSED: &str = "The service refused the key. Check it in Settings.";
pub const FAILED_DECLINED: &str = "The service declined to answer.";
pub const FAILED_BAD_ANSWER: &str = "The answer did not fit the expected form and was dropped.";
pub const FAILED_BUSY: &str = "The service is busy. Try again in a moment.";
pub const FAILED_TOO_LARGE: &str = "The list is too large for this service.";

// The preview.
pub fn preview_title(service: &str) -> String {
    format!("Send this to {service}?")
}

pub fn preview_size(bytes: usize) -> String {
    format!("{bytes} bytes")
}

pub const PREVIEW_SEND: &str = "Send";
pub const PREVIEW_DONT_SEND: &str = "Don't send";

// ---- Cards ------------------------------------------------------------------------------------

pub fn opinion_windows(n: usize) -> String {
    match n {
        1 => "1 item looks like part of Windows".into(),
        n => format!("{n} items look like parts of Windows"),
    }
}

pub fn opinion_app(n: usize) -> String {
    match n {
        1 => "1 item looks like the app's".into(),
        n => format!("{n} items look like the app's"),
    }
}

pub fn opinion_other_app(n: usize) -> String {
    match n {
        1 => "1 item looks like another program's".into(),
        n => format!("{n} items look like other programs'"),
    }
}

pub fn opinion_unsure(n: usize) -> String {
    match n {
        1 => "The assistant is not sure about 1 item".into(),
        n => format!("The assistant is not sure about {n} items"),
    }
}

pub fn opinion_dropped(n: usize) -> String {
    match n {
        1 => "1 opinion was not used: Purge could not tie it to an item".into(),
        n => format!("{n} opinions were not used: Purge could not tie them to items"),
    }
}

pub fn moved_down(n: usize) -> String {
    match n {
        1 => "1 item moved one band down".into(),
        n => format!("{n} items moved one band down"),
    }
}

pub const SUGGESTION_CHECKING: &str = "Purge is checking this place…";
pub const SUGGESTION_ADDED: &str =
    "Added, unticked: Purge found its own evidence that this belongs to the program";
pub const SUGGESTION_DUPLICATE: &str = "Already listed";
pub const SUGGESTION_MISSING: &str = "Refused: there is nothing at this place";
pub const SUGGESTION_NO_EVIDENCE: &str = "Refused: nothing ties this place to the program";
pub const SUGGESTION_FORM: &str = "Refused: Purge does not look at places written like this";
pub const SUGGESTION_NOT_CHECKED: &str = "Not checked: Purge could not take the suggestions";

/// The engine's verdict on a refused suggestion, by its rule id. A guard or blocker id is Purge's own
/// code, shown as it is.
pub fn suggestion_refused(rule_id: &str) -> String {
    match rule_id {
        PROBE_MISSING => SUGGESTION_MISSING.into(),
        PROBE_NO_EVIDENCE => SUGGESTION_NO_EVIDENCE.into(),
        PROBE_FORM => SUGGESTION_FORM.into(),
        other => format!("Refused by Purge's rule {other}"),
    }
}

pub fn warning_unticked(place: &str, reason: FlagReason) -> String {
    format!("Unticked {place}: {}", flag_reason(reason))
}

pub fn warning_kept(place: &str, reason: FlagReason) -> String {
    format!("{place} {}; it was not ticked", flag_reason(reason))
}

pub fn flag_reason(reason: FlagReason) -> &'static str {
    match reason {
        FlagReason::UserData => "may hold your data",
        FlagReason::Shared => "may still be used by another program",
        FlagReason::InUse => "may be in use",
        FlagReason::System => "may be part of Windows",
        FlagReason::Unsure => "the assistant is not sure about it",
    }
}

pub const TICK_AGAIN: &str = "Tick again";
pub const TICKED_AGAIN: &str = "Ticked again";
pub const ANSWER_LABEL: &str = "The assistant's words. Purge has not checked them.";
pub const LIMIT_REACHED: &str =
    "Purge has taken as many suggestions for this scan as it takes. Scan again to ask for more.";

// ---- Notes on items (§1.4) --------------------------------------------------------------------

/// The fixed sentence for an opinion. `keeps` is whether it argues for keeping the item.
pub fn advice_line(verdict: AdviceVerdict, reason: AdviceReason) -> (&'static str, bool) {
    match (verdict, reason) {
        (AdviceVerdict::Windows, AdviceReason::Structure) => (
            "The assistant thinks this is part of Windows: it sits among Windows' own keys.",
            true,
        ),
        (AdviceVerdict::Windows, AdviceReason::NameMatch) => (
            "The assistant thinks this is part of Windows: its name is one Windows uses.",
            true,
        ),
        (AdviceVerdict::Windows, _) => ("The assistant thinks this is part of Windows.", true),
        (AdviceVerdict::App, AdviceReason::AnotherApp) => (
            "The assistant thinks this belongs to another program.",
            true,
        ),
        (AdviceVerdict::App, AdviceReason::NameMatch) => (
            "The assistant thinks this is the program's: its name matches.",
            false,
        ),
        (AdviceVerdict::App, AdviceReason::PathMatch) => (
            "The assistant thinks this is the program's: it points into the program's folders.",
            false,
        ),
        (AdviceVerdict::App, _) => ("The assistant thinks this is the program's.", false),
        (AdviceVerdict::Unknown, _) => ("The assistant could not tell what this is.", false),
    }
}

/// The fixed sentence for a warning; every warning argues for keeping.
pub fn flag_line(reason: FlagReason) -> &'static str {
    match reason {
        FlagReason::UserData => "The assistant warned that this may hold your data.",
        FlagReason::Shared => "The assistant warned that another program may still use this.",
        FlagReason::InUse => "The assistant warned that this may be in use.",
        FlagReason::System => "The assistant warned that this may be part of Windows.",
        FlagReason::Unsure => "The assistant was not sure about this, so it was unticked.",
    }
}

pub const SUGGESTED_LINE: &str =
    "Suggested by the assistant; Purge added it on its own evidence, unticked.";
