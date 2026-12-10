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
pub const MCP_UNAVAILABLE: &str = "Outside client bridge unavailable. Purge will retry.";
pub const MCP_COPY_FAILED: &str = "Purge could not copy the MCP config.";
pub const MCP_EXE_MISSING: &str = "Purge cannot find purge-mcp.exe in the Purge folder.";
pub const MCP_COPIED: &str = "MCP config copied.";
pub const MCP_SENT: &str = "The leftover list includes the program's name, publisher and version. It describes each leftover's shortened location, rating, rough size and age, and why Purge kept or offered it.";
pub const MCP_TERMS: &str = "The outside client decides where it sends the leftover list and what it keeps. Purge keeps a copy in the outbox.";
pub const ADDRESS_LABEL: &str = "Address";
pub const CLI_PATH_LABEL: &str = "Program";
pub const FIND_CLI: &str = "Find";
pub const MODEL_LABEL: &str = "Model";
pub const KEY_LABEL: &str = "API key";
pub const KEY_SAVE: &str = "Save";
pub const KEY_REMOVE: &str = "Remove";
pub const KEY_SAVED: &str = "A key is saved in Windows Credential Manager.";
pub const KEY_REENTER_PROFILE: &str = "Enter the API key again for this Purge profile.";
pub const KEY_FORGET_PROFILE: &str = "Forget key for this profile";
pub const KEY_LEGACY_GUIDANCE: &str = "Forgetting leaves the stored credential in place. To remove it, open Credential Manager > Windows Credentials and look for its entry starting with Purge/assistant/.";
pub const KEY_NONE: &str = "No key saved.";
pub const TEST_BUTTON: &str = "Test";
pub const PREVIEW_SWITCH: &str = "Show me what will be sent, every time";
pub const OPEN_OUTBOX: &str = "Request history";
pub const COPY_MCP_CONFIG: &str = "Copy MCP config";
pub const NO_CLIENT: &str = "No client connected";
pub const CLIENT_CONNECTED: &str = "A client is connected";
pub const ADD_ENDPOINT: &str = "Add a service";
pub const REMOVE_ENDPOINT: &str = "Remove this service";
pub const CLAUDE_CLI: &str = "Claude command line";
pub const CODEX_CLI: &str = "Codex command line";
pub const CUSTOM_ENDPOINT: &str = "Custom endpoint";
pub const CUSTOM_SERVICE: &str = "Custom service";
pub const SERVICE_NAME: &str = "Service name";
pub const SAVE_SERVICE: &str = "Save service";
pub const USE_SERVICE: &str = "Use this service";
pub const SERVICE_IN_USE: &str = "In use";
pub const SERVICE_SAVED: &str = "Saved service";
pub const DEFAULT_MODEL: &str = "Default model";
pub const TEST_WAITING: &str = "Waiting for the service…";
pub const PREVIEW_REQUIRED: &str = "Review each request before sending.";
pub const SAVE_ADDRESS_FIRST: &str = "Save the service address before saving a key.";
pub const KEY_SAVE_FAILED: &str = "Purge could not save that key in Windows Credential Manager.";
pub const KEY_INVALID: &str = "Enter a key with printable characters and no line breaks.";
pub const KEY_REMOVE_FAILED: &str =
    "Purge could not remove the saved key from Windows Credential Manager.";
pub const CONFIRM_CLI_PATH: &str = "Confirm the program path by saving this service.";
pub const CLI_NOT_ON_PATH: &str = "Purge did not find the program on PATH.";
pub const SAVE_SETTINGS_FAILED: &str = "Purge could not save the assistant settings.";
pub const SAVING_SETTINGS: &str = "Saving assistant settings…";
pub const SAVING_BEFORE_CLOSE: &str = "Finishing Assistant changes before closing…";
pub const SHUTDOWN_TITLE: &str = "Close Purge?";
pub const STILL_SAVING_SETTINGS: &str = "Still saving assistant settings…";
pub const STILL_CLEARING_HISTORY: &str = "Still clearing request history…";
pub const STILL_SAVING_AND_CLEARING: &str =
    "Still saving assistant settings and clearing request history…";
pub const SHUTDOWN_CHANGES_FINISHED: &str = "Assistant changes have finished.";
pub const CLOSE_ANYWAY: &str = "Close anyway";
pub const KEEP_OPEN: &str = "Keep open";
pub const SAVE_LOCK_BUSY: &str =
    "An assistant request is running in another Purge window. Try saving again when it finishes.";
pub const SETTINGS_UNREADABLE: &str =
    "Assistant settings could not be read. Reset them to set up the Assistant again.";
pub const SETTINGS_DIRECTORY_UNAVAILABLE: &str =
    "Purge could not access the Assistant settings folder. Restore access and try again.";
pub const SETTINGS_DIRECTORY_REPLACED: &str =
    "The Assistant settings folder was replaced while Purge was running. Restart Purge to use it.";
pub const RESET_SETTINGS_CHANGED: &str =
    "The unreadable Assistant settings changed. Open Reset again to review the current file.";
pub const RESET_SETTINGS: &str = "Reset Assistant settings";
pub const RESET_SETTINGS_TITLE: &str = "Reset Assistant settings?";
pub const RESET_SETTINGS_DETAIL: &str = "Purge will back up the unreadable settings file and start with the Assistant off. If Purge can identify this profile, Reset deletes its saved Assistant keys. The backup cannot restore deleted keys.";
pub const RESET_SETTINGS_FAILED: &str = "Purge could not back up and reset the Assistant settings.";
pub const RESET_SETTINGS_DONE: &str = "Assistant settings reset. The backup is beside the settings file. Old keys may remain. To remove them manually, open Credential Manager > Windows Credentials and look for the old entries starting with Purge/assistant/.";
pub const RESET_KEY_REMOVAL_PENDING: &str = "Assistant settings reset. Purge will retry removing its old keys. To remove remaining keys manually, open Credential Manager > Windows Credentials and look for the old entries starting with Purge/assistant/.";
pub const KEY_REMOVAL_PENDING: &str =
    "Assistant settings saved. Removing saved keys is pending and will retry later.";
pub const SETTINGS_CHANGED_ELSEWHERE: &str =
    "Assistant settings changed in another Purge window. Try again with the latest settings.";
pub const DRAFT_SETTINGS_CHANGED: &str =
    "Assistant settings changed in another Purge window. Your draft is still open.";
pub const DRAFT_SERVICE_REMOVED: &str =
    "This service was removed in another Purge window. You can save your draft as a new service.";
pub const DRAFT_KEY_REENTER: &str = "Re-enter the API key to include it when you save.";
pub const DRAFT_KEY_REMOVAL_RESET: &str =
    "Key removal was not applied. Choose Remove saved key again.";
pub const DRAFT_KEY_REMOVAL_NOT_APPLIED: &str = "Key removal was not applied.";
pub const DRAFT_KEY_CLEARED: &str = "The address changed. Enter the API key for this address.";

pub fn test_answered(millis: u64) -> String {
    format!("Answered in {}.{} s", millis / 1000, (millis % 1000) / 100)
}

pub fn executable_checked(millis: u64) -> String {
    format!(
        "Executable check passed in {}.{} s",
        millis / 1000,
        (millis % 1000) / 100
    )
}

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

pub const CONSENT_SENT: &str = "The request includes the program's name, publisher and version, and each leftover's kind, \
     folder name or other shortened location, rating, rough size and age, and why Purge kept or offered it. \
     It can include another program's name when that program still uses an item. \
     When you ask a question, your own words are included as shown in the preview.";
pub const CONSENT_REDACTION: &str = "Purge leaves out file contents, registry value data and your full list of installed programs. \
     It shortens full paths and removes recognizable user names, computer names, account IDs and e-mail addresses from the list.";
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
    if address.is_empty() {
        "The assistant did not answer. The rest of Purge works without it.".into()
    } else {
        format!("No answer from {address}. The rest of Purge works without it.")
    }
}

pub const FAILED_KEY_REFUSED: &str = "The service refused the key. Check it in Settings.";
pub const FAILED_KEY_MISSING: &str =
    "There is no saved key for this service. Save one in Settings.";
pub const FAILED_DECLINED: &str = "The service declined to answer.";
pub const FAILED_BAD_ANSWER: &str = "The answer did not fit the expected form and was dropped.";
pub const FAILED_BUSY: &str = "The service is busy. Try again in a moment.";
pub const FAILED_TOO_LARGE: &str = "The list is too large for this service.";
pub const FAILED_TLS: &str = "Purge could not open a secure connection to the service.";
pub const FAILED_REDIRECT: &str =
    "The service sent Purge to another address. Purge did not follow it.";
pub const FAILED_CONFIG: &str = "Purge could not use this setup. Check the service address, model and whether the model runs on this PC.";
pub const FAILED_VIEW: &str = "Purge could not prepare the leftover list for this request.";
pub const FAILED_OUTBOX: &str = "Purge could not write to the outbox. Nothing was sent.";
pub const FAILED_OUTBOX_OUTCOME: &str =
    "Purge attempted the request but could not save the outcome to request history.";
pub const ANSWER_HISTORY_WARNING: &str =
    "The answer arrived. Purge could not save its outcome to request history.";
pub const PROPOSAL_AUDIT_FAILED: &str =
    "Purge processed the proposal but could not save its outcome to request history.";
pub const FAILED_CLI_MISSING: &str = "Purge could not find the program at the path in Settings.";
pub const FAILED_CLI_REFUSED: &str =
    "Purge could not verify that this program can run with its tools disabled.";
pub const FAILED_CLI: &str =
    "The program did not finish successfully. Check that it works and that you are signed in.";
pub const FAILED_SCAN_CLOSED: &str = "The leftover scan is no longer open.";
pub const FAILED_SCAN_VIEW: &str =
    "The administrator part could not describe this scan for the assistant.";
pub const FAILED_REFRESH: &str =
    "Purge could not refresh the leftover list. Check again to see the current list.";
pub const FAILED_DRAFT_CHANGED: &str = "The request changed. Open a fresh preview.";
pub const SETTINGS_READ_BUSY: &str =
    "Another Purge window is updating Assistant settings. Try again in a moment.";

pub const CLAUDE_TOOLS_NOT_LISTED: &str = "Claude did not list its tools at startup.";
pub const CLAUDE_MCP_NOT_LISTED: &str = "Claude did not list its MCP servers at startup.";
pub const CLAUDE_SKILLS_NOT_READABLE: &str = "Purge could not read Claude's list of skills.";
pub const CLAUDE_PLUGINS_NOT_READABLE: &str = "Purge could not read Claude's list of plugins.";
pub const CLAUDE_TOOL_ID_MISSING: &str = "Claude reported a tool call without an ID.";
pub const CLAUDE_UNEXPECTED_INPUT: &str = "Claude reported unexpected input.";
pub const CLAUDE_UNEXPECTED_TOOL_RESULT: &str =
    "Claude reported a user event that did not match an expected tool result.";

pub fn failed_claude(reason: &str) -> String {
    format!(
        "{reason} Purge stopped the run and discarded any answer. Claude may already have received the request."
    )
}

pub fn failed_cli_during_run(reason: &str) -> String {
    format!(
        "{reason} Purge stopped the run and discarded any answer. The request had already been sent."
    )
}

pub fn failed_claude_plugin(name: &str) -> String {
    failed_claude(&format!(
        "Claude started with a plugin Purge doesn't allow ({name})."
    ))
}

pub fn failed_claude_skill(name: &str) -> String {
    failed_claude(&format!(
        "Claude started with a skill Purge doesn't allow ({name})."
    ))
}

pub fn failed_claude_mcp(name: &str) -> String {
    failed_claude(&format!(
        "Claude listed an MCP server Purge doesn't allow ({name})."
    ))
}

pub fn failed_claude_tool_offered(name: &str) -> String {
    failed_claude(&format!(
        "Claude offered a tool Purge doesn't allow ({name})."
    ))
}

pub fn failed_claude_hook(name: &str) -> String {
    failed_claude(&format!("Claude reported running a hook ({name})."))
}

pub fn failed_claude_tool_call(name: &str) -> String {
    failed_cli_during_run(&format!(
        "Claude tried to use a tool Purge doesn't allow ({name})."
    ))
}

pub fn failed_codex_feature_on(name: &str) -> String {
    format!("Codex keeps a feature on that Purge can't turn off ({name}). Nothing was sent.")
}

pub fn failed_codex_feature_unverified(name: &str) -> String {
    format!("Purge couldn't verify that Codex turned off a feature ({name}). Nothing was sent.")
}

pub fn failed_codex_item(name: &str) -> String {
    failed_cli_during_run(&format!(
        "Codex reported an activity Purge doesn't allow ({name})."
    ))
}

pub fn failed_service(status: u16, message: &str) -> String {
    if message.is_empty() {
        format!("The service could not handle the request (HTTP {status}).")
    } else {
        format!(
            "The service could not handle the request (HTTP {status}).\nThe service said: {message}"
        )
    }
}

// The preview.
pub fn preview_title(service: &str) -> String {
    format!("Send this to {service}?")
}

pub fn preview_size(bytes: usize) -> String {
    format!("{bytes} bytes")
}

pub fn destination(address: &str, program: bool) -> String {
    if program {
        format!("Program: {address}")
    } else {
        format!("Address: {address}")
    }
}

pub fn cli_model(model: &str) -> String {
    format!("Model: {model}")
}

pub fn test_title(service: &str) -> String {
    format!("Request a model list from {service}?")
}

pub const TEST_PREVIEW: &str = "Purge will ask for the service's model list. The request body is empty (0 bytes). No leftover list or question is included.";
/// The draft discovery job could not start because another request is active.
pub const CATALOGUE_BUSY: &str = "Wait for the current assistant request to finish, then retry.";
/// The discovery worker could not start.
pub const CATALOGUE_START_FAILED: &str = "Purge could not start model discovery.";
/// The editor has no active link.
pub const CATALOGUE_NO_LINK: &str =
    "The assistant is unavailable. Reopen the editor and try again.";
/// A discovery job stopped before producing a list.
pub const CATALOGUE_STOPPED: &str = "Model discovery stopped.";
/// Report the destination of a model discovery timeout.
pub fn catalogue_timeout(address: &str) -> String {
    format!("Model discovery timed out at {address}. Retry or enter a model ID.")
}
/// An authenticated catalogue request discloses the header without showing its value.
pub const CATALOGUE_KEY: &str = "An API key will be attached in an HTTP header.";
/// An unauthenticated catalogue request has no credential header.
pub const CATALOGUE_NO_KEY: &str = "No API key will be attached.";
/// Commands used by local Claude discovery.
pub const CLAUDE_CHECK_PREVIEW: &str = "Purge runs Claude --help locally to check compatibility, then suggests documented aliases. No request data is sent.";
/// Commands used by local Codex discovery.
pub const CODEX_CHECK_PREVIEW: &str = "Purge checks Codex’s help and feature settings locally, then reads the installed catalog with debug models --bundled when supported. No request data is sent.";
pub const COPY_TEXT: &str = "Copy text";
pub const CLOSE: &str = "Close";
pub const OUTBOX_TITLE: &str = "Request history";
pub const OUTBOX_LIST: &str = "Assistant requests, newest first";
pub const OUTBOX_EMPTY: &str = "There are no requests in the outbox.";
pub const BACK_TO_REQUESTS: &str = "Back to requests";
pub const CLEAR_OUTBOX: &str = "Clear local history";
pub const CLEAR_OUTBOX_TITLE: &str = "Clear local request history?";
pub const CLEAR_OUTBOX_DETAIL: &str =
    "This removes Purge's local copies of the requests. A service can keep its own copies.";
pub const OUTBOX_READ_FAILED: &str = "Purge could not read the assistant outbox.";
pub const OUTBOX_CLEAR_FAILED: &str = "Purge could not clear the assistant outbox.";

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
pub const SUGGESTION_REFUSED: &str = "Refused by Purge";
pub const SUGGESTION_STOPPED: &str = "The check was stopped.";
pub const SUGGESTION_ADDED: &str =
    "Added, unticked: Purge found its own evidence that this belongs to the program";
pub const SUGGESTION_DUPLICATE: &str = "Already listed";
pub const SUGGESTION_MISSING: &str = "Refused: there is nothing at this place";
pub const SUGGESTION_NO_EVIDENCE: &str = "Refused: nothing ties this place to the program";
pub const SUGGESTION_FORM: &str = "Refused: Purge does not look at places written like this";
pub const SUGGESTION_NOT_CHECKED: &str = "Not checked: Purge could not take the suggestions";

pub fn suggestion(place: &str, verdict: &str) -> String {
    format!("{verdict}\n{place}")
}

pub const ANSWER_LIMIT: &str = "Purge kept the first 2,000 characters of this answer.";

pub fn suggestion_other_app(app: &str) -> String {
    format!("Refused: still used by {app}")
}

pub fn parts_dropped(count: usize) -> String {
    if count == 1 {
        "Purge discarded 1 part of the assistant's answer.".into()
    } else {
        format!("Purge discarded {count} parts of the assistant's answer.")
    }
}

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
pub const ANSWER_LABEL: &str = "Assistant answer · unchecked by Purge";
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
