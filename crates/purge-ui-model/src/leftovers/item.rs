//! One candidate as the Leftovers page keeps it, its group, a plan's attention row, the size format
//! and the `--sample` rows (the port of `LeftoverItemModel`, `LeftoverGroup`, `AttentionModel` and
//! `LeftoversSample`).

use std::borrow::Cow;

use purge_model::{Band, Category};
use purge_rpc::methods::{
    AttentionReason, CandidateRef, CandidateRow, ItemKind, Warning, row_mark,
};

use super::text;
use crate::casefold;

/// The row mark of a Tidy-up row (X-SYSTIDY, M4 F4): the broker's `scan::row` adds it. It is
/// spelled here and in the broker until `purge_rpc::methods::row_mark` takes it (one RPC writer per
/// wave, docs/M4_PLAN.md §3.1).
pub const TIDY_UP_MARK: &str = "TidyUp";

/// The band a row is shown in: the wire's `Blocked` is "Protected" in the UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Look {
    /// Proven to belong to the removed app.
    Safe,
    /// Probably the app's.
    Likely,
    /// The name matches only.
    Weak,
    /// Blocked: shown, never removed.
    Protected,
}

impl Look {
    /// The look of a wire band.
    pub fn of(band: Band) -> Self {
        match band {
            Band::Safe => Look::Safe,
            Band::Likely => Look::Likely,
            Band::Weak => Look::Weak,
            Band::Blocked => Look::Protected,
        }
    }

    /// The wire band of a look.
    pub fn band(self) -> Band {
        match self {
            Look::Safe => Band::Safe,
            Look::Likely => Band::Likely,
            Look::Weak => Band::Weak,
            Look::Protected => Band::Blocked,
        }
    }

    /// The word a screen reader says for it.
    pub fn word(self) -> &'static str {
        match self {
            Look::Safe => "Safe",
            Look::Likely => "Likely",
            Look::Weak => "Weak",
            Look::Protected => "Protected",
        }
    }
}

/// A registry item in words (`RegistryLabel` of the Programs model): what it is and where it lives.
/// Display only: the raw wire path stays the authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemLabel {
    /// What the key or value is, e.g. "Settings of Mozilla Firefox".
    pub title: String,
    /// Where it lives, e.g. "Your account › Software".
    pub location: String,
}

/// Describes a registry wire path for a kind and the signed-in user's SID; `None` for a non-registry
/// kind or an unknown root. The UI passes the Programs model's `RegistryLabel::describe` here (it is
/// package UI-MODEL-A's), so this model does not hold a second copy of the rules.
pub type DescribeLabel = fn(&str, ItemKind, Option<&str>) -> Option<ItemLabel>;

/// One candidate of `scan.candidates` as the page keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeftoverItem {
    /// The candidate.
    pub candidate_id: CandidateRef,
    /// The broker's exact name (a registry item's wire path); the tooltip and the detail pane show it.
    pub display_name: String,
    /// A registry item in words; `None` for other kinds or an unknown root.
    pub label: Option<ItemLabel>,
    /// The list group it belongs to.
    pub group_name: String,
    /// The band it is shown in.
    pub look: Look,
    /// The wire band.
    pub wire_band: Band,
    /// Its category.
    pub category: Category,
    /// What kind of thing it is.
    pub kind: ItemKind,
    /// The program it is shared with, when known.
    pub owner_program: Option<String>,
    /// Bytes, for files and folders.
    pub size_bytes: Option<u64>,
    /// The broker's warnings about it.
    pub warnings: Vec<Warning>,
    /// The engine's proposed initial tick, before the page's guards.
    pub preselected: bool,
    /// Whether the page applied the initial tick after checking its own guards.
    pub(super) initially_ticked: bool,
    /// The rescan restored review selections instead of applying this row's default tick.
    pub(super) default_tick_withheld_on_rescan: bool,
    /// The user's (or Purge's) tick; only selectable rows may hold one.
    pub checked: bool,
    /// `plan.create` would not bind it; shown as "cannot be quarantined", unticked.
    pub refused: bool,
    /// Why it was refused.
    pub refusal_reason: String,
    /// Listed in the plan's attention list.
    pub attention: bool,
    /// The evidence lines of `candidate.explain`.
    pub evidence: Vec<String>,
    /// The blocker lines of `candidate.explain` (or the explain call's failure).
    pub blockers: Vec<String>,
    /// An "Always keep" rule of the user names it (M4 F6): unticked and not tickable. Set by the
    /// page from the rules the UI holds.
    pub kept: bool,
    /// A whole-tree move of this row would take something covered by a keep rule.
    pub contains_kept: bool,
}

impl LeftoverItem {
    /// Why the row's checkbox is disabled, for UI Automation.
    pub fn untickable_reason(&self) -> Option<Cow<'_, str>> {
        if self.selectable() {
            return None;
        }
        Some(if self.kept {
            text::A11Y_KEPT.into()
        } else if self.is_protected() {
            text::UNTICKABLE_PROTECTED.into()
        } else if self.is_other_profile() {
            text::UNTICKABLE_OTHER_USER.into()
        } else if self.refused {
            format!("{}{}", text::CANNOT_QUARANTINE, self.refusal_reason).into()
        } else {
            text::UNTICKABLE_REPORT_ONLY.into()
        })
    }

    /// The engine's reasons for the initial selection, or a summary for an older or sample scan.
    pub fn unticked_reasons(&self) -> Vec<&str> {
        if self.checked {
            return Vec::new();
        }
        if self.contains_kept {
            return vec![text::WHY_CONTAINS_KEPT];
        }
        if self.kept {
            return vec![text::WHY_KEPT];
        }
        if self.refused {
            return vec![if self.refusal_reason.is_empty() {
                text::CANNOT_BE_QUARANTINED
            } else {
                &self.refusal_reason
            }];
        }
        if self.initially_ticked {
            return vec![text::INITIALLY_TICKED];
        }
        if self.default_tick_withheld_on_rescan {
            return Vec::new();
        }
        let reasons: Vec<_> = self
            .warnings
            .iter()
            .filter(|warning| warning.code == row_mark::PRESELECTION_REASON)
            .map(|warning| warning.message.as_str())
            .collect();
        if !reasons.is_empty() {
            return reasons;
        }
        let fallback = self
            .warnings
            .iter()
            .find(|warning| warning.code != row_mark::REMOVE_IF_EMPTY);
        vec![fallback.map_or_else(
            || match self.wire_band {
                Band::Safe => text::SAFE_UNTICKED,
                Band::Likely => text::LIKELY_UNTICKED,
                Band::Weak => text::WEAK_UNTICKED,
                Band::Blocked => text::UNTICKABLE_PROTECTED,
            },
            |warning| warning.message.as_str(),
        )]
    }

    /// A row of `scan.candidates`, ticked as Purge preselected it.
    pub fn from_row(
        row: CandidateRow,
        label: Option<DescribeLabel>,
        current_user_sid: Option<&str>,
    ) -> Self {
        let label =
            label.and_then(|describe| describe(&row.display_name, row.kind, current_user_sid));
        Self {
            group_name: group_name_of(row.category, row.kind).into(),
            look: Look::of(row.band),
            wire_band: row.band,
            category: row.category,
            kind: row.kind,
            owner_program: row.owner_program,
            size_bytes: row.size_bytes,
            warnings: row.warnings,
            preselected: row.preselected,
            initially_ticked: false,
            default_tick_withheld_on_rescan: false,
            checked: row.preselected,
            candidate_id: row.candidate_id,
            display_name: row.display_name,
            label,
            refused: false,
            refusal_reason: String::new(),
            attention: false,
            evidence: Vec::new(),
            blockers: Vec::new(),
            kept: false,
            contains_kept: false,
        }
    }

    /// The row's main line: the registry label's title, else the display name.
    pub fn title(&self) -> &str {
        self.label
            .as_ref()
            .map_or(&self.display_name, |label| &label.title)
    }

    /// The row's readable location line; empty when the row shows the raw name.
    pub fn location(&self) -> &str {
        self.label.as_ref().map_or("", |label| &label.location)
    }

    /// User data: the category, or a warning that says so.
    pub fn is_user_data(&self) -> bool {
        self.category == Category::UserData || self.warning_code_has("userdata")
    }

    /// Blocked items are listed under "Protected" and never ticked.
    pub fn is_protected(&self) -> bool {
        self.wire_band == Band::Blocked || self.contains_kept
    }

    /// A weak match: hidden by default, never ticked for you.
    pub fn is_weak(&self) -> bool {
        self.wire_band == Band::Weak && !self.contains_kept
    }

    /// Report-only items are shown, never acted on. The row does not carry the plan action, so this
    /// is read from a warning the broker may attach; `plan.create`'s refusals remain the authority.
    pub fn is_report_only(&self) -> bool {
        self.warning_code_has("reportonly")
    }

    /// Another user's leftover (M4 F5, `OtherProfile`): shown only, never ticked.
    pub fn is_other_profile(&self) -> bool {
        self.has_mark(row_mark::OTHER_PROFILE)
    }

    /// The user whose profile holds it, as the broker's line names them; "another user" when it
    /// does not.
    pub fn other_user(&self) -> String {
        self.warnings
            .iter()
            .find(|w| w.code.trim().eq_ignore_ascii_case(row_mark::OTHER_PROFILE))
            .and_then(|w| user_of(&w.message))
            .unwrap_or_else(|| text::ANOTHER_USER.to_owned())
    }

    /// Found by a scanner (or a place of one) without rig coverage yet (I5): at most Likely.
    pub fn is_new_scanner(&self) -> bool {
        self.has_mark(row_mark::NEW_SCANNER)
    }

    /// Found or marked by a knowledge pack (I6): it only suggests.
    pub fn is_kb_pack(&self) -> bool {
        self.has_mark(row_mark::KB_PACK)
    }

    /// An empty key nobody claims, for the opt-in Tidy-up group (X-SYSTIDY).
    pub fn is_tidy_up(&self) -> bool {
        self.has_mark(TIDY_UP_MARK)
    }

    /// Whether the user may tick it. Protected, report-only, other users' and kept rows never.
    pub fn selectable(&self) -> bool {
        !self.is_protected()
            && !self.is_report_only()
            && !self.is_other_profile()
            && !self.kept
            && !self.refused
    }

    /// Purge never ticks it for you, whatever the broker said: a scanner or pack without its VM
    /// gate (I5, I6), a Tidy-up row, or a kept row. The page's second guard after the policy's.
    pub fn never_preselected(&self) -> bool {
        self.is_new_scanner() || self.is_kb_pack() || self.is_tidy_up() || self.kept
    }

    /// What the user can do about a report-only row elsewhere, when Purge knows; read from the
    /// broker's name of it, display only.
    pub fn report_hint(&self) -> Option<ReportHint> {
        if !self.is_report_only() || self.is_other_profile() {
            return None;
        }
        ReportHint::of(&self.display_name)
    }

    /// Its size, or empty.
    pub fn size_text(&self) -> String {
        self.size_bytes.map(format_size).unwrap_or_default()
    }

    /// What the item is and what it belongs to, in words (the detail pane's "Kind" line).
    pub fn kind_text(&self) -> String {
        format!("{} · {}", self.kind.label(), category_words(self.category))
    }

    /// The row's reason line: the user's rule, another user's profile or the Tidy-up group first,
    /// then the broker's words.
    pub fn why(&self) -> Cow<'_, str> {
        if self.contains_kept {
            Cow::Borrowed(text::WHY_CONTAINS_KEPT)
        } else if self.kept {
            Cow::Borrowed(text::WHY_KEPT)
        } else if self.is_other_profile() {
            Cow::Owned(text::why_other_user(&self.other_user()))
        } else if self.is_tidy_up() && self.blockers.is_empty() {
            Cow::Borrowed(text::WHY_TIDY_UP)
        } else if let Some(blocker) = self.blockers.first() {
            Cow::Borrowed(blocker)
        } else if let Some(warning) = self
            .warnings
            .iter()
            .find(|warning| !self.checked || warning.code != row_mark::PRESELECTION_REASON)
        {
            Cow::Borrowed(&warning.message)
        } else if self.refused && !self.refusal_reason.is_empty() {
            Cow::Borrowed(&self.refusal_reason)
        } else {
            Cow::Borrowed(match self.look {
                Look::Safe => text::WHY_SAFE,
                Look::Likely => text::WHY_LIKELY,
                Look::Weak => text::WHY_WEAK,
                Look::Protected => text::WHY_PROTECTED,
            })
        }
    }

    pub(crate) fn apply_keep(&mut self, keep: &crate::keep::KeepList) {
        self.kept = keep.keeps(self.kind, &self.display_name);
        self.contains_kept = !self.is_report_only()
            && !self.has_mark(row_mark::REMOVE_IF_EMPTY)
            && keep
                .rules()
                .iter()
                .any(|rule| rule.lies_inside(self.kind, &self.display_name));
        self.look = Look::of(if self.contains_kept {
            Band::Blocked
        } else {
            self.wire_band
        });
    }

    fn warning_code_has(&self, needle: &str) -> bool {
        self.warnings
            .iter()
            .any(|w| w.code.to_ascii_lowercase().contains(needle))
    }

    fn has_mark(&self, mark: &str) -> bool {
        self.warnings
            .iter()
            .any(|w| w.code.trim().eq_ignore_ascii_case(mark))
    }
}

/// The user of the broker's `OtherProfile` line ("Kept: in <user>'s profile. …").
fn user_of(line: &str) -> Option<String> {
    let rest = line.strip_prefix("Kept: in ")?;
    let user = rest[..rest.find("'s profile")?].trim();
    (!user.is_empty() && user.chars().count() <= 256 && !user.chars().any(char::is_control))
        .then(|| user.to_owned())
}

/// What a report-only row's detail pane says the user can do elsewhere (ENGINE_PLAN §9: "each has
/// an Open Settings link where it applies"). Known from the broker's name of the row only; a row
/// Purge cannot place has no hint, never a wrong one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReportHint {
    /// A Microsoft Defender exclusion (SYS-DEFENDER).
    Defender,
    /// A network profile, signature, name-resolution rule or adapter (SYS-NETWORK).
    Network,
    /// A folder of the ClickOnce store (X-CLICKONCE).
    ClickOnce,
    /// A default-app choice (`UserChoice`).
    UserChoice,
    /// A folder of `Windows\Installer` (FS-INSTALLERICONS).
    Installer,
    /// A link in WinGet's `Links` folder (FS-DANGLINGLINKS).
    Link,
}

impl ReportHint {
    /// The hint of a report-only row named `name`, when Purge knows the place.
    pub fn of(name: &str) -> Option<ReportHint> {
        let has = |needle: &str| casefold::contains_ignore_case(name, needle);
        if has(r"\Windows Defender\Exclusions\") {
            Some(ReportHint::Defender)
        } else if has(r"\NetworkList\")
            || has(r"\DnsPolicyConfig")
            || has(r"\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}\")
        {
            Some(ReportHint::Network)
        } else if has(r"\Apps\2.0\") {
            Some(ReportHint::ClickOnce)
        } else if has(r"\UserChoice\")
            || casefold::to_upper_invariant(name).ends_with(r"\USERCHOICE")
        {
            Some(ReportHint::UserChoice)
        } else if has(r"\Windows\Installer\") {
            Some(ReportHint::Installer)
        } else if has(r"\WinGet\Links\") {
            Some(ReportHint::Link)
        } else {
            None
        }
    }

    /// The hint's words (`DHintText`).
    pub fn text(self) -> &'static str {
        match self {
            ReportHint::Defender => text::HINT_DEFENDER,
            ReportHint::Network => text::HINT_NETWORK,
            ReportHint::ClickOnce => text::HINT_CLICKONCE,
            ReportHint::UserChoice => text::HINT_USER_CHOICE,
            ReportHint::Installer => text::HINT_INSTALLER,
            ReportHint::Link => text::HINT_LINK,
        }
    }

    /// The Windows page "Open Settings" opens (`DHintSettingsLink`), where there is one. Fixed
    /// strings only: nothing of the row goes into what is opened.
    pub fn settings_uri(self) -> Option<&'static str> {
        match self {
            ReportHint::Defender => Some("windowsdefender://threatsettings"),
            ReportHint::Network => Some("ms-settings:network-status"),
            ReportHint::ClickOnce => Some("ms-settings:appsfeatures"),
            ReportHint::UserChoice => Some("ms-settings:defaultapps"),
            ReportHint::Installer | ReportHint::Link => None,
        }
    }
}

fn category_words(category: Category) -> &'static str {
    match category {
        Category::AppFiles => "the program's files",
        Category::AppData => "the program's settings and data",
        Category::UserData => "your own data",
        Category::Cache => "a cache",
        Category::Registration => "the program's registration",
        Category::Association => "a file type or link association",
        Category::ShellCom => "Explorer and COM registration",
        Category::Startup => "something that starts with Windows",
        Category::System => "a system setting",
        Category::Privacy => "usage traces",
        Category::Package => "an app package",
    }
}

/// The list group of a category and kind.
pub fn group_name_of(category: Category, kind: ItemKind) -> &'static str {
    use ItemKind as K;
    match (category, kind) {
        (Category::Association, _) => text::GROUP_ASSOCIATIONS,
        (Category::ShellCom, _) => text::GROUP_SHELL,
        (Category::Privacy, _) => text::GROUP_PRIVACY,
        (Category::Package, _) | (_, K::Package) => text::GROUP_PACKAGES,
        (Category::Startup, _) | (_, K::Service | K::Task) => text::GROUP_SERVICES,
        (_, K::FirewallRule) => text::GROUP_FIREWALL,
        (Category::Registration, _) | (_, K::RegistryKey | K::RegistryValue | K::RegistryData) => {
            text::GROUP_REGISTRY
        }
        _ => text::GROUP_FILES,
    }
}

/// A size in B, KB, MB, GB or TB: one decimal below 100, none above.
pub fn format_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else if value >= 100.0 {
        format!("{value:.0} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// What a group is. Only a [`GroupKind::List`] group's box ticks anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GroupKind {
    /// One of the eight list groups.
    List,
    /// Tidy-up (M4 F4): opt-in, collapsed at first, no group box; its rows are ticked one by one.
    TidyUp,
    /// Protected: never removed.
    Protected,
    /// Report only: shown, never removed.
    ReportOnly,
    /// Other users' leftovers (M4 F5): shown, never removed.
    OtherUsers,
}

/// One group header: the eight list groups, Tidy-up, then the Protected, report-only and Other
/// users sections. Holds the indexes of its items in the page's item list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeftoverGroup {
    /// Its name.
    pub name: String,
    /// What it is.
    pub kind: GroupKind,
    /// A section (Protected, report only, Other users): no tick box.
    pub is_section: bool,
    /// Whether its rows are shown.
    pub expanded: bool,
    /// Its items, as indexes into the page's item list.
    pub items: Vec<usize>,
}

/// One row of the plan's attention list, from `plan.create` itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttentionRow {
    /// The candidate (it may be one absorbed into another, so not in the list).
    pub candidate_id: CandidateRef,
    /// The name shown.
    pub display_name: String,
    /// Its band.
    pub look: Look,
    /// What kind of thing it is.
    pub kind: ItemKind,
    /// Bytes, for files and folders.
    pub size_bytes: Option<u64>,
    /// Why it needs attention.
    pub reasons: Vec<AttentionReason>,
}

impl AttentionRow {
    /// Its size, or empty.
    pub fn size_text(&self) -> String {
        self.size_bytes.map(format_size).unwrap_or_default()
    }

    /// The reasons in words, joined by " · ".
    pub fn reasons_text(&self) -> String {
        self.reasons
            .iter()
            .map(|reason| match reason {
                AttentionReason::UserData => "holds your data",
                AttentionReason::NotPreselected => "you ticked it; Purge did not preselect it",
                AttentionReason::Large => "very large",
                AttentionReason::NoUndo => "cannot be put back",
                AttentionReason::Inside => "inside another item",
                AttentionReason::Name => "its name needed escaping",
            })
            .collect::<Vec<_>>()
            .join(" · ")
    }
}

/// The Firefox sample of `--sample` and the Settings preview; no scan exists for it.
pub fn sample_items(label: Option<DescribeLabel>) -> Vec<LeftoverItem> {
    use Category as C;
    use ItemKind as K;
    #[allow(clippy::type_complexity)]
    let rows: [(u64, &str, &str, Look, Category, ItemKind, u64, bool, &str); 10] = [
        (
            1,
            r"C:\Users\tester\AppData\Local\Mozilla",
            text::GROUP_FILES,
            Look::Safe,
            C::AppData,
            K::Folder,
            2_726_297,
            true,
            "App cache · only Firefox data inside · vendor folder",
        ),
        (
            2,
            r"C:\ProgramData\Mozilla-1de4eec8-1241-4177-a864-e594e8d1fb38",
            text::GROUP_FILES,
            Look::Safe,
            C::AppData,
            K::Folder,
            98_304,
            true,
            "",
        ),
        (
            3,
            r"C:\Users\tester\AppData\Roaming\Mozilla",
            text::GROUP_FILES,
            Look::Likely,
            C::UserData,
            K::Folder,
            2_202_009,
            false,
            "",
        ),
        (
            4,
            r"HKCU\Software\Mozilla\Firefox",
            text::GROUP_REGISTRY,
            Look::Safe,
            C::Registration,
            K::RegistryKey,
            0,
            true,
            "",
        ),
        (
            5,
            r"HKLM\Software\Classes\FirefoxHTML-308046B0AF4A39CB",
            text::GROUP_ASSOCIATIONS,
            Look::Safe,
            C::Association,
            K::RegistryKey,
            0,
            true,
            "",
        ),
        (
            6,
            r"HKLM\Software\Classes\CLSID\{1814CEEB-49E2-407F-AF99-FA755A7D2607}",
            text::GROUP_SHELL,
            Look::Likely,
            C::ShellCom,
            K::RegistryKey,
            0,
            false,
            "",
        ),
        (
            7,
            "Task: Firefox Default Browser Agent 308046B0AF4A39CB",
            text::GROUP_SERVICES,
            Look::Safe,
            C::Registration,
            K::Task,
            0,
            true,
            "",
        ),
        (
            8,
            "Service: Mozilla Maintenance Service",
            text::GROUP_SERVICES,
            Look::Likely,
            C::Registration,
            K::Service,
            0,
            false,
            "",
        ),
        (
            9,
            r"C:\Windows\Prefetch",
            text::GROUP_PROTECTED,
            Look::Protected,
            C::System,
            K::Folder,
            0,
            false,
            "",
        ),
        (
            10,
            r"C:\Users\tester\AppData\Local\Temp\firefox-crash-reports",
            text::GROUP_FILES,
            Look::Weak,
            C::Cache,
            K::Folder,
            655_360,
            false,
            "",
        ),
    ];
    rows.into_iter()
        .map(|(id, name, group, look, category, kind, bytes, pre, why)| {
            sample_item(
                id,
                name.into(),
                group,
                look,
                category,
                kind,
                bytes,
                pre,
                why,
                label,
            )
        })
        .collect()
}

/// `count` items for the launch bench's S3 timer (M3 design 9.1, "S3 page open, 2,000-item
/// fixture"): the sample items repeated in order, each copy with its own id and a numbered name, so
/// every group of the sample, the Protected section included, grows in proportion.
pub fn sample_fixture(count: usize, label: Option<DescribeLabel>) -> Vec<LeftoverItem> {
    let template = sample_items(label);
    (0..count)
        .map(|i| {
            let t = &template[i % template.len()];
            let copy = i / template.len();
            let name = if copy == 0 {
                t.display_name.clone()
            } else {
                format!(r"{}\fixture-{copy:04}", t.display_name)
            };
            sample_item(
                i as u64 + 1,
                name,
                &t.group_name,
                t.look,
                t.category,
                t.kind,
                t.size_bytes.unwrap_or(0),
                t.preselected,
                t.blockers.first().map_or("", String::as_str),
                label,
            )
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn sample_item(
    id: u64,
    name: String,
    group: &str,
    look: Look,
    category: Category,
    kind: ItemKind,
    bytes: u64,
    preselected: bool,
    why: &str,
    label: Option<DescribeLabel>,
) -> LeftoverItem {
    LeftoverItem {
        candidate_id: CandidateRef::from_bits(id),
        label: label.and_then(|describe| describe(&name, kind, None)),
        display_name: name,
        group_name: group.into(),
        look,
        wire_band: look.band(),
        category,
        kind,
        owner_program: None,
        size_bytes: (bytes != 0).then_some(bytes),
        warnings: if category == Category::UserData {
            vec![Warning {
                code: row_mark::PRESELECTION_REASON.into(),
                message: "This folder may contain your browser profile, settings and browsing history. Purge leaves it unticked so you can decide what to keep.".into(),
            }]
        } else {
            Vec::new()
        },
        preselected,
        initially_ticked: false,
        default_tick_withheld_on_rescan: false,
        checked: false,
        refused: false,
        refusal_reason: String::new(),
        attention: false,
        evidence: Vec::new(),
        blockers: if why.is_empty() {
            Vec::new()
        } else {
            vec![why.into()]
        },
        kept: false,
        contains_kept: false,
    }
}
