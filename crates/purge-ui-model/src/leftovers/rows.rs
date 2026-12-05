//! What the Leftovers view draws, computed from the model: the flattened list (the port of
//! `LeftoversRow.cs`), the detail pane, the band chips and bar, the footer and the bars
//! (`LeftoversView.xaml.cs`). Plain values; the view only lays them out.

use purge_rpc::methods::{CandidateRef, ItemKind};

use super::item::{GroupKind, LeftoverItem, Look, format_size};
use super::{LeftoversModel, LeftoversPhase, can_keep, text};
use crate::info_bar::{InfoBar, Severity};

/// One row of the flattened, virtualized list (design 9.4): a group header or a candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeftoversRow {
    /// A group header; `hidden` is how many of its rows the list hides (weak matches).
    Group {
        /// The group's index in [`LeftoversModel::groups`].
        group: usize,
        /// Its rows the list hides.
        hidden: usize,
    },
    /// A candidate: its index in [`LeftoversModel::items`].
    Item(usize),
}

/// A group header as drawn.
#[derive(Debug, Clone, PartialEq)]
pub struct GroupHeader {
    /// Its name.
    pub name: String,
    /// The rows the list shows under it, and how many it hides ("4" never heads 3 rows).
    pub count_text: String,
    /// The box: ticked, unticked, or `None` for some ticked.
    pub checked: Option<bool>,
    /// The share of its items that are ticked, 0 to 1 (the WinUI bar is 120 px at 1).
    pub bar_fraction: f64,
    /// The cell meter (mockup rev 4 `.gbar`): the group's share of the whole scan's measured
    /// bytes, 0 to 1.
    pub size_fraction: f64,
    /// The rows its box would tick (eligible: not Protected, refused, kept, report-only, another
    /// user's or Tidy-up), hidden weak matches included.
    pub eligible: usize,
    /// "n of m selected".
    pub bar_tip: String,
    /// Its bytes, or "n of m" when it has none.
    pub size_text: String,
    /// Whether its rows are shown (the chevron).
    pub expanded: bool,
    /// Every group but Tidy-up has a box, so the headers look alike (DECISIONS 329: Tidy-up has
    /// none; its rows are ticked one by one).
    pub tick_visible: bool,
    /// The box works where the group has eligible rows; with none it stays, disabled, and says
    /// why ([`Self::tick_tip`]).
    pub tick_enabled: bool,
    /// Why a box is disabled; `None` when it is enabled.
    pub tick_tip: Option<&'static str>,
    /// A section (Protected, report only, Other users).
    pub is_section: bool,
    /// What the group is.
    pub kind: GroupKind,
}

/// A candidate row as drawn.
#[derive(Debug, Clone, PartialEq)]
pub struct ItemRow {
    /// The candidate.
    pub candidate_id: CandidateRef,
    /// The main line: a registry item in words, else the raw name.
    pub title: String,
    /// The location line of a labelled row; empty otherwise.
    pub location: String,
    /// A registry item with a label: title, location, and the raw path as tooltip.
    pub labelled: bool,
    /// The exact path on hover; `None` for rows that already show it.
    pub raw_tip: Option<String>,
    /// The reason line.
    pub why: String,
    /// Its size, or empty.
    pub size_text: String,
    /// "Shared with …", or empty.
    pub owner_text: String,
    /// 0.6 for a Protected row, else 1.
    pub path_opacity: f64,
    /// Its tick.
    pub checked: bool,
    /// Whether it has a box (selectable rows only).
    pub check_visible: bool,
    /// Its band chip.
    pub look: Look,
    /// The lock glyph and "Protected" chip.
    pub protected: bool,
    /// The user-data chip.
    pub user_data: bool,
    /// The attention mark.
    pub attention: bool,
    /// The refused mark and its text.
    pub refused: bool,
    /// "Cannot be quarantined: …", or empty.
    pub refusal_text: String,
    /// The first warning's text, or empty.
    pub warning_text: String,
    /// An "Always keep" rule keeps it (the "Kept" chip, no box).
    pub kept: bool,
    /// Another user's leftover (no box).
    pub other_user: bool,
}

impl ItemRow {
    /// Why its box is disabled (UIA description of the disabled box), or `None` when it has a
    /// box the user can tick.
    pub fn untickable_reason(&self) -> Option<String> {
        if self.check_visible {
            return None;
        }
        Some(if self.kept {
            text::A11Y_KEPT.to_owned()
        } else if self.protected {
            text::UNTICKABLE_PROTECTED.to_owned()
        } else if self.other_user {
            text::UNTICKABLE_OTHER_USER.to_owned()
        } else if self.refused && !self.refusal_text.is_empty() {
            self.refusal_text.clone()
        } else {
            text::UNTICKABLE_REPORT_ONLY.to_owned()
        })
    }
}

/// The glyph of an evidence line: ● explicit, ○ note, ⚠ warning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceGlyph {
    /// ● in green.
    Explicit,
    /// ○ in grey.
    Note,
    /// ⚠ in red.
    Warning,
}

impl EvidenceGlyph {
    /// The character.
    pub fn glyph(self) -> &'static str {
        match self {
            EvidenceGlyph::Explicit => "\u{25CF}",
            EvidenceGlyph::Note => "\u{25CB}",
            EvidenceGlyph::Warning => "\u{26A0}",
        }
    }
}

/// One line of evidence in the detail pane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceLine {
    /// Its glyph.
    pub glyph: EvidenceGlyph,
    /// Its text.
    pub text: String,
}

/// The detail pane of the selected candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetailPane {
    /// The label's title, for a labelled registry row.
    pub title: Option<String>,
    /// The raw name.
    pub path: String,
    /// Its band chip.
    pub look: Look,
    /// The Protected chip.
    pub protected: bool,
    /// The user-data chip.
    pub user_data: bool,
    /// Ticked, not ticked, never removed, cannot be quarantined.
    pub preselect: &'static str,
    /// Full reasons shown next to the current tick state.
    pub unticked_reasons: Vec<String>,
    /// "Cannot be quarantined: …" for a refused item.
    pub refused: Option<String>,
    /// Blockers, then evidence; a band line when there is neither.
    pub evidence: Vec<EvidenceLine>,
    /// Its size, or "—".
    pub contents: String,
    /// What happens to it.
    pub if_removed: String,
    /// What it is and what it belongs to.
    pub found_by: String,
    /// "Shared with ….", for an item another program shares.
    pub owner: Option<String>,
    /// Notes under the state line (`DNote_n`): another user's profile, the user's rule, a new
    /// scanner, a knowledge pack, Tidy-up.
    pub notes: Vec<String>,
    /// What the user can do about a report-only row elsewhere (`DHintText`).
    pub hint: Option<&'static str>,
    /// Where "Open Settings" goes for that hint (`DHintSettingsLink`), when there is a place.
    pub hint_uri: Option<&'static str>,
    /// "Always keep this" is offered (`KeepAlwaysButton`).
    pub can_keep: bool,
    /// An "Always keep" rule keeps it.
    pub kept: bool,
}

/// One evidence band of the whole scan: its items (hidden weak matches included) and their
/// measured bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BandPart {
    /// The band.
    pub look: Look,
    /// Its items.
    pub count: usize,
    /// Their measured bytes.
    pub bytes: u64,
    /// Its file items whose size is not known (registry and task items have none to know).
    pub unmeasured: usize,
}

/// The whole scan by evidence band (DESIGN_1_0 step 5; audit 2, 15, 36): Safe, Likely, Weak and
/// Protected or blocked, every item counted, the weak matches the list hides too. The bar's
/// denominator is the known bytes; items of unknown size are counted beside it. What is ticked
/// is the footer's and the verdict's, never this.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanBands {
    /// Safe, Likely, Weak, Protected, in that order.
    pub parts: [BandPart; 4],
    /// Every item of the scan.
    pub count: usize,
    /// Their measured bytes.
    pub bytes: u64,
    /// File items of unknown size.
    pub unmeasured: usize,
}

impl ScanBands {
    /// The legend's first entry: "Whole scan · 14 items · 5.6 MB measured", or with unknown
    /// sizes "Whole scan · 14 items · at least 5.6 MB · 2 unmeasured".
    pub fn whole_text(&self) -> String {
        let items = if self.count == 1 {
            "1 item".to_owned()
        } else {
            format!("{} items", self.count)
        };
        if self.unmeasured > 0 {
            format!(
                "Whole scan \u{b7} {items} \u{b7} at least {} \u{b7} {} unmeasured",
                format_size(self.bytes),
                self.unmeasured
            )
        } else {
            format!(
                "Whole scan \u{b7} {items} \u{b7} {} measured",
                format_size(self.bytes)
            )
        }
    }

    /// A band's legend entry: its word, its count, and its size when it has measured bytes
    /// ("Safe", "8", Some("2.7 MB")).
    pub fn part_text(part: &BandPart) -> (&'static str, String, Option<String>) {
        (
            part.look.word(),
            part.count.to_string(),
            (part.bytes > 0).then(|| format_size(part.bytes)),
        )
    }

    /// The bar's name for a screen reader: what the image shows, then the legend.
    pub fn said(&self) -> String {
        let mut out = format!("Whole scan by evidence band. {}", self.whole_text());
        for p in &self.parts {
            let (word, n, size) = Self::part_text(p);
            match size {
                Some(size) => out.push_str(&format!(". {word} {n} \u{b7} {size}")),
                None => out.push_str(&format!(". {word} {n}")),
            }
        }
        out
    }
}

/// The band chips and bar above the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BandSummary {
    /// Safe items.
    pub safe: usize,
    /// Likely and weak items.
    pub likely: usize,
    /// Protected items.
    pub protected: usize,
    /// "Safe n · size".
    pub safe_text: String,
    /// "Likely n · size".
    pub likely_text: String,
    /// "Protected n".
    pub protected_text: String,
}

/// The footer: counts, the verdict, the Move button and the delete-after box.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Footer {
    /// "n of m selected" (AutomationId `FooterCount`).
    pub count: String,
    /// "n items · size".
    pub verdict: String,
    /// " · size, n file items, ...".
    pub detail: String,
    /// The Move button works (a sample never moves anything).
    pub move_enabled: bool,
    /// Its words (AutomationId `MoveText`).
    pub move_text: String,
    /// Its tooltip, for the sample.
    pub move_tip: Option<&'static str>,
    /// The delete-after box's words.
    pub delete_after_text: &'static str,
    /// Its tooltip.
    pub delete_after_help: &'static str,
    /// Its tick.
    pub delete_after: bool,
    /// Whether it works (not on the sample).
    pub delete_after_enabled: bool,
    /// The hint next to the button.
    pub hint: &'static str,
}

/// A bar's button on the Leftovers page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeftoversAction {
    /// "Scan again" ([`LeftoversModel::rescan`]).
    ScanAgain,
    /// "Show the scan": the shell shows the scan the Uninstall page holds.
    ShowHeldScan,
    /// "Go to Uninstall".
    GoToUninstall,
}

impl LeftoversAction {
    /// The button's words.
    pub fn text(self) -> &'static str {
        match self {
            LeftoversAction::ScanAgain => text::BAR_SCAN_AGAIN,
            LeftoversAction::ShowHeldScan => text::BAR_SHOW_SCAN,
            LeftoversAction::GoToUninstall => text::BAR_GO_UNINSTALL,
        }
    }
}

impl LeftoversModel {
    /// Reasons for a row and its evidence pane, including a warning that cleared its tick.
    pub fn unticked_reasons<'a>(&self, item: &'a LeftoverItem) -> Vec<&'a str> {
        let mut reasons = item.unticked_reasons();
        if self.assist_can_retick(&item.candidate_id) {
            reasons.insert(0, text::ASSISTANT_UNTICKED);
        }
        reasons
    }

    /// The list's rows: every visible group's header, then its visible rows when it is expanded.
    pub fn rows(&self) -> Vec<LeftoversRow> {
        let mut rows = Vec::new();
        for group in self.visible_groups() {
            rows.push(LeftoversRow::Group {
                group,
                hidden: self.hidden_count(group),
            });
            if self.groups[group].expanded {
                rows.extend(
                    self.visible_items(group)
                        .into_iter()
                        .map(LeftoversRow::Item),
                );
            }
        }
        rows
    }

    /// A group header as drawn; `hidden` from its row.
    pub fn group_header(&self, group: usize, hidden: usize) -> Option<GroupHeader> {
        let g = self.groups.get(group)?;
        let members: Vec<&LeftoverItem> = g.items.iter().map(|&i| &self.items[i]).collect();
        let checked_count = members.iter().filter(|i| i.checked).count();
        let can_tick = self.group_can_tick(group);
        let eligible = self.group_eligible(group);
        // The box's state counts the rows the list shows: a hidden weak match neither empties nor
        // fills it (its first click shows them, `toggle_group`).
        // Mixed when rows the box does not tick (user data, suggestions with their own gates)
        // stay unticked beside ticked ones: they count toward the state, not toward the click.
        let selectable: Vec<&LeftoverItem> = members
            .iter()
            .copied()
            .filter(|i| i.selectable() && !i.is_tidy_up())
            .filter(|i| self.weak_shown(group) || !i.is_weak())
            .collect();
        let checked = if !can_tick || selectable.is_empty() {
            Some(false)
        } else if selectable.iter().all(|i| i.checked) {
            Some(true)
        } else if selectable.iter().any(|i| i.checked) {
            None
        } else {
            Some(false)
        };
        let bytes = self.group_bytes(group);
        let whole = self.scan_bands().bytes;
        Some(GroupHeader {
            name: g.name.clone(),
            count_text: text::group_count(members.len().saturating_sub(hidden), hidden),
            checked,
            bar_fraction: if members.is_empty() {
                0.0
            } else {
                checked_count as f64 / members.len() as f64
            },
            size_fraction: if whole > 0 {
                (bytes as f64 / whole as f64).clamp(0.0, 1.0)
            } else {
                0.0
            },
            eligible: eligible.len(),
            bar_tip: text::of_selected(checked_count, members.len()),
            size_text: if bytes > 0 {
                format_size(bytes)
            } else {
                text::entries(members.len())
            },
            expanded: g.expanded,
            // Every group but Tidy-up has a box (DESIGN_1_0 "Group header"); one with nothing
            // eligible keeps it, disabled, with the reason.
            tick_visible: g.kind != GroupKind::TidyUp,
            tick_enabled: can_tick,
            tick_tip: (!can_tick).then_some(if selectable.is_empty() {
                text::group_tick_tip(g.kind)
            } else {
                text::GROUP_TICK_OWN
            }),
            is_section: g.is_section,
            kind: g.kind,
        })
    }

    /// A candidate row as drawn.
    pub fn item_row(&self, index: usize) -> Option<ItemRow> {
        let item = self.items.get(index)?;
        let labelled = item.label.is_some();
        Some(ItemRow {
            candidate_id: item.candidate_id,
            title: item.title().to_owned(),
            location: item.location().to_owned(),
            labelled,
            raw_tip: labelled.then(|| item.display_name.clone()),
            why: item.why().into_owned(),
            size_text: item.size_text(),
            owner_text: match &item.owner_program {
                Some(owner) if !owner.is_empty() => format!("{}{owner}", text::SHARED_WITH),
                _ => String::new(),
            },
            path_opacity: if item.is_protected() { 0.6 } else { 1.0 },
            checked: item.checked,
            check_visible: item.selectable(),
            look: item.look,
            protected: item.is_protected(),
            user_data: item.is_user_data(),
            attention: item.attention,
            refused: item.refused,
            refusal_text: if item.refused {
                format!("{}{}", text::CANNOT_QUARANTINE, item.refusal_reason)
            } else {
                String::new()
            },
            warning_text: item
                .warnings
                .first()
                .map(|w| w.message.clone())
                .unwrap_or_default(),
            kept: item.kept,
            other_user: item.is_other_profile(),
        })
    }

    /// What a screen reader says for a row: the group and its count, or the item, its rating and
    /// whether it is ticked.
    pub fn row_name(&self, row: LeftoversRow) -> String {
        match row {
            LeftoversRow::Group { group, hidden } => self
                .group_header(group, hidden)
                .map(|h| format!("{}, {}", h.name, h.count_text))
                .unwrap_or_default(),
            LeftoversRow::Item(index) => {
                let Some(item) = self.items.get(index) else {
                    return String::new();
                };
                let band = if item.is_protected() {
                    text::BAND_PROTECTED
                } else {
                    item.look.word()
                };
                let state = if item.kept {
                    text::A11Y_KEPT
                } else if !item.selectable() {
                    text::CANNOT_BE_TICKED
                } else if item.checked {
                    text::A11Y_TICKED
                } else {
                    text::A11Y_NOT_TICKED
                };
                let user_data = if item.is_user_data() {
                    text::A11Y_USER_DATA
                } else {
                    ""
                };
                format!("{}, {band}{user_data}, {state}", item.title())
            }
        }
    }

    /// The detail pane of the selected candidate.
    pub fn detail(&self) -> Option<DetailPane> {
        let item = self.item(self.selected.as_ref()?)?;
        let reasons = self.unticked_reasons(item);
        let mut evidence: Vec<EvidenceLine> = item
            .blockers
            .iter()
            .map(|b| line(EvidenceGlyph::Warning, b))
            .chain(
                item.evidence
                    .iter()
                    .map(|e| line(EvidenceGlyph::Explicit, e)),
            )
            .collect();
        if evidence.is_empty() {
            let why = item.why();
            evidence.push(match item.look {
                Look::Protected => line(EvidenceGlyph::Note, &why),
                Look::Weak => line(EvidenceGlyph::Note, text::WEAK_NOTE),
                _ => line(EvidenceGlyph::Explicit, &why),
            });
        }
        evidence.retain(|line| !reasons.contains(&line.text.as_str()));
        let mut notes = Vec::new();
        if item.is_other_profile() {
            notes.push(text::note_other_user(&item.other_user()));
        }
        if item.kept {
            notes.push(text::NOTE_KEPT.to_owned());
        }
        if item.is_new_scanner() {
            notes.push(text::NOTE_NEW_SCANNER.to_owned());
        }
        if item.is_kb_pack() {
            notes.push(text::NOTE_KB_PACK.to_owned());
        }
        if item.is_tidy_up() {
            notes.push(text::NOTE_TIDY_UP.to_owned());
        }
        let hint = item.report_hint();
        let refusal = format!("{}{}", text::CANNOT_QUARANTINE, item.refusal_reason);
        let size = item.size_text();
        Some(DetailPane {
            title: item.label.as_ref().map(|l| l.title.clone()),
            path: item.display_name.clone(),
            look: item.look,
            protected: item.is_protected(),
            user_data: item.is_user_data(),
            preselect: if item.kept {
                text::KEPT_STATE
            } else if item.is_other_profile() || item.is_report_only() {
                text::SHOWN_ONLY
            } else if item.is_protected() {
                text::NEVER_REMOVED
            } else if item.refused {
                text::CANNOT_BE_QUARANTINED
            } else if item.checked {
                text::TICKED
            } else {
                text::NOT_TICKED
            },
            refused: item.refused.then(|| refusal.clone()),
            unticked_reasons: reasons.into_iter().map(str::to_owned).collect(),
            evidence,
            contents: if size.is_empty() {
                text::NO_CONTENTS.into()
            } else {
                size
            },
            if_removed: if item.is_protected()
                || item.is_report_only()
                || item.is_other_profile()
                || item.kept
            {
                text::NEVER_REMOVES_IT.into()
            } else if item.refused {
                refusal
            } else {
                text::MOVED_RESTORABLE.into()
            },
            // M5-UI: an item the watch of the uninstaller found says so first. Its evidence
            // lines are the only sign of that on the wire.
            found_by: if item.evidence.iter().any(|l| purge_model::is_trace_line(l)) {
                format!("{} · {}", text::FOUND_BY_WATCHING, item.kind_text())
            } else {
                item.kind_text()
            },
            owner: match &item.owner_program {
                Some(owner) if !owner.is_empty() => Some(format!("{}{owner}.", text::SHARED_WITH)),
                _ => None,
            },
            notes,
            hint: hint.map(|h| h.text()),
            hint_uri: hint.and_then(|h| h.settings_uri()),
            can_keep: self.phase == LeftoversPhase::Review && can_keep(item),
            kept: item.kept,
        })
    }

    /// The whole scan by evidence band, hidden weak matches included (the stacked bar and its
    /// legend). A Protected or blocked item counts as Protected whatever its band.
    pub fn scan_bands(&self) -> ScanBands {
        let looks = [Look::Safe, Look::Likely, Look::Weak, Look::Protected];
        let band = |i: &LeftoverItem| {
            if i.is_protected() {
                Look::Protected
            } else if i.is_weak() {
                Look::Weak
            } else {
                i.look
            }
        };
        let sizeless = |i: &LeftoverItem| {
            !matches!(
                i.kind,
                ItemKind::File | ItemKind::Folder | ItemKind::Unknown
            )
        };
        let parts = looks.map(|look| {
            let members = self.items.iter().filter(|i| band(i) == look);
            let mut part = BandPart {
                look,
                count: 0,
                bytes: 0,
                unmeasured: 0,
            };
            for i in members {
                part.count += 1;
                match i.size_bytes {
                    Some(b) => part.bytes += b,
                    None if !sizeless(i) => part.unmeasured += 1,
                    None => {}
                }
            }
            part
        });
        ScanBands {
            count: parts.iter().map(|p| p.count).sum(),
            bytes: parts.iter().map(|p| p.bytes).sum(),
            unmeasured: parts.iter().map(|p| p.unmeasured).sum(),
            parts,
        }
    }

    /// The band chips and bar.
    pub fn band_summary(&self) -> BandSummary {
        let sum = |looks: &[Look]| -> u64 {
            self.items
                .iter()
                .filter(|i| looks.contains(&i.look))
                .map(|i| i.size_bytes.unwrap_or(0))
                .sum()
        };
        let count = |looks: &[Look]| {
            self.items
                .iter()
                .filter(|i| looks.contains(&i.look))
                .count()
        };
        let (safe, likely, protected) = (
            count(&[Look::Safe]),
            count(&[Look::Likely, Look::Weak]),
            count(&[Look::Protected]),
        );
        BandSummary {
            safe,
            likely,
            protected,
            safe_text: format!("Safe {safe} · {}", format_size(sum(&[Look::Safe]))),
            likely_text: format!(
                "Likely {likely} · {}",
                format_size(sum(&[Look::Likely, Look::Weak]))
            ),
            protected_text: format!("Protected {protected}"),
        }
    }

    /// The footer.
    pub fn footer(&self) -> Footer {
        let selected = self.selected_count();
        let chosen: Vec<&LeftoverItem> = self.chosen().collect();
        let kinds = |kinds: &[ItemKind]| chosen.iter().filter(|i| kinds.contains(&i.kind)).count();
        let files = [ItemKind::File, ItemKind::Folder, ItemKind::Unknown];
        let unmeasured = chosen
            .iter()
            .filter(|item| files.contains(&item.kind) && item.size_bytes.is_none())
            .count();
        let known = format_size(self.selected_bytes());
        let bytes = match unmeasured {
            0 => known,
            _ if chosen.iter().any(|item| item.size_bytes.is_some()) => {
                format!("at least {known} · {unmeasured} unmeasured")
            }
            _ => format!("Size unknown · {unmeasured} unmeasured"),
        };
        let mut parts = Vec::new();
        for (n, (one, many)) in [
            (kinds(&files), text::FILE_ITEM),
            (
                kinds(&[
                    ItemKind::RegistryKey,
                    ItemKind::RegistryValue,
                    ItemKind::RegistryData,
                ]),
                text::REGISTRY_ITEM,
            ),
            (
                kinds(&[ItemKind::Task, ItemKind::Service, ItemKind::FirewallRule]),
                text::TASK_ITEM,
            ),
        ] {
            if n > 0 {
                parts.push(text::part(n, one, many));
            }
        }
        // The mockup's footer: "8 of 12 selected · 2.7 MB" in bold, then "3 file items · 4
        // registry items · 1 task" small.
        let kinds_text = parts.join(" \u{b7} ");
        Footer {
            count: format!(
                "{} \u{b7} {bytes}",
                text::of_selected(selected, self.selectable_count())
            ),
            verdict: text::verdict(selected, &bytes),
            detail: kinds_text,
            move_enabled: self.can_move() && !self.is_sample,
            move_text: self.move_text(),
            move_tip: self.is_sample.then_some(text::SAMPLE_MOVE_TIP),
            delete_after_text: text::DELETE_AFTER_TEXT,
            delete_after_help: text::DELETE_AFTER_HELP,
            delete_after: self.delete_after,
            delete_after_enabled: !self.is_sample,
            hint: if self.is_sample {
                text::SAMPLE_HINT
            } else if self.delete_after {
                text::TWO_PROMPTS_HINT
            } else {
                text::ONE_PROMPT_HINT
            },
        }
    }

    /// The bars above the page, in order. `held_scan` names the program whose scan the Uninstall
    /// page holds for this page; `queued_next` the next program "Uninstall N" queued (shown only
    /// while no scan is held).
    pub fn bars(
        &self,
        held_scan: Option<&str>,
        queued_next: Option<&str>,
    ) -> Vec<InfoBar<LeftoversAction>> {
        let mut bars = Vec::new();
        if let Some(name) = held_scan {
            // It does not replace a change's outcome on screen: it says when it comes.
            let changing = self.is_changing();
            let bar = InfoBar::new(
                Severity::Informational,
                text::bar_held_title(name),
                if changing {
                    text::BAR_HELD_CHANGING
                } else {
                    text::BAR_HELD_IDLE
                },
                false,
            );
            bars.push(if changing {
                bar
            } else {
                bar.with_action(LeftoversAction::ShowHeldScan)
            });
        } else if let Some(next) = queued_next {
            bars.push(
                InfoBar::new(
                    Severity::Informational,
                    text::bar_next_title(next),
                    text::BAR_NEXT_TEXT,
                    true,
                )
                .with_action(LeftoversAction::GoToUninstall),
            );
        }
        if let Some(error) = self.error.as_deref().filter(|e| !e.is_empty()) {
            bars.push(InfoBar::new(
                Severity::Error,
                text::BAR_REFUSED_OR_FAILED,
                error,
                true,
            ));
        } else if let Some(info) = self.info.as_deref().filter(|i| !i.is_empty()) {
            bars.push(InfoBar::new(Severity::Informational, "", info, true));
        }
        if !self.refusal_lines.is_empty() {
            let mut message = self
                .refusal_lines
                .iter()
                .take(5)
                .cloned()
                .collect::<Vec<_>>()
                .join(" · ");
            if self.refusal_lines.len() > 5 {
                message.push_str(&text::and_more(self.refusal_lines.len() - 5));
            }
            bars.push(InfoBar::new(
                Severity::Warning,
                text::BAR_SOME_REFUSED,
                message,
                true,
            ));
        }
        if self.rescan_offered {
            bars.push(
                InfoBar::new(
                    Severity::Informational,
                    text::BAR_BASELINE_TITLE,
                    text::BAR_BASELINE_TEXT,
                    true,
                )
                .with_action(LeftoversAction::ScanAgain),
            );
        }
        if let Some(rescan) = self.rescan_message.as_deref().filter(|m| !m.is_empty()) {
            bars.push(InfoBar::new(
                Severity::Success,
                text::BAR_RESCANNED,
                rescan,
                true,
            ));
        }
        if self.phase == LeftoversPhase::Review && self.is_sample {
            bars.push(InfoBar::new(
                Severity::Informational,
                text::BAR_SAMPLE_TITLE,
                text::BAR_SAMPLE_TEXT,
                true,
            ));
        } else if self.phase == LeftoversPhase::Review && self.is_forced() {
            // A forced scan ticks nothing on purpose (engine rule): say so.
            bars.push(InfoBar::new(
                Severity::Informational,
                text::BAR_FORCED_TITLE,
                text::BAR_FORCED_TEXT,
                true,
            ));
        }
        bars
    }
}

fn line(glyph: EvidenceGlyph, text: &str) -> EvidenceLine {
    EvidenceLine {
        glyph,
        text: text.to_owned(),
    }
}
