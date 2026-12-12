//! The Programs page's header and its "Needs attention" group (docs/DESIGN_1_0.md, "Programs and
//! scan intake", 1.0 UI plan step 3; mockup rev 4): the header statistics (the apps and their
//! size, what quarantine holds, what of it is past retention), the selection link with the count
//! hidden by the search or a filter, and the rows that need the user: programs removed outside
//! Purge and quarantined cleanups past their retention. Pure: the page and the vault's facts are
//! given.

use purge_model::ProgramId;

use super::page::RemovedGroupView;
use super::row::initial_of;
use super::rules;

/// What a statistic of the header is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatKind {
    /// "27 apps · 10.9 GB".
    Apps,
    /// "71.9 MB in quarantine · 6 cleanups": a link to History.
    Quarantine,
    /// "1.2 MB reclaimable".
    Reclaimable,
}

/// A run of a statistic's words; the figures are strong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatPart {
    /// The words.
    pub text: String,
    /// A figure: drawn in the text colour at 600.
    pub strong: bool,
}

/// One statistic of the header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderStat {
    /// Which.
    pub kind: StatKind,
    /// Its words, figures strong.
    pub parts: Vec<StatPart>,
    /// Its tooltip.
    pub tooltip: Option<&'static str>,
}

impl HeaderStat {
    /// The words as one text: the accessible name.
    pub fn text(&self) -> String {
        self.parts.iter().map(|p| p.text.as_str()).collect()
    }
}

/// What the quarantine store says, as far as the header needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultFacts {
    /// Not read yet.
    Reading,
    /// Read: the bytes held, the cleanups holding them, and the bytes past retention.
    Ready {
        /// Bytes held.
        bytes: u64,
        /// Cleanups that hold something.
        cleanups: usize,
        /// Bytes past retention: eligible for deletion.
        reclaimable: u64,
    },
    /// A broker call holds it: the figures may change.
    Busy,
    /// It could not be read.
    Unreadable,
}

/// The words of the header and the group.
pub mod text {
    /// The quarantine statistic's tooltip.
    pub const QUARANTINE_TIP: &str = "Open quarantine storage in History";
    /// The reclaimable statistic's tooltip.
    pub const RECLAIMABLE_TIP: &str = "Measured bytes in quarantine that are past retention";
    /// The selection link's tooltip.
    pub const SELECTION_TIP: &str = "Show the selected programs by name";
    /// The group's label.
    pub fn attention_label(n: usize) -> String {
        format!("Needs attention \u{b7} {n}")
    }
    /// A retention row's line.
    pub fn past_retention(size: &str, days: u32) -> String {
        format!("{size} in quarantine is past its {days} days \u{b7} eligible for deletion")
    }
    /// A retention row's button.
    pub const REVIEW_ELIGIBLE: &str = "Review eligible";
    /// More rows than shown.
    pub fn show_all(n: usize) -> String {
        format!("Show all {n}")
    }
    /// Back to the first rows.
    pub const SHOW_FEWER: &str = "Show fewer";
    /// The dismiss button's name.
    pub fn dismiss(name: &str) -> String {
        format!("Dismiss {name}")
    }
    /// Why Dismiss waits (its description while disabled; the row's line says the check runs).
    pub const DISMISS_WAITS: &str = "Dismiss is available when the check has finished";
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{} {}", n, if n == 1 { one } else { many })
}

fn strong(text: impl Into<String>) -> StatPart {
    StatPart {
        text: text.into(),
        strong: true,
    }
}

fn plain(text: impl Into<String>) -> StatPart {
    StatPart {
        text: text.into(),
        strong: false,
    }
}

/// The header's statistics: the apps with their installed size ("at least" while some sizes are
/// still unmeasured), what quarantine holds, and the measured bytes past retention. A store that
/// is read, held or unreadable says so instead of a figure that may be stale. No score, no cards.
pub fn header_stats(
    apps: usize,
    bytes: i64,
    unmeasured: usize,
    vault: &VaultFacts,
) -> Vec<HeaderStat> {
    let noun = if apps == 1 {
        " app \u{b7} "
    } else {
        " apps \u{b7} "
    };
    let mut first = vec![strong(apps.to_string()), plain(noun)];
    if unmeasured > 0 {
        first.push(plain("at least "));
    }
    first.push(strong(rules::format_size(bytes)));
    let (quarantine, reclaimable) = match vault {
        VaultFacts::Ready {
            bytes,
            cleanups,
            reclaimable,
        } => (
            vec![
                strong(rules::format_size(*bytes as i64)),
                plain(format!(
                    " in quarantine \u{b7} {}",
                    plural(*cleanups, "cleanup", "cleanups")
                )),
            ],
            vec![
                strong(rules::format_size(*reclaimable as i64)),
                plain(" reclaimable"),
            ],
        ),
        VaultFacts::Reading => (
            vec![plain("Reading quarantine\u{2026}")],
            vec![plain("Reclaimable: reading\u{2026}")],
        ),
        VaultFacts::Busy => (
            vec![plain("Quarantine is busy")],
            vec![plain("Reclaimable after the current task")],
        ),
        VaultFacts::Unreadable => (
            vec![plain("Quarantine could not be read")],
            vec![plain("Reclaimable not known")],
        ),
    };
    vec![
        HeaderStat {
            kind: StatKind::Apps,
            parts: first,
            tooltip: None,
        },
        HeaderStat {
            kind: StatKind::Quarantine,
            parts: quarantine,
            tooltip: Some(text::QUARANTINE_TIP),
        },
        HeaderStat {
            kind: StatKind::Reclaimable,
            parts: reclaimable,
            tooltip: Some(text::RECLAIMABLE_TIP),
        },
    ]
}

/// The selection link beside Uninstall: "2 selected" and, apart, "1 hidden by filter"; `None`
/// with nothing ticked.
pub fn selection_link(ticked: usize, hidden: usize) -> Option<(String, Option<String>)> {
    (ticked > 0).then(|| {
        (
            format!("{ticked} selected"),
            (hidden > 0).then(|| format!("{hidden} hidden by filter")),
        )
    })
}

/// One ticked program, as the "Selected programs" dialog lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetView {
    /// The program.
    pub id: ProgramId,
    /// Its name.
    pub name: String,
    /// Its publisher (the tile's colour).
    pub publisher: String,
    /// The search or a filter hides it from the list.
    pub hidden: bool,
}

/// The "Selected programs" dialog's words.
pub mod dialog {
    /// Title.
    pub const TITLE: &str = "Selected programs";
    /// Text.
    pub const TEXT: &str = "Every ticked program is in the queue, including selections hidden by the search or filter.";
    /// The chip.
    pub const HIDDEN: &str = "Hidden by filter";
    /// The close button.
    pub const BACK: &str = "Back";
    /// The primary button.
    pub const REVIEW: &str = "Review first uninstall\u{2026}";
}

/// What a row of the group does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttentionKey {
    /// A program removed outside Purge.
    Removed(ProgramId),
    /// A quarantined cleanup past its retention, by its name.
    Retention(String),
}

/// The button of a row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttentionButton {
    /// Its label.
    pub label: &'static str,
    /// Whether it can be pressed.
    pub enabled: bool,
    /// Its tooltip (and, disabled, the reason).
    pub hint: Option<&'static str>,
    /// It stops a running check ("Stop") rather than starting one.
    pub stop: bool,
}

/// One row of "Needs attention".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttentionRow {
    /// What it stands for.
    pub key: AttentionKey,
    /// The name.
    pub name: String,
    /// The gone tile's letter.
    pub initial: String,
    /// The line under the name.
    pub line: String,
    /// Its button, if it has one.
    pub button: Option<AttentionButton>,
    /// Whether Dismiss can be pressed.
    pub can_dismiss: bool,
    /// Whether this row is selected (removed-outside-Purge rows only).
    pub selected: bool,
}

/// Bulk selection state for the removed-outside-Purge rows inside "Needs attention".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemovedBulkView {
    /// How many removed rows are selected.
    pub selected_count: usize,
    /// How many selected removed rows are currently hidden behind "Show all".
    pub hidden_selected_count: usize,
    /// How many removed rows can currently be selected and dismissed.
    pub dismissable_count: usize,
    /// Whether every dismissable removed row is selected.
    pub all_selected: bool,
    /// "Dismiss selected", "Dismiss selected (N)", or "Dismiss selected (N · M hidden)".
    pub dismiss_label: String,
    /// Whether "Dismiss selected" can be pressed (`selected_count > 0`).
    pub can_dismiss: bool,
}

/// The "Needs attention" group, first inside the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttentionView {
    /// "Needs attention · 3": all the rows, shown or not.
    pub label: String,
    /// The rows shown.
    pub rows: Vec<AttentionRow>,
    /// "Show all 7" while some are not shown, "Show fewer" once all are and more than
    /// [`MAX_ATTENTION`] are.
    pub more: Option<String>,
    /// Bulk selection controls when at least one removed-outside-Purge row is present.
    pub removed_bulk: Option<RemovedBulkView>,
}

/// How many rows the group shows before "Show all".
pub const MAX_ATTENTION: usize = 5;

/// A cleanup past retention.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PastRetention {
    /// The cleanup's name (the program it was for).
    pub name: String,
    /// Its bytes.
    pub bytes: u64,
    /// The days quarantine keeps files.
    pub days: u32,
}

/// The group: shown only on the Apps tab with no search and no filter (`plain_list`), and only
/// with something to say. `removed` is the page's removed-outside-Purge group as the page shows
/// it: its first [`MAX_ATTENTION`] rows, or every row while `show_all` (the page's
/// `show_all_removed`), with its `total` counting the rows not shown; `dismissed` the retention
/// rows dismissed this session.
pub fn attention(
    plain_list: bool,
    removed: Option<&RemovedGroupView>,
    retention: &[PastRetention],
    dismissed: &[String],
    show_all: bool,
) -> Option<AttentionView> {
    if !plain_list {
        return None;
    }
    let mut rows: Vec<AttentionRow> = Vec::new();
    for r in removed.map(|g| g.rows.as_slice()).unwrap_or_default() {
        rows.push(AttentionRow {
            key: AttentionKey::Removed(r.program_id.clone()),
            name: r.name.clone(),
            initial: r.initial.clone(),
            line: r.detail.clone(),
            button: r.button_visible.then(|| AttentionButton {
                label: r.button_text,
                enabled: r.can_check,
                hint: r.check_hint,
                stop: r.button_text == super::strings::removed::STOP,
            }),
            can_dismiss: r.can_dismiss,
            selected: r.selected,
        });
    }
    for p in retention.iter().filter(|p| !dismissed.contains(&p.name)) {
        rows.push(AttentionRow {
            key: AttentionKey::Retention(p.name.clone()),
            name: p.name.clone(),
            initial: initial_of(&p.name),
            line: text::past_retention(&rules::format_size(p.bytes as i64), p.days),
            button: Some(AttentionButton {
                label: text::REVIEW_ELIGIBLE,
                enabled: true,
                hint: None,
                stop: false,
            }),
            can_dismiss: true,
            selected: false,
        });
    }
    if rows.is_empty() {
        return None;
    }
    // The removed rows the page holds back until "Show all" count too.
    let held_back = removed.map_or(0, |g| g.total.saturating_sub(g.rows.len()));
    let total = rows.len() + held_back;
    let more = if total > MAX_ATTENTION {
        Some(if show_all {
            text::SHOW_FEWER.to_owned()
        } else {
            text::show_all(total)
        })
    } else {
        None
    };
    if !show_all {
        rows.truncate(MAX_ATTENTION);
    }
    let removed_bulk = removed.filter(|g| g.total > 0).map(|g| RemovedBulkView {
        selected_count: g.selected_count,
        hidden_selected_count: g.hidden_selected_count,
        dismissable_count: g.dismissable_count,
        all_selected: g.all_selected,
        dismiss_label: g.dismiss_selected_label.clone(),
        can_dismiss: g.can_dismiss_selected,
    });
    Some(AttentionView {
        label: text::attention_label(total),
        rows,
        more,
        removed_bulk,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::programs::page::RemovedRowView;

    fn removed_row(key: &str, name: &str, record: bool) -> RemovedRowView {
        RemovedRowView {
            program_id: format!("HKLM|64|{key}").parse().expect("an id"),
            name: name.into(),
            initial: initial_of(name),
            detail: if record {
                crate::programs::strings::removed::RECORD.into()
            } else {
                crate::programs::strings::removed::NO_RECORD.into()
            },
            button_text: crate::programs::strings::removed::CHECK,
            button_visible: record,
            can_check: true,
            check_hint: None,
            can_dismiss: true,
            selected: false,
        }
    }

    fn group(n: usize) -> RemovedGroupView {
        RemovedGroupView {
            header: String::new(),
            rows: (0..n)
                .map(|k| removed_row(&format!("P{k}"), &format!("Program {k}"), k == 0))
                .collect(),
            total: n,
            selected_count: 0,
            hidden_selected_count: 0,
            dismissable_count: n,
            all_selected: false,
            dismiss_selected_label: crate::programs::strings::removed::dismiss_selected(0, 0),
            can_dismiss_selected: false,
        }
    }

    /// The group as the page gives it before "Show all": the first five rows of `n`.
    fn cut(n: usize) -> RemovedGroupView {
        let mut g = group(n);
        g.rows.truncate(MAX_ATTENTION);
        g
    }

    fn itunes() -> PastRetention {
        PastRetention {
            name: "iTunes".into(),
            bytes: 1_258_291,
            days: 30,
        }
    }

    fn joined(stats: &[HeaderStat]) -> Vec<String> {
        stats.iter().map(HeaderStat::text).collect()
    }

    #[test]
    fn the_header_counts_apps_and_says_quarantine_and_reclaimable_bytes() {
        let ready = VaultFacts::Ready {
            bytes: 75_392_614,
            cleanups: 6,
            reclaimable: 1_258_291,
        };
        let s = header_stats(27, 11_703_617_536, 0, &ready);
        assert_eq!(
            joined(&s),
            [
                "27 apps · 10.9 GB",
                "71.9 MB in quarantine · 6 cleanups",
                "1.2 MB reclaimable"
            ]
        );
        // The figures are the strong runs.
        let strong: Vec<&str> = s[0]
            .parts
            .iter()
            .filter(|p| p.strong)
            .map(|p| p.text.as_str())
            .collect();
        assert_eq!(strong, ["27", "10.9 GB"]);
        assert_eq!(s[1].tooltip, Some(text::QUARANTINE_TIP));
        assert_eq!(s[2].tooltip, Some(text::RECLAIMABLE_TIP));
        // One of each, and sizes still measured.
        let one = VaultFacts::Ready {
            bytes: 0,
            cleanups: 1,
            reclaimable: 0,
        };
        assert_eq!(
            joined(&header_stats(1, 5_000_000, 3, &one)),
            [
                "1 app · at least 4.8 MB",
                "0 B in quarantine · 1 cleanup",
                "0 B reclaimable"
            ]
        );
    }

    #[test]
    fn a_store_not_read_held_or_unreadable_gives_a_reason_not_a_stale_figure() {
        for (vault, q, r) in [
            (
                VaultFacts::Reading,
                "Reading quarantine…",
                "Reclaimable: reading…",
            ),
            (
                VaultFacts::Busy,
                "Quarantine is busy",
                "Reclaimable after the current task",
            ),
            (
                VaultFacts::Unreadable,
                "Quarantine could not be read",
                "Reclaimable not known",
            ),
        ] {
            let s = header_stats(3, 0, 0, &vault);
            assert_eq!(joined(&s)[1..], [q.to_owned(), r.to_owned()]);
            assert!(s[1].parts.iter().chain(&s[2].parts).all(|p| !p.strong));
        }
    }

    #[test]
    fn the_selection_link_says_the_hidden_count_apart() {
        assert_eq!(selection_link(0, 0), None);
        assert_eq!(selection_link(2, 0), Some(("2 selected".into(), None)));
        assert_eq!(
            selection_link(2, 1),
            Some(("2 selected".into(), Some("1 hidden by filter".into())))
        );
    }

    #[test]
    fn the_group_shows_on_the_plain_apps_list_only_and_pages_past_five() {
        let g = group(6);
        assert_eq!(attention(false, Some(&g), &[itunes()], &[], false), None);
        assert_eq!(
            attention(true, None, &[], &[], false),
            None,
            "nothing to say"
        );
        let v = attention(true, Some(&g), &[itunes()], &[], false).expect("the group");
        assert_eq!(v.label, "Needs attention · 7");
        assert_eq!(v.rows.len(), 5);
        assert_eq!(v.more.as_deref(), Some("Show all 7"));
        let all = attention(true, Some(&g), &[itunes()], &[], true).expect("the group");
        assert_eq!(all.rows.len(), 7, "the sixth removed program and the rest");
        assert_eq!(all.more.as_deref(), Some("Show fewer"));
        let last = all.rows.last().expect("a row");
        assert_eq!(last.key, AttentionKey::Retention("iTunes".into()));
        assert_eq!(
            last.line,
            "1.2 MB in quarantine is past its 30 days · eligible for deletion"
        );
        assert_eq!(
            last.button.as_ref().map(|b| b.label),
            Some("Review eligible")
        );
        // A row without a record has no button, only Dismiss.
        assert!(all.rows[1].button.is_none() && all.rows[1].can_dismiss);
        assert!(all.rows[0].button.is_some());
        // The page holds back the removed rows past five until Show all: they count, and Show
        // all is offered even with no retention row.
        let held = attention(true, Some(&cut(7)), &[], &[], false).expect("the group");
        assert_eq!(held.label, "Needs attention · 7");
        assert_eq!(held.rows.len(), 5);
        assert_eq!(held.more.as_deref(), Some("Show all 7"));
        let held = attention(true, Some(&cut(7)), &[itunes()], &[], false).expect("the group");
        assert_eq!(held.label, "Needs attention · 8");
        assert_eq!(held.more.as_deref(), Some("Show all 8"));
        // Three rows: no paging.
        let few = attention(true, Some(&group(2)), &[itunes()], &[], false).expect("the group");
        assert_eq!((few.rows.len(), few.more), (3, None));
        // A dismissed retention row is gone, and with it the group when it was the last.
        assert_eq!(
            attention(true, None, &[itunes()], &["iTunes".into()], false),
            None
        );
    }
}
