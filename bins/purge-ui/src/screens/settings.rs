//! The Settings page (docs/DESIGN_1_0.md, "Where everything lives", Settings; the mockup's
//! Settings page): a section index at the left and the sections' cards of rows beside it,
//! scrolled. Appearance holds the look's three choices (Theme, Accent colour, Use window
//! backdrop); the other sections hold what the WinUI app's `Views/SettingsView.xaml` had: the
//! choices a run starts from and the rule of what Purge ticks for you, the records card, the
//! "Always keep" rules and the knowledge packs, the quarantine's keeping times with "Open
//! quarantine", the assistant's services, its request history, privacy, the keyboard, and About
//! with the version, a link to the third-party notices (`THIRD-PARTY-NOTICES.txt` beside
//! Purge.exe) and the launch markers' expander in a development build.
//!
//! M4-EXT-UI adds the card `CardRecords`, "Programs Purge has recorded" (docs/M4_PLAN.md F3)
//! ([`records_card`]). M4-SETTINGS (docs/M4_PLAN.md F7) adds the choices that work: where a run's
//! quiet switch and restore-point box start (`PrefQuietSwitch`, `PrefRestorePoint`), scan or ask
//! after the uninstaller (`PrefAfterUninstall`), the weak matches' start (`PrefWeakSwitch`), other
//! profiles once the broker serves them (`PrefOtherProfilesSwitch`,
//! [`crate::prefs::OTHER_PROFILES_SERVED`]), and the About card's baseline line
//! (`AboutBaselineText`).
//!
//! Every choice applies at once, to the whole window, and is saved (`prefs`). Nothing here
//! pretends: a row whose subject this version does not let the user change says so and stays as
//! it is (DECISIONS 2026-11-24, "nothing on screen may pretend").

use crate::bars::Pane;
use mdshared_ui::dropdown::DROPDOWN_H;
use mdshared_ui::expander;
use mdshared_ui::gfx::{Face, Rect};
use mdshared_ui::overlay::draw_keycaps;
use mdshared_ui::toggle::TOGGLE_W;

use crate::look::{Choice, Preset, ThemeChoice};
use crate::model::{Model, Packs};
use crate::ui::{BUTTON_H, Id, Role, Style, Ui, grow, id};
use crate::view::{DD_AFTER, DD_PREF_RESTORE, THEME_CHOICE, View};
use mdshared_ui::glyph;
use mdshared_ui::segments::{self, SEGMENT_H};

const ROW_H: f32 = 66.0;
const GAP: f32 = 18.0;
const LABEL_H: f32 = 28.0;
const DD_W: f32 = 240.0;
const SWATCH: f32 = 26.0;
/// Between two swatches.
const SWATCH_GAP: f32 = 8.0;
/// The About card: the version line, the credit line and the third-party notices link.
const ABOUT_H: f32 = 104.0;
/// M4-SETTINGS: the About card's baseline line, when `engine.hello` answered.
const BASELINE_H: f32 = 22.0;
/// The section index's width, the gap beside it, the content's widest, and the width under which
/// the index goes above the content (the mockup's `.setgrid` and its 900 container query).
const INDEX_W: f32 = 168.0;
const INDEX_GAP: f32 = 20.0;
const BODY_MAX: f32 = 760.0;
const ONE_COLUMN_BELOW: f32 = 900.0;
/// One button of the index.
const INDEX_ROW: f32 = 32.0;

/// What a row holds at its right.
enum Control {
    Dropdown(Id),
    /// A segmented row (toolkit #154): its options' id name, their titles and the chosen one.
    /// Each option is `Id(name, n)`, n from 1.
    Segments(&'static str, Vec<&'static str>, usize),
    /// M4-SETTINGS: a switch, and its position.
    Switch(Id, bool),
    /// A switch the user cannot turn: what it says is a fact of this version.
    Locked(Id),
    Button(Id, &'static str),
    /// Lines of text under the title instead of a control.
    Facts(&'static str, &'static [&'static str]),
    /// The accent presets' swatches.
    Swatches,
}

struct Row {
    title: &'static str,
    detail: String,
    control: Control,
}

/// The id of the preset swatch at `i`.
pub fn swatch_id(i: usize) -> Id {
    Id("ColourSwatch", i as u32 + 1)
}

/// The index's sections, in order, with their glyphs. The user regrouped the mockup's ten into
/// four (DECISIONS 2026-12-04, "(user)"): each holds the old sections as parts under their
/// captions ([`groups`]).
pub const SECTIONS: [(&str, &str); 4] = [
    ("Appearance", glyph::SUN),
    ("Uninstall & leftovers", glyph::DELETE),
    ("Assistant & privacy", glyph::SPARK),
    ("Keyboard & about", glyph::KEYBOARD),
];

/// "Assistant & privacy" in [`SECTIONS`]: it holds the assistant's services, its request history
/// (the outbox) and privacy.
pub const ASSISTANT_SECTION: usize = 2;

/// The index's button of section `i`.
pub fn section_id(i: usize) -> Id {
    Id("SettingsSection", i as u32 + 1)
}

/// A part of the page a link outside the index scrolls to: its caption at the top of the view.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Anchor {
    Row(&'static str),
    Section(usize),
    Privacy,
    /// "Programs Purge has recorded" (the Programs page's bar about recording).
    Records,
    /// "Always keep" and the knowledge packs (the walk's way into a part of a long section; no
    /// link targets it).
    Leftovers,
    /// The assistant's services (the assistant's "Settings" link, `scroll_to_settings`).
    Assistant,
    /// The request history's row (the walk's; the assistant panes' links open the list itself).
    RequestHistory,
}

/// The id of caption `n` (from 0, in page order) over a part: read out by the part's name.
pub fn caption_id(n: usize) -> Id {
    Id("SettingsPartCaption", n as u32 + 1)
}

const TICKS: &[&str] = &[
    "After an uninstall, Purge ticks only leftovers it rates Safe. Likely items and weak matches wait for your own tick, and Protected items can never be ticked.",
    "When the uninstaller failed or Purge could not check that the program is gone, the scan is a forced one and nothing is ticked.",
    "You see the whole list and confirm it in Purge's security prompt before anything moves. History shows which items you can still put back.",
];

/// The three Appearance rows (DESIGN_1_0, Settings → Appearance; the mockup's words).
fn appearance_rows(m: &Model) -> Vec<Row> {
    let themes = ThemeChoice::ALL.iter().map(|t| t.title()).collect();
    vec![
        Row {
            title: "Theme",
            detail: "Light and Dark are flat. Bold is dark with a wash of the accent down the sidebar and behind the page title, and outlined cards.".into(),
            control: Control::Segments(THEME_CHOICE, themes, m.prefs.theme.index()),
        },
        Row {
            title: "Accent colour",
            detail: "An accent and a faint tint of the surfaces; in Bold it also colours the wash. High contrast uses the Windows colours.".into(),
            control: Control::Swatches,
        },
        Row {
            title: "Use window backdrop",
            detail: "Mica behind the title bar and sidebar where Windows supports it. Off under high contrast.".into(),
            control: Control::Switch(id("BackdropSwitch"), m.prefs.backdrop),
        },
    ]
}

fn quarantine_rows() -> Vec<Row> {
    vec![Row {
        title: "Keeping times",
        detail: "Files are kept 30 days; registry, service and task backups 180 days. When something expires, Purge offers to delete it and asks first; nothing is deleted on its own.".into(),
        control: Control::Button(id("OpenQuarantine"), "Open quarantine"),
    }]
}

/// The request history's row: what it keeps, and the button that opens the same list as the
/// assistant's "Request history".
fn request_history_rows() -> Vec<Row> {
    let cap = purge_assist::MAX_OUTBOX_BYTES / (1024 * 1024);
    vec![Row {
        title: "Request history",
        detail: format!(
            "Purge records requests before attempting delivery. It keeps up to {cap} MiB of local history."
        ),
        control: Control::Button(id("RequestHistoryButton"), "View requests"),
    }]
}

fn privacy_rows() -> Vec<Row> {
    vec![
        Row {
            title: "Recent searches",
            detail: "Searches stay on this PC.".into(),
            control: Control::Button(id("ClearRecentSearches"), "Clear recent searches"),
        },
        Row {
            title: "Purge sends no telemetry",
            detail: String::new(),
            control: Control::Facts(
                "PrivacyFact",
                &[
                    "You review built-in requests before sending. Outside clients need your permission to read each scan. After that, the client controls onward sharing.",
                ],
            ),
        },
    ]
}

fn update_rows(m: &Model) -> Vec<Row> {
    vec![
        Row {
            title: "Check for updates at start",
            detail: "Purge asks github.com for its newest release. It sends nothing about this PC or its programs.".into(),
            control: Control::Switch(id("PrefUpdateSwitch"), m.prefs.update_check),
        },
        Row {
            title: "Look for a newer version",
            detail: "Nothing is installed until you choose Update on the Programs page.".into(),
            control: Control::Button(id("CheckUpdates"), "Check now"),
        },
    ]
}

/// The width the title and detail of a row with a control have.
fn control_room(ui: &mut Ui, row: &Row, w: f32) -> f32 {
    let control_w = control_w(ui, row, w);
    w - 36.0 - control_w - 20.0
}

fn control_w(ui: &mut Ui, row: &Row, w: f32) -> f32 {
    match &row.control {
        Control::Dropdown(_) => DD_W.min(w * 0.4),
        Control::Locked(..) => ui.p.measure(Face::Ui, 13.0, "Always required"),
        Control::Switch(..) => TOGGLE_W,
        Control::Button(_, label) => ui.button_w(label, None),
        Control::Segments(_, labels, _) => segments::switch_width(ui.p, labels).min(w * 0.55),
        Control::Swatches => swatches_w(),
        Control::Facts(..) => 0.0,
    }
}

fn swatches_w() -> f32 {
    let n = Preset::ALL.len() as f32;
    n * SWATCH + (n - 1.0) * SWATCH_GAP
}

/// The height of a row: a fact row is as tall as its paragraphs, and a detail too long for one
/// line wraps.
fn row_h(ui: &mut Ui, row: &Row, w: f32) -> f32 {
    if let Control::Facts(_, lines) = &row.control {
        let tw = w - 36.0;
        let body: f32 = lines
            .iter()
            .map(|l| ui.p.paragraph_height(Face::Ui, 13.0, tw, l) + 8.0)
            .sum();
        return 40.0 + body + 6.0;
    }
    let room = control_room(ui, row, w);
    if ui.p.measure(Face::Ui, 12.0, &row.detail) <= room {
        return ROW_H;
    }
    let lines = ui.p.paragraph_height(Face::Ui, 12.0, room, &row.detail);
    (ROW_H - 18.0 + lines).max(ROW_H)
}

/// One part of the page beside the index, as it is laid out top to bottom.
enum Part {
    /// A card of rows, and the link anchor it answers to.
    Rows(Vec<Row>, Option<Anchor>),
    Records,
    /// The "Always keep" and "Knowledge packs" cards.
    Leftovers,
    Assistant,
    Keyboard,
    About,
}

impl Part {
    fn anchor(&self) -> Option<Anchor> {
        match self {
            Part::Records => Some(Anchor::Records),
            Part::Leftovers => Some(Anchor::Leftovers),
            Part::Assistant => Some(Anchor::Assistant),
            Part::Rows(_, anchor) => *anchor,
            _ => None,
        }
    }
}

/// The page's parts by section of [`SECTIONS`], each with the old section's name as its
/// caption where it helps (a section of one part has none: its title says it).
fn groups(m: &Model) -> [Vec<(Option<&'static str>, Part)>; 4] {
    [
        vec![(None, Part::Rows(appearance_rows(m), None))],
        vec![
            (Some("Uninstalling"), Part::Rows(uninstalling_rows(m), None)),
            (Some("Records"), Part::Records),
            (Some("Leftovers"), Part::Leftovers),
            (Some("Quarantine"), Part::Rows(quarantine_rows(), None)),
        ],
        vec![
            (Some("Assistant services"), Part::Assistant),
            (
                Some("Request history"),
                Part::Rows(request_history_rows(), Some(Anchor::RequestHistory)),
            ),
            (
                Some("Privacy"),
                Part::Rows(privacy_rows(), Some(Anchor::Privacy)),
            ),
        ],
        vec![
            (Some("Updates"), Part::Rows(update_rows(m), None)),
            (Some("Keyboard"), Part::Keyboard),
            (Some("About"), Part::About),
        ],
    ]
}

pub fn search_settings(m: &Model) -> Vec<(Anchor, &'static str, &'static str)> {
    let mut rows = Vec::new();
    for (section, parts) in groups(m).into_iter().enumerate() {
        let name = SECTIONS[section].0;
        for (caption, part) in parts {
            let group = caption.unwrap_or(name);
            if let Part::Rows(settings, _) = &part {
                rows.extend(
                    settings
                        .iter()
                        .map(|r| (Anchor::Row(r.title), r.title, group)),
                );
            } else if let Some(title) = caption {
                let anchor = part.anchor().unwrap_or(Anchor::Section(section));
                rows.push((anchor, title, name));
            }
        }
    }
    rows
}

/// A section's title over its parts.
const GROUP_H: f32 = 36.0;
/// Between two sections, over the gap after a part.
const GROUP_GAP: f32 = 14.0;

/// Where the page's sections and parts are, from the top of its content: built from each part's
/// section, whether it has a caption, and its height.
#[derive(Debug, PartialEq)]
struct Layout {
    /// Each section's top (its title).
    sections: Vec<f32>,
    /// Each part's top (its caption, else its card) and its card's top.
    parts: Vec<(f32, f32)>,
    total: f32,
}

fn layout(parts: &[(usize, bool, f32)]) -> Layout {
    let mut out = Layout {
        sections: Vec::new(),
        parts: Vec::with_capacity(parts.len()),
        total: 0.0,
    };
    let mut at = 0.0;
    for &(g, caption, h) in parts {
        if out.sections.len() <= g {
            if !out.sections.is_empty() {
                at += GROUP_GAP;
            }
            while out.sections.len() <= g {
                out.sections.push(at);
            }
            at += GROUP_H;
        }
        let card = at + if caption { LABEL_H } else { 0.0 };
        out.parts.push((at, card));
        at = card + h + GAP;
    }
    out.total = at + 6.0;
    out
}

/// The section the index shows as current, with the view's top `target` down the content,
/// `view_h` high, over `total` of content (user 2026-12-04): the one the index chose while the
/// view is where that put it (`pick`, even a section too short to reach the top); else at the
/// end of the scroll the last; else of the sections whose title is above or in the top third of
/// the view, the one whose title is nearest the view's top.
fn current_section(
    sections: &[f32],
    target: f32,
    view_h: f32,
    total: f32,
    pick: Option<(usize, f32)>,
) -> usize {
    if let Some((section, at)) = pick
        && (target - at).abs() < 0.5
    {
        return section;
    }
    let end = (total - view_h).max(0.0);
    if end > 0.5 && target >= end - 0.5 {
        return sections.len().saturating_sub(1);
    }
    let line = target + view_h / 3.0;
    sections
        .iter()
        .enumerate()
        .filter(|(_, top)| **top <= line)
        .min_by(|a, b| (a.1 - target).abs().total_cmp(&(b.1 - target).abs()))
        .map_or(0, |(k, _)| k)
}

pub fn draw(ui: &mut Ui, m: &Model, v: &mut View, content: Rect) {
    let lk = ui.look;
    let left = content.x + lk.margin;
    let room = content.w - 2.0 * lk.margin;
    // The header: the title with its summary beside it on one row (1.0's page header).
    ui.heading(
        left,
        content.y + super::HEAD_CY,
        m.page.title(),
        id("SubtitleText"),
        "Preferences save as you change them. Save service edits in the editor.",
        room,
    );
    let top = content.y + super::BODY_TOP;

    // The index beside the content, or above it when there is no room for both.
    let one_column = room < ONE_COLUMN_BELOW;
    let index_w = index_width(ui);
    let (index, body_x, body_w) = if one_column {
        (Rect::new(left, top, room, 0.0), left, room.min(BODY_MAX))
    } else {
        let w = (room - index_w - INDEX_GAP).min(BODY_MAX);
        (
            Rect::new(left, top, index_w, 0.0),
            left + index_w + INDEX_GAP,
            w,
        )
    };
    let index_rows = index_layout(ui, index, !one_column);
    let index_h = if one_column {
        index_rows.last().map_or(0.0, |r| r.bottom() - top) + 10.0
    } else {
        0.0
    };
    let view_top = top + index_h;
    let view_x = if one_column {
        content.x + 1.0
    } else {
        body_x - 8.0
    };
    let view = Rect::new(
        view_x,
        view_top,
        content.right() - view_x,
        (content.bottom() - view_top).max(0.0),
    );

    let groups = groups(m);
    let mut parts: Vec<(usize, Option<&'static str>, &Part)> = Vec::new();
    for (g, group) in groups.iter().enumerate() {
        for (caption, part) in group {
            parts.push((g, *caption, part));
        }
    }
    let heights: Vec<f32> = parts
        .iter()
        .map(|(_, _, p)| part_h(ui, m, v, p, body_w))
        .collect();
    let shape: Vec<(usize, bool, f32)> = parts
        .iter()
        .zip(&heights)
        .map(|((g, caption, _), h)| (*g, caption.is_some(), *h))
        .collect();
    let at = layout(&shape);
    let total = at.total;
    v.page_area = view;
    v.page_content = total;
    let card_of = |anchor: Anchor| {
        parts
            .iter()
            .position(|(_, _, p)| p.anchor() == Some(anchor))
            .map_or(0.0, |k| at.parts[k].1)
    };
    let top_of = |anchor: Anchor| {
        parts
            .iter()
            .position(|(_, _, p)| p.anchor() == Some(anchor))
            .map_or(0.0, |k| at.parts[k].0)
    };
    if m.assist.scroll_to_settings && !v.assist.reveal_settings {
        v.page_scroll
            .jump_to(card_of(Anchor::Assistant), total, view.h);
    }
    v.assist.reveal_settings = m.assist.scroll_to_settings;
    // The index asked for a section: its title to the top of the view, at once.
    if let Some(section) = v.settings_section.take() {
        let section = section.min(SECTIONS.len() - 1);
        v.page_scroll.jump_to(at.sections[section], total, view.h);
        v.settings_pick = Some((section, v.page_scroll.target()));
    }
    // A link asked for a part: its caption to the top of the view, and its section current while
    // the view stays there (a short part near a section's end would leave the next title nearer).
    if let Some(anchor) = v.settings_anchor.take() {
        let destination = match anchor {
            Anchor::Section(section) => Some((section, at.sections[section])),
            Anchor::Row(title) => parts
                .iter()
                .enumerate()
                .find_map(|(i, (section, _, part))| {
                    let Part::Rows(rows, _) = part else {
                        return None;
                    };
                    let row = rows.iter().position(|row| row.title == title)?;
                    let before: f32 = rows[..row].iter().map(|row| row_h(ui, row, body_w)).sum();
                    Some((*section, at.parts[i].1 + before))
                }),
            _ => parts
                .iter()
                .find(|(_, _, p)| p.anchor() == Some(anchor))
                .map(|(g, _, _)| (*g, top_of(anchor))),
        };
        if let Some((section, y)) = destination {
            v.page_scroll.jump_to(y, total, view.h);
            v.settings_pick = Some((section, v.page_scroll.target()));
        }
    }
    let off = v
        .page_scroll
        .offset(ui.cx.anim(), "settings-scroll", total, view.h);

    let current = current_section(
        &at.sections,
        v.page_scroll.target(),
        view.h,
        total,
        v.settings_pick,
    );
    // The index's choice holds only while the view stays where it put it.
    if v.settings_pick
        .is_some_and(|(_, at)| (v.page_scroll.target() - at).abs() >= 0.5)
    {
        v.settings_pick = None;
    }
    section_index(ui, &index_rows, current);

    let first = ui.ctls.len();
    let saved = ui.hit_clip.replace(view);
    let old = ui.clip(view);
    let y0 = view.y + 6.0 - off;
    let seen = |r: Rect| r.bottom() > view.y + 8.0 && r.y < view.bottom() - 8.0;
    let shows = |top: f32, bottom: f32| bottom >= view.y && top <= view.bottom();
    for (g, top) in at.sections.iter().enumerate() {
        let y = y0 + top;
        if shows(y, y + GROUP_H) {
            section_title(ui, g, body_x, y, body_w, SECTIONS[g].0);
        }
    }
    let mut captions = 0;
    for (k, (_, caption, part)) in parts.iter().enumerate() {
        let (top, card_top) = at.parts[k];
        let card = Rect::new(body_x, y0 + card_top, body_w, heights[k]);
        let n = captions;
        captions += usize::from(caption.is_some());
        if shows(y0 + top, card.bottom()) {
            if let Some(caption) = caption {
                section_label(ui, n, body_x, y0 + top, body_w, caption);
            }
        }
        draw_part(ui, m, v, part, card, view, &seen);
    }
    ui.p.restore(old);
    ui.hit_clip = saved;
    ui.scroll_targets(
        first,
        crate::ui::ScrollTarget {
            pane: Pane::Page,
            view,
            offset: off,
            content: total,
        },
    );

    ui.scrollbar(
        Pane::Page,
        "settings-bar",
        Rect::new(view.x, view.y + 2.0, view.w - 3.0, view.h - 4.0),
        total,
        view.h,
        off,
        false,
    );
}

/// A part's height under its label, `w` wide.
fn part_h(ui: &mut Ui, m: &Model, v: &View, part: &Part, w: f32) -> f32 {
    match part {
        Part::Rows(rows, _) => rows.iter().map(|r| row_h(ui, r, w)).sum(),
        Part::Records => records_height(ui, m, w),
        Part::Leftovers => keep_height(ui, m, v, w) + GAP + packs_height(ui, m, w),
        Part::Assistant => super::assist::settings_height(ui, m, v, w),
        Part::Keyboard => SHORTCUTS.len() as f32 * SHORTCUT_H + 12.0,
        Part::About => {
            let baseline = m.settings.facts.baseline.as_deref();
            let about_h = ABOUT_H + baseline.map_or(0.0, |_| BASELINE_H);
            let exp_h = if v.dev {
                let marker_h = 12.0 + markers(m, v).len() as f32 * 18.0;
                expander::height(
                    ui.cx.anim(),
                    id("MarkersExpander"),
                    m.settings.markers_open,
                    marker_h,
                ) + 8.0
            } else {
                0.0
            };
            about_h + exp_h
        }
    }
}

fn draw_part(
    ui: &mut Ui,
    m: &Model,
    v: &mut View,
    part: &Part,
    card: Rect,
    view: Rect,
    seen: &dyn Fn(Rect) -> bool,
) {
    match part {
        Part::Rows(rows, _) => {
            ui.card(card);
            let mut ry = card.y;
            for row in rows {
                let h = row_h(ui, row, card.w);
                let r = Rect::new(card.x, ry, card.w, h);
                if ry > card.y && ui.visible(r) {
                    ui.divider(r.x + 1.0, r.y, r.w - 2.0);
                }
                setting(ui, m, v, r, row);
                ry += h;
            }
        }
        Part::Records => records_card(ui, m, card, view),
        Part::Leftovers => {
            let keep = Rect::new(card.x, card.y, card.w, keep_height(ui, m, v, card.w));
            keep_card(ui, m, v, keep, view);
            let packs = Rect::new(
                card.x,
                keep.bottom() + GAP,
                card.w,
                packs_height(ui, m, card.w),
            );
            if seen(packs) {
                packs_card(ui, m, packs, view);
            }
        }
        Part::Assistant => {
            v.script_assistant_card = card;
            // Keep declaring the focused editor when its whole card is scrolled away.
            let editing = m.assist.editor.is_some()
                && (ui.focus.is_focused(super::assist::MODEL)
                    || v.assist
                        .edits
                        .iter()
                        .any(|edit| ui.focus.is_focused(edit.id)));
            if seen(card) || editing {
                super::assist::settings(ui, m, v, card, view);
            }
        }
        Part::Keyboard => shortcuts(ui, card, view),
        Part::About => about(ui, m, v, card),
    }
}

/// The index's buttons in `area`: a column, or rows that wrap when it is above the content.
fn index_layout(ui: &mut Ui, area: Rect, column: bool) -> Vec<Rect> {
    let mut out = Vec::with_capacity(SECTIONS.len());
    let (mut x, mut y) = (area.x, area.y);
    for (name, _) in SECTIONS {
        if column {
            out.push(Rect::new(area.x, y, area.w, INDEX_ROW));
            y += INDEX_ROW + 2.0;
        } else {
            let w = (35.0 + ui.p.measure(Face::Semibold, 13.0, name) + 10.0).ceil();
            if x + w > area.right() && x > area.x {
                x = area.x;
                y += INDEX_ROW + 2.0;
            }
            out.push(Rect::new(x, y, w, INDEX_ROW));
            x += w + 2.0;
        }
    }
    out
}

/// The index column's width: the mockup's 168, or wider when a name in semibold (the current
/// one's face) would not fit whole beside its glyph.
fn index_width(ui: &mut Ui) -> f32 {
    SECTIONS
        .iter()
        .map(|(name, _)| (35.0 + ui.p.measure(Face::Semibold, 13.0, name) + 12.0).ceil())
        .fold(INDEX_W, f32::max)
}

/// The section index: a button per section (32 high, the glyph at 15), the current one with the
/// `on` fill and semibold text.
fn section_index(ui: &mut Ui, rows: &[Rect], current: usize) {
    let pal = ui.pal;
    let (on_fill, on_ink) = mdshared_ui::tokens::selected(&pal, ui.hc);
    for (k, ((name, g), r)) in SECTIONS.iter().zip(rows).enumerate() {
        let sid = section_id(k);
        let on = k == current;
        ui.reg(sid, *r, Role::Item(on), name, true);
        if on {
            ui.p.rbox(*r, 5.0, on_fill);
        } else if ui.hot(sid) {
            ui.p.rbox(*r, 5.0, if ui.down(sid) { pal.press } else { pal.hover });
        }
        let ink = if on { on_ink } else { pal.text };
        ui.p.icon(g, 15.0, r.x + 17.5, r.cy(), ink);
        let face = if on { Face::Semibold } else { Face::Ui };
        ui.p.text(face, 13.0, r.x + 35.0, r.cy(), name, ink, r.w - 45.0);
        ui.ring(sid, *r, 5.0);
    }
}

/// "Purge 0.1.9 · engine … · policy …", with "sample data" while the window shows the sample
/// data: the WinUI app's About line.
pub fn about_line(m: &Model) -> String {
    let mut line = about_facts(m);
    if m.settings.facts.engine.is_none() {
        line.push_str(" \u{b7} sample data");
    }
    line
}

/// "Purge 0.1.9 · engine … · policy …": the version facts (the status strip's on this page).
pub fn about_facts(m: &Model) -> String {
    let f = &m.settings.facts;
    let mut parts = vec![format!("Purge {}", f.version)];
    if let Some(engine) = &f.engine {
        parts.push(format!("engine {engine}"));
    }
    if let Some(policy) = &f.policy {
        parts.push(format!("policy {policy}"));
    }
    parts.join(" \u{b7} ")
}

/// The About card: the version line, the credit, the baseline line, the notices link, and in a
/// development run the launch markers' expander under it.
fn about(ui: &mut Ui, m: &Model, v: &mut View, card: Rect) {
    let pal = ui.pal;
    let w = card.w;
    let baseline = m.settings.facts.baseline.as_deref();
    let about_h = ABOUT_H + baseline.map_or(0.0, |_| BASELINE_H);
    let about = Rect::new(card.x, card.y, w, about_h);
    ui.card(about);
    let line = about_line(m);
    let line = ui.p.elide(Face::Ui, 14.0, &line, w - 36.0);
    ui.text(
        id("AboutLine"),
        Face::Ui,
        14.0,
        about.x + 18.0,
        about.y + 26.0,
        &line,
        pal.text,
        w - 36.0,
    );
    let credit = "Leftover scanners include code ported from Bulk Crap Uninstaller (Apache-2.0).";
    let credit = ui.p.elide(Face::Ui, 12.0, credit, w - 36.0);
    ui.p.text(
        Face::Ui,
        12.0,
        about.x + 18.0,
        about.y + 50.0,
        &credit,
        pal.muted,
        w - 36.0,
    );
    if let Some(whole) = baseline {
        let shown = ui.p.elide(Face::Ui, 12.0, whole, w - 36.0);
        ui.text(
            id("AboutBaselineText"),
            Face::Ui,
            12.0,
            about.x + 18.0,
            about.y + 70.0,
            &shown,
            pal.muted,
            w - 36.0,
        );
        ui.say_whole(whole);
    }
    ui.link(
        id("ThirdPartyNoticesLink"),
        about.x + 18.0,
        about.y + about_h - ABOUT_H + 66.0,
        "Third-party notices",
    );
    if !v.dev {
        return;
    }
    let markers = markers(m, v);
    let marker_h = 12.0 + markers.len() as f32 * 18.0;
    let exp = id("MarkersExpander");
    let area = Rect::new(
        card.x,
        about.bottom() + 8.0,
        w,
        (card.bottom() - about.bottom() - 8.0).max(0.0),
    );
    let head = expander::header_rect(area);
    {
        ui.reg(
            exp,
            head,
            Role::Expander(m.settings.markers_open),
            "Launch markers (this start)",
            true,
        );
    }
    let look = expander::Look {
        hovered: ui.hot(exp),
        pressed: ui.down(exp),
        focused: ui.ringed(exp),
        disabled: false,
    };
    let body = expander::draw_expander_animated(
        ui.p,
        &pal,
        ui.cx.anim(),
        exp,
        area,
        "Launch markers (this start)",
        m.settings.markers_open,
        look,
        marker_h,
    );
    if body.h > 0.5 {
        let inner = ui.clip(body);
        let mut my = body.y + 6.0;
        for line in &markers {
            ui.p.text(
                Face::Mono,
                12.0,
                body.x + 28.0,
                my + 9.0,
                line,
                pal.text,
                body.w - 40.0,
            );
            my += 18.0;
        }
        ui.reg(id("Markers"), body, Role::Text, &markers.join("; "), false);
        ui.p.restore(inner);
    }
}

/// M4-SETTINGS: what `engine.hello` says of the Windows baseline, as the About card says it.
pub fn baseline_line(hello: &purge_rpc::EngineHello) -> String {
    use purge_model::BaselineTrust;
    use purge_rpc::BaselineBuild;
    let what = match hello.baseline.baseline_trust {
        BaselineTrust::Exact => "one made for exactly this Windows",
        BaselineTrust::Merged => "this PC's own, with one of a near Windows",
        BaselineTrust::Local => "this PC's own",
        BaselineTrust::None => "none for this Windows",
    };
    let building = matches!(
        hello.baseline.baseline_build,
        BaselineBuild::Checking | BaselineBuild::Building { .. }
    );
    let more = if building {
        ". This PC's own was being made when Purge started."
    } else {
        ""
    };
    format!("Windows baseline: {what}{more}")
}

/// The titles of "After uninstalling", in its drop-down's order.
pub const AFTER_TITLES: [&str; 2] = ["Scan for leftovers", "Ask"];

/// The "Uninstalling" card: the rule that cannot be changed, the choices a run starts from, and
/// what Purge ticks.
fn uninstalling_rows(m: &Model) -> Vec<Row> {
    let row = |title, detail: &str, control| Row {
        title,
        detail: detail.to_string(),
        control,
    };
    let p = &m.prefs;
    let mut rows = vec![
        row(
            "Ask before every uninstall",
            "Nothing reaches the uninstaller without the confirmation.",
            Control::Locked(id("ConfirmEach")),
        ),
        row(
            "Prefer quiet uninstall",
            "Where the confirmation's quiet switch starts, for a program that has a quiet command.",
            Control::Switch(id("PrefQuietSwitch"), p.prefer_quiet),
        ),
        row(
            "Restore point",
            "Where the confirmation's restore-point choice starts. A forced removal and a program removed outside Purge have no choice of their own: \"Always\" applies to them, \"Off\" does not.",
            Control::Dropdown(DD_PREF_RESTORE),
        ),
        row(
            "After uninstalling",
            "Scan for leftovers at once, or show the result first with \"Find leftovers\".",
            Control::Dropdown(DD_AFTER),
        ),
        row(
            "Show weak matches",
            "Whether a leftover list starts with the weak matches shown. They are never ticked for you.",
            Control::Switch(id("PrefWeakSwitch"), p.show_weak),
        ),
    ];
    // M5-UI: only where the broker watches (the alpha rule).
    if crate::prefs::watch_served(m.sample()) {
        rows.push(row(
            "Watch what the uninstaller changes",
            "Purge sees which files and registry keys the uninstaller touches while it runs. Nothing leaves this PC.",
            Control::Switch(id("PrefWatchSwitch"), p.watch),
        ));
    }
    if crate::prefs::OTHER_PROFILES_SERVED {
        rows.push(row(
            "Include other user profiles",
            "Also list what other users of this PC have of the program. Listed only: nothing of theirs can be moved.",
            Control::Switch(id("PrefOtherProfilesSwitch"), p.other_profiles),
        ));
    }
    rows.push(row(
        "What Purge ticks for you",
        "",
        Control::Facts("TickRule", TICKS),
    ));
    rows
}

/// A section's title over its parts: the index's name in the card title's type (16 semibold) and
/// the text colour, read out as text so a screen reader hears where a section begins.
fn section_title(ui: &mut Ui, g: usize, x: f32, y: f32, w: f32, title: &str) {
    let pal = ui.pal;
    ui.text(
        Id("SettingsSectionTitle", g as u32 + 1),
        Face::Semibold,
        16.0,
        x + 2.0,
        y + 16.0,
        title,
        pal.text,
        w,
    );
}

/// Caption `n` over a part (an old section's name): small, semibold and in capitals, `muted`;
/// read out as text by the part's name as written, not its capitals.
fn section_label(ui: &mut Ui, n: usize, x: f32, y: f32, w: f32, title: &str) {
    let pal = ui.pal;
    ui.text(
        caption_id(n),
        Face::Semibold,
        11.0,
        x + 2.0,
        y + 14.0,
        &title.to_uppercase(),
        pal.muted,
        w,
    );
    ui.say_whole(title);
}

/// The accent presets' swatches in `field`, each in its accent for the theme in force (the
/// Windows one in the system's accent), the chosen one ringed: 2 DIP of the card's colour, then
/// 2 DIP of text. A radio group named "Accent colour", one Tab stop (the chosen swatch), the
/// arrows choosing as in the Theme row. A click chooses one; the tooltip names it ("Violet
/// (default)") on hover and on keyboard focus, so the colours are not told apart by hue alone.
/// One tooltip: the swatch under the pointer's, else the ringed one's; drawn over the page with
/// the sidebar's tips (`screens::page_tip`), which the pointer may rest on and Esc dismisses
/// (WCAG 1.4.13), until neither the pointer nor the ring is on that swatch.
fn swatches(ui: &mut Ui, m: &Model, v: &mut View, field: Rect) {
    const ACCENT_GROUP: &str = "Accent colour";
    let pal = ui.pal;
    let visible = ui.visible(field);
    let accent = visible.then(mdshared_ui::platform::system_accent).flatten();
    let cy = field.cy();
    let ring_ground = ui.card_fill();
    let on_tip = ui.hot(super::PAGE_TIP);
    if let Some(d) = v.page_tip_hidden
        && !(ui.hot(d) || ui.ringed(d) || on_tip)
    {
        v.page_tip_hidden = None;
    }
    let open = |n: Id| v.page_tip_hidden != Some(n);
    let (mut pointed, mut ringed) = (None, None);
    let mut kept = None;
    for (i, preset) in Preset::ALL.iter().enumerate() {
        let sid = swatch_id(i);
        let x = field.x + i as f32 * (SWATCH + SWATCH_GAP);
        let sr = Rect::new(x, cy - SWATCH / 2.0, SWATCH, SWATCH);
        let cx = sr.cx();
        let on = m.prefs.preset == *preset;
        ui.reg(
            sid,
            grow(sr, 3.0),
            Role::Segment {
                on,
                group: ACCENT_GROUP,
            },
            preset.label(),
            on,
        );
        if !visible {
            continue;
        }
        // No hover ring: the mockup's `.swatch` has no hover style (as `.cmd`, DECISIONS (f)).
        if on {
            ui.p.ring(cx, cy, SWATCH / 2.0 + 1.0, 2.0, ring_ground, 1.0);
            ui.p.ring(cx, cy, SWATCH / 2.0 + 3.0, 2.0, pal.text, 1.0);
        }
        if ui.hc {
            // Under a contrast theme the presets wait: an outline each, the chosen one filled.
            let fill = if on { pal.text } else { pal.page };
            ui.p.frame(sr, SWATCH / 2.0, fill, pal.text);
        } else {
            ui.p.rbox(sr, SWATCH / 2.0, preset.swatch(pal.dark, accent));
        }
        ui.ring(sid, grow(sr, 5.0), SWATCH / 2.0 + 5.0);
        let at = (sid, sr, preset.title());
        if ui.hot(sid) && open(sid) {
            pointed = Some(at);
        } else if on_tip && v.page_tip_shown == Some(sid) && open(sid) {
            kept = Some(at);
        }
        if ui.ringed(sid) && open(sid) {
            ringed = ringed.or(Some(at));
        }
    }
    let pointed = pointed.or(kept);
    v.page_tip = pointed
        .map(|(n, r, t)| (n, r, t.to_string(), true))
        .or(ringed.map(|(n, r, t)| (n, r, t.to_string(), false)));
}

/// What the keyboard does, each with its keys as the toolkit's keycaps.
const SHORTCUTS: [(&str, &str); 9] = [
    ("Search", "Ctrl+K, Ctrl+F"),
    ("Programs", "Ctrl+1"),
    ("Uninstall", "Ctrl+2"),
    ("History", "Ctrl+3"),
    ("Settings", "Ctrl+4"),
    ("Select every program", "Ctrl+A"),
    ("Uninstall the selected", "Del, Enter"),
    ("Move along the sidebar", "Up, Down"),
    ("Close, or clear the search", "Esc"),
];

/// One shortcut's row.
const SHORTCUT_H: f32 = 34.0;

/// The Keyboard section's card: each shortcut with its keycaps.
fn shortcuts(ui: &mut Ui, card: Rect, view: Rect) {
    let pal = ui.pal;
    ui.card(card);
    for (k, (what, keys)) in SHORTCUTS.into_iter().enumerate() {
        let row = Rect::new(
            card.x,
            card.y + 6.0 + k as f32 * SHORTCUT_H,
            card.w,
            SHORTCUT_H,
        );
        ui.p.text(
            Face::Ui,
            13.0,
            row.x + 18.0,
            row.cy(),
            what,
            pal.text,
            (row.w - 300.0).max(0.0),
        );
        draw_keycaps(
            ui.p,
            &pal,
            Rect::new(row.x, row.y, row.w - 6.0, row.h),
            keys,
        );
        if row.bottom() > view.y + 8.0 && row.y < view.bottom() - 8.0 {
            let said = format!("{what}: {}", keys.replace(", ", " or "));
            ui.reg(Id("Shortcut", k as u32 + 1), row, Role::Text, &said, false);
        }
    }
}

fn markers(m: &Model, v: &View) -> Vec<String> {
    let mut out = vec![match v.first_frame_ms {
        Some(ms) => format!("first frame     {ms:.1} ms after main began"),
        None => "first frame     not drawn yet".to_string(),
    }];
    for (name, ms) in crate::markers::snapshot() {
        out.push(format!("{name:<15} {ms:8.1}"));
    }
    out.push(format!(
        "look            {} \u{b7} {} \u{b7} backdrop {}",
        m.prefs.theme.name(),
        m.prefs.preset.name(),
        if m.prefs.backdrop { "on" } else { "off" }
    ));
    out
}

fn setting(ui: &mut Ui, m: &Model, v: &mut View, r: Rect, row: &Row) {
    let pal = ui.pal;
    let x = r.x + 18.0;
    let visible = ui.visible(r);
    if let Control::Facts(name, lines) = &row.control {
        let tw = r.w - 36.0;
        if visible {
            ui.p.text(Face::Ui, 14.0, x, r.y + 22.0, row.title, pal.text, tw);
        }
        let mut y = r.y + 40.0;
        for (i, line) in lines.iter().enumerate() {
            let h = if visible {
                ui.p.paragraph(Face::Ui, 13.0, x, y, tw, line, pal.text)
            } else {
                ui.p.paragraph_height(Face::Ui, 13.0, tw, line)
            };
            let at = Rect::new(x, y, tw, h);
            ui.reg(Id(name, i as u32 + 1), at, Role::Text, line, false);
            y += h + 8.0;
        }
        return;
    }
    let tw = control_room(ui, row, r.w);
    let control_w = r.w - 36.0 - 20.0 - tw;
    if visible {
        let wraps = r.h > ROW_H + 0.5;
        let title_y = if wraps { r.y + 22.0 } else { r.cy() - 10.0 };
        ui.p.text(Face::Ui, 14.0, x, title_y, row.title, pal.text, tw);
        if wraps {
            let y = title_y + 10.0;
            ui.p.paragraph(Face::Ui, 12.0, x, y, tw, &row.detail, pal.muted);
        } else {
            let detail = ui.p.elide(Face::Ui, 12.0, &row.detail, tw);
            ui.p.text(Face::Ui, 12.0, x, r.cy() + 10.0, &detail, pal.muted, tw);
        }
    }
    let cx = r.right() - 18.0 - control_w;
    match &row.control {
        Control::Dropdown(did) => {
            let field = Rect::new(cx, r.cy() - DROPDOWN_H / 2.0, control_w, DROPDOWN_H);
            let dd = match *did {
                DD_AFTER => &v.dds.after,
                _ => &v.dds.pref_restore,
            };
            ui.dropdown(*did, field, dd, row.title);
            ui.describe(&row.detail);
        }
        Control::Switch(sid, on) => {
            ui.switch(*sid, cx, r.cy(), *on, row.title);
            ui.describe(&row.detail);
        }
        Control::Locked(sid) => {
            let value = "Always required";
            if visible {
                draw_locked_value(ui.p, r, cx, pal.muted);
            }
            ui.reg(
                *sid,
                r,
                Role::Text,
                &format!("{}: {value}", row.title),
                false,
            );
            ui.describe(&row.detail);
        }
        Control::Button(bid, label) => {
            let b = Rect::new(cx, r.cy() - BUTTON_H / 2.0, control_w, BUTTON_H);
            ui.button(*bid, b, label, Style::Standard, None, true);
        }
        Control::Segments(name, labels, chosen) => {
            let field = Rect::new(cx, r.cy() - SEGMENT_H / 2.0, control_w, SEGMENT_H);
            segmented(ui, field, row.title, name, labels, *chosen);
        }
        Control::Swatches => {
            let field = Rect::new(cx, r.cy() - SWATCH / 2.0, control_w, SWATCH);
            swatches(ui, m, v, field);
        }
        Control::Facts(..) => {}
    }
}

/// Draw the reserved static value without losing a fractional pixel to row-width arithmetic.
fn draw_locked_value(
    p: &mut mdshared_ui::gfx::Painter<'_>,
    r: Rect,
    x: f32,
    colour: mdshared_ui::gfx::Rgb,
) {
    let value = "Always required";
    let width = p.measure(Face::Ui, 13.0, value);
    p.text(Face::Ui, 13.0, x, r.cy(), value, colour, width);
}

#[cfg(test)]
mod locked_value_tests {
    use super::*;
    use mdshared_text::Bitmap;
    use mdshared_ui::gfx::{Gfx, Painter};

    #[test]
    fn fractional_widths_draw_the_complete_value() {
        let mut gfx = Gfx::new();
        for scale in [1.25, 1.5, 1.3333] {
            let mut measured_bitmap = Bitmap::new(1000, 100);
            let mut probe = Painter::new(&mut measured_bitmap, &mut gfx, scale);
            let width = probe.measure(Face::Ui, 13.0, "Always required");
            assert!(width > 0.0, "measurement at {scale}: {width}");
            assert_ne!(
                probe.elide(Face::Ui, 13.0, "Always required", width.next_down()),
                "Always required"
            );
            let row_width = 487.371;
            let r = Rect::new(0.0, 0.0, row_width, 40.0);
            let mut actual = Bitmap::new(1000, 100);
            let mut expected = Bitmap::new(1000, 100);
            draw_locked_value(
                &mut Painter::new(&mut actual, &mut gfx, scale),
                r,
                10.0,
                [255, 255, 255],
            );
            Painter::new(&mut expected, &mut gfx, scale).text(
                Face::Ui,
                13.0,
                10.0,
                r.cy(),
                "Always required",
                [255, 255, 255],
                f32::INFINITY,
            );
            assert!(
                actual.pixels.iter().any(|p| *p != 0),
                "the value must draw visible pixels"
            );
            assert_eq!(
                actual.pixels, expected.pixels,
                "value was elided at scale {scale} and width {row_width}"
            );
        }
    }
}

// ---- M4-EXT-UI: "Programs Purge has recorded" ---------------------------------------------------

/// The records card's title block: the title and the state line beside its button.
const RECORDS_HEAD: f32 = 66.0;
/// One line of the card's progress or of its failed programs.
const RECORDS_LINE: f32 = 20.0;

/// The height of the records card as [`records_card`] lays it out.
fn records_height(ui: &mut Ui, m: &Model, w: f32) -> f32 {
    use purge_ui_model::records::text;
    let r = &m.records.page;
    let tw = w - 36.0;
    let mut h = RECORDS_HEAD + ui.p.paragraph_height(Face::Ui, 12.0, tw, text::CARD_DETAIL) + 12.0;
    if r.progress_text().is_some() {
        h += RECORDS_LINE + 14.0;
    }
    if let Some(bar) = r.notice() {
        h += records_bar(bar).height(ui.p, tw) + 12.0;
    }
    let failed = r.failed_lines();
    if !failed.is_empty() {
        h += RECORDS_LINE * (failed.len() + 1) as f32 + 8.0;
    }
    let notes = r.warning_lines();
    if !notes.is_empty() {
        h += RECORDS_LINE * (notes.len() + 1) as f32 + 8.0;
    }
    h + 6.0
}

/// The toolkit's bar for the card's model bar, for its height (`model_bars::bar` draws it).
fn records_bar<A>(bar: &purge_ui_model::info_bar::InfoBar<A>) -> mdshared_ui::infobar::InfoBar {
    mdshared_ui::infobar::InfoBar::new(
        mdshared_ui::infobar::Severity::Info,
        bar.title.as_str(),
        bar.message.as_str(),
    )
    .info_fill(mdshared_ui::infobar::InfoFill::Fixed)
    .closable(bar.closable)
}

/// The records card (`CardRecords`): `RecordStateText`, `RecordNowButton` or, while a run goes
/// on, `RecordCancelButton` with `RecordProgressText` and `RecordProgressBar`; the run's bar
/// (`InfoBarHost`, closed with `RecordBarClose`); and the programs it could not record
/// (`RecordFailedText_n`), then what the run as a whole met (`RecordWarningText_n`). Nothing of it is declared once scrolled out of `view`.
fn records_card(ui: &mut Ui, m: &Model, card: Rect, view: Rect) {
    use purge_ui_model::records::{RecordsPhase, text};
    let pal = ui.pal;
    let r = &m.records.page;
    ui.card(card);
    ui.reg(id("CardRecords"), card, Role::Text, text::CARD_TITLE, false);
    let seen = |y: f32, h: f32| y + h > view.y + 8.0 && y < view.bottom() - 8.0;
    let x = card.x + 18.0;
    let tw = card.w - 36.0;

    // The title, the state line and the button.
    let running = matches!(r.phase(), RecordsPhase::Recording | RecordsPhase::Stopping);
    let (bid, label, enabled) = if running {
        (id("RecordCancelButton"), text::CANCEL, r.can_cancel())
    } else {
        (id("RecordNowButton"), text::RECORD_NOW, r.can_record())
    };
    let bw = ui.button_w(label, None);
    let head_w = tw - bw - 20.0;
    ui.p.text(
        Face::Ui,
        14.0,
        x,
        card.y + 24.0,
        text::CARD_TITLE,
        pal.text,
        head_w,
    );
    let state = r.state_line(&m.records.clock);
    let shown = ui.p.elide(Face::Ui, 13.0, &state, head_w);
    if seen(card.y + 34.0, 20.0) {
        ui.text(
            id("RecordStateText"),
            Face::Ui,
            13.0,
            x,
            card.y + 46.0,
            &shown,
            pal.muted,
            head_w,
        );
        ui.say_whole(&state);
        let b = Rect::new(
            card.right() - 18.0 - bw,
            card.y + 35.0 - BUTTON_H / 2.0,
            bw,
            BUTTON_H,
        );
        ui.button(bid, b, label, Style::Standard, None, enabled);
    }
    let mut y = card.y + RECORDS_HEAD;
    let h =
        ui.p.paragraph(Face::Ui, 12.0, x, y, tw, text::CARD_DETAIL, pal.muted);
    y += h + 12.0;

    // The run's progress.
    if let Some(progress) = r.progress_text() {
        let line = ui.p.elide(Face::Ui, 13.0, &progress, tw);
        if seen(y, RECORDS_LINE) {
            ui.text(
                id("RecordProgressText"),
                Face::Ui,
                13.0,
                x,
                y + 8.0,
                &line,
                pal.text,
                tw,
            );
            ui.say_whole(&progress);
        }
        let track = Rect::new(x, y + RECORDS_LINE + 2.0, tw, 4.0);
        ui.p.rbox(track, 2.0, pal.line);
        let f = r.progress_fraction();
        if let Some(f) = f {
            let ink = if ui.hc { pal.text } else { pal.accent };
            ui.p.rbox(Rect::new(track.x, track.y, track.w * f, track.h), 2.0, ink);
        }
        if seen(track.y, track.h) {
            ui.reg(
                id("RecordProgressBar"),
                track,
                Role::Progress(f),
                "Recording progress",
                false,
            );
        }
        y += RECORDS_LINE + 14.0;
    }

    // The run's bar.
    if let Some(bar) = r.notice() {
        let close = seen(y, 40.0).then_some(id("RecordBarClose"));
        y = super::model_bars::bar(ui, Id("InfoBarHost", 0), x, y, tw, bar, close, &[]) + 12.0;
    }

    // The programs the run could not record.
    let failed = r.failed_lines();
    if !failed.is_empty() {
        ui.p.text(
            Face::Semibold,
            13.0,
            x,
            y + 10.0,
            &text::failed_header(r.failed().len()),
            pal.text,
            tw,
        );
        y += RECORDS_LINE;
        for (k, line) in failed.iter().enumerate() {
            let shown = ui.p.elide(Face::Ui, 12.0, line, tw);
            if seen(y, RECORDS_LINE) {
                ui.text(
                    Id("RecordFailedText", k as u32 + 1),
                    Face::Ui,
                    12.0,
                    x,
                    y + 10.0,
                    &shown,
                    pal.muted,
                    tw,
                );
                ui.say_whole(line);
            }
            y += RECORDS_LINE;
        }
        y += 8.0;
    }

    // What the run as a whole met (`RefreshResult::warnings`).
    let notes = r.warning_lines();
    if !notes.is_empty() {
        ui.p.text(
            Face::Semibold,
            13.0,
            x,
            y + 10.0,
            &text::warnings_header(r.warnings().len()),
            pal.text,
            tw,
        );
        y += RECORDS_LINE;
        for (k, line) in notes.iter().enumerate() {
            let shown = ui.p.elide(Face::Ui, 12.0, line, tw);
            if seen(y, RECORDS_LINE) {
                ui.text(
                    Id("RecordWarningText", k as u32 + 1),
                    Face::Ui,
                    12.0,
                    x,
                    y + 10.0,
                    &shown,
                    pal.muted,
                    tw,
                );
                ui.say_whole(line);
            }
            y += RECORDS_LINE;
        }
    }
}

// ---- M4-LEFTOVERS-UI: "Always keep" and "Knowledge packs" (docs/M4_PLAN.md F6) -----------------

/// The title block of the two cards: the title and its detail paragraph start under it.
const CARD_HEAD: f32 = 44.0;
/// One rule of "Always keep", with its Remove button.
const RULE_H: f32 = 40.0;
/// One pack of "Knowledge packs".
const PACK_H: f32 = 24.0;

const KEEP_TITLE: &str = "Always keep";
const KEEP_DETAIL: &str = "Leftovers you chose to keep: Purge never ticks them and they cannot be ticked. The rules stay in keep.json in your profile; the administrator part never reads them.";
pub const KEEP_NONE: &str = "No rules yet. Choose \"Always keep this\" in a leftover's details.";
const KEEP_DAMAGED: &str = "keep.json could not be read, so no rule applies. Purge leaves the file as it is; fix or delete it to make rules again.";
const PACKS_TITLE: &str = "Knowledge packs";
const PACKS_DETAIL: &str = "Purge knows where these programs leave things. A pack only suggests: what it finds is never ticked for you, and folders it knows hold your data stay unticked.";
const PACKS_READING: &str = "Reading the packs…";
const PACKS_NONE: &str = "This version has no knowledge packs.";

/// The lines under the "Always keep" card's detail: the rules, or why there are none.
fn keep_lines(m: &Model) -> Result<Vec<String>, &'static str> {
    let keep = m.flow.leftovers.keep_rules();
    if keep.is_unreadable() {
        Err(KEEP_DAMAGED)
    } else if keep.rules().is_empty() {
        Err(KEEP_NONE)
    } else {
        Ok(keep.rules().iter().map(|r| r.text()).collect())
    }
}

fn keep_height(ui: &mut Ui, m: &Model, v: &View, w: f32) -> f32 {
    let tw = w - 36.0;
    let head = CARD_HEAD + ui.p.paragraph_height(Face::Ui, 12.0, tw, KEEP_DETAIL) + 12.0;
    let error = v.keep_error().map_or(0.0, |line| {
        ui.p.paragraph_height(Face::Ui, 12.0, tw, line) + 8.0
    });
    head + error
        + match keep_lines(m) {
            Ok(rules) => rules.len() as f32 * RULE_H,
            Err(why) => ui.p.paragraph_height(Face::Ui, 13.0, tw, why),
        }
        + 18.0
}

/// The card `CardKeep`: `KeepRuleList`, each rule's `KeepRuleText_n` and `KeepRuleRemove_n`.
/// While keep.json cannot be read it says so and offers no Remove (the file is not written over).
fn keep_card(ui: &mut Ui, m: &Model, v: &View, card: Rect, view: Rect) {
    let pal = ui.pal;
    ui.card(card);
    ui.reg(id("CardKeep"), card, Role::Text, KEEP_TITLE, false);
    let seen = |y: f32, h: f32| y + h > view.y + 8.0 && y < view.bottom() - 8.0;
    let x = card.x + 18.0;
    let tw = card.w - 36.0;
    ui.p.text(Face::Ui, 14.0, x, card.y + 24.0, KEEP_TITLE, pal.text, tw);
    let mut y = card.y + CARD_HEAD;
    y +=
        ui.p.paragraph(Face::Ui, 12.0, x, y, tw, KEEP_DETAIL, pal.muted) + 12.0;
    if let Some(error) = v.keep_error() {
        y += super::keep_error(ui, x, y, tw, error);
    }
    let lines = keep_lines(m);
    let list_h = match &lines {
        Ok(rules) => rules.len() as f32 * RULE_H,
        Err(why) => ui.p.paragraph_height(Face::Ui, 13.0, tw, why),
    };
    let summary = match &lines {
        Ok(rules) if rules.len() == 1 => "1 rule".to_owned(),
        Ok(rules) => format!("{} rules", rules.len()),
        Err(why) => (*why).to_owned(),
    };
    if seen(y, list_h.max(1.0)) {
        ui.reg(
            id("KeepRuleList"),
            Rect::new(x, y, tw, list_h.max(1.0)),
            Role::Text,
            &summary,
            false,
        );
    }
    match lines {
        Err(why) => {
            ui.p.paragraph(Face::Ui, 13.0, x, y, tw, why, pal.text);
        }
        Ok(rules) => {
            let bw = ui.button_w("Remove", None);
            for (k, line) in rules.iter().enumerate() {
                let n = k as u32 + 1;
                if seen(y, RULE_H) {
                    let room = tw - bw - 16.0;
                    let shown = ui.p.elide(Face::Mono, 12.0, line, room);
                    ui.text(
                        Id("KeepRuleText", n),
                        Face::Mono,
                        12.0,
                        x,
                        y + RULE_H / 2.0,
                        &shown,
                        pal.text,
                        room,
                    );
                    ui.say_whole(line);
                }
                let b = Rect::new(
                    card.right() - 18.0 - bw,
                    y + (RULE_H - BUTTON_H) / 2.0,
                    bw,
                    BUTTON_H,
                );
                ui.button(
                    Id("KeepRuleRemove", n),
                    b,
                    "Remove",
                    Style::Standard,
                    None,
                    m.flow.leftovers.can_edit_keep_rules(),
                );
                y += RULE_H;
            }
        }
    }
}

/// The lines under the "Knowledge packs" card's detail.
fn pack_lines(m: &Model) -> Result<Vec<String>, String> {
    match &m.settings.packs {
        Packs::Reading => Err(PACKS_READING.to_owned()),
        Packs::Failed(why) => Err(format!("The packs could not be listed: {why}")),
        Packs::Listed(packs) if packs.is_empty() => Err(PACKS_NONE.to_owned()),
        Packs::Listed(packs) => Ok(packs
            .iter()
            .map(|p| {
                format!(
                    "{} \u{b7} version {} \u{b7} {}",
                    p.title,
                    p.version,
                    p.programs.join(", ")
                )
            })
            .collect()),
    }
}

fn packs_height(ui: &mut Ui, m: &Model, w: f32) -> f32 {
    let tw = w - 36.0;
    let head = CARD_HEAD + ui.p.paragraph_height(Face::Ui, 12.0, tw, PACKS_DETAIL) + 12.0;
    head + match pack_lines(m) {
        Ok(packs) => packs.len() as f32 * PACK_H,
        Err(why) => ui.p.paragraph_height(Face::Ui, 13.0, tw, &why),
    } + 18.0
}

/// The card `CardPacks`: `KbPackList`, one `KbPackText_n` per pack the engine has (`kb.list`).
/// Read-only: there is no per-pack switch in M4.
fn packs_card(ui: &mut Ui, m: &Model, card: Rect, view: Rect) {
    let pal = ui.pal;
    ui.card(card);
    ui.reg(id("CardPacks"), card, Role::Text, PACKS_TITLE, false);
    let seen = |y: f32, h: f32| y + h > view.y + 8.0 && y < view.bottom() - 8.0;
    let x = card.x + 18.0;
    let tw = card.w - 36.0;
    ui.p.text(Face::Ui, 14.0, x, card.y + 24.0, PACKS_TITLE, pal.text, tw);
    let mut y = card.y + CARD_HEAD;
    y +=
        ui.p.paragraph(Face::Ui, 12.0, x, y, tw, PACKS_DETAIL, pal.muted) + 12.0;
    let lines = pack_lines(m);
    let list_h = match &lines {
        Ok(packs) => packs.len() as f32 * PACK_H,
        Err(why) => ui.p.paragraph_height(Face::Ui, 13.0, tw, why),
    };
    let summary = match &lines {
        Ok(packs) if packs.len() == 1 => "1 pack".to_owned(),
        Ok(packs) => format!("{} packs", packs.len()),
        Err(why) => why.clone(),
    };
    if seen(y, list_h.max(1.0)) {
        ui.reg(
            id("KbPackList"),
            Rect::new(x, y, tw, list_h.max(1.0)),
            Role::Text,
            &summary,
            false,
        );
    }
    match lines {
        Err(why) => {
            ui.p.paragraph(Face::Ui, 13.0, x, y, tw, &why, pal.text);
        }
        Ok(packs) => {
            for (k, line) in packs.iter().enumerate() {
                if seen(y, PACK_H) {
                    let shown = ui.p.elide(Face::Ui, 13.0, line, tw);
                    ui.text(
                        Id("KbPackText", k as u32 + 1),
                        Face::Ui,
                        13.0,
                        x,
                        y + PACK_H / 2.0,
                        &shown,
                        pal.text,
                        tw,
                    );
                    ui.say_whole(line);
                }
                y += PACK_H;
            }
        }
    }
}

/// A segmented row's options in `field` (toolkit `segments`, #154): drawn as the Programs page's
/// tabs are, each option an `Id(name, n)` radio button of the group `title`. Only the chosen one
/// is a Tab stop; the arrows, Home and End move the choice (`PurgeApp::key`).
fn segmented(
    ui: &mut Ui,
    field: Rect,
    title: &'static str,
    name: &'static str,
    labels: &[&'static str],
    chosen: usize,
) {
    let pal = ui.pal;
    let hovered = (0..labels.len()).find(|k| ui.hot(Id(name, *k as u32 + 1)));
    let visible = ui.visible(field);
    let rects = if visible {
        segments::draw_segments_animated(
            ui.p,
            &pal,
            ui.cx.anim(),
            name,
            field,
            labels,
            Some(chosen),
            hovered,
        )
    } else {
        segments::selector_rects(ui.p, field, labels)
    };
    for (k, (r, label)) in rects.iter().zip(labels).enumerate() {
        let sid = Id(name, k as u32 + 1);
        let on = k == chosen;
        ui.reg(sid, *r, Role::Segment { on, group: title }, label, on);
        if visible {
            ui.ring(sid, *r, 4.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The four sections of the user's regrouping (2026-12-04), Appearance first.
    #[test]
    fn four_sections_hold_the_old_ten() {
        let names: Vec<&str> = SECTIONS.iter().map(|s| s.0).collect();
        assert_eq!(
            names,
            [
                "Appearance",
                "Uninstall & leftovers",
                "Assistant & privacy",
                "Keyboard & about"
            ]
        );
        assert_eq!(SECTIONS[ASSISTANT_SECTION].1, glyph::SPARK);
        assert_eq!(SECTIONS[1].1, glyph::DELETE);
        assert_eq!(SECTIONS[3].1, glyph::KEYBOARD);
    }

    /// Sections' titles come first, captions sit over their cards, and a section with one part
    /// has no caption.
    #[test]
    fn the_layout_puts_titles_captions_and_cards_in_order() {
        let at = layout(&[
            (0, false, 200.0),
            (1, true, 300.0),
            (1, true, 100.0),
            (2, true, 50.0),
        ]);
        assert_eq!(at.sections.len(), 3);
        assert_eq!(at.sections[0], 0.0);
        assert_eq!(at.sections[1], GROUP_H + 200.0 + GAP + GROUP_GAP);
        assert_eq!(at.parts[0], (GROUP_H, GROUP_H));
        let s1 = at.sections[1];
        assert_eq!(at.parts[1], (s1 + GROUP_H, s1 + GROUP_H + LABEL_H));
        assert_eq!(at.parts[2].0, at.parts[1].1 + 300.0 + GAP);
        assert!(at.sections[2] > at.parts[2].1 + 100.0);
        assert_eq!(at.total, at.parts[3].1 + 50.0 + GAP + 6.0);
    }

    #[test]
    fn the_index_follows_the_scroll() {
        // Four sections at 0, 400, 1400 and 1900 of 2300, a view 600 high (end at 1700).
        let tops = [0.0, 400.0, 1400.0, 1900.0];
        let at = |t| current_section(&tops, t, 600.0, 2300.0, None);
        assert_eq!(at(0.0), 0);
        // A title just under the top of the view is the nearest one.
        assert_eq!(at(380.0), 1);
        assert_eq!(at(150.0), 0, "the next title is still in the lower part");
        assert_eq!(at(900.0), 1, "deep in a long section");
        assert_eq!(at(1300.0), 2);
        // At the end of the scroll, the last, though its title never reaches the top.
        assert_eq!(at(1700.0), 3);
        assert_eq!(at(1690.0), 2);
        // What the index chose stays current while the view is where it put it.
        assert_eq!(
            current_section(&tops, 1700.0, 600.0, 2300.0, Some((2, 1700.0))),
            2
        );
        assert_eq!(
            current_section(&tops, 1600.0, 600.0, 2300.0, Some((2, 1700.0))),
            2
        );
        assert_eq!(
            current_section(&tops, 1650.0, 600.0, 2300.0, Some((3, 1700.0))),
            2
        );
        // No scroll at all: the first.
        assert_eq!(current_section(&tops[..1], 0.0, 600.0, 300.0, None), 0);
    }
}
