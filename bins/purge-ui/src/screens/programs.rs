//! The Programs page (docs/DESIGN_1_0.md, "Programs and scan intake", 1.0 UI plan step 3;
//! mockup rev 4): the header with its statistics, the selection link and Uninstall; the toolbar
//! (lists with counts, List | Footprint, the filter field, Filter, Scan a folder…); the list with
//! "Needs attention" first, its size bars, chips and dates, or the Footprint; and the details
//! pane. The menus, the drop overlay and the sheets are `intake`'s; the Footprint is
//! `footprint`'s.

use crate::bars::Pane;
use crate::icons::AtlasIcon;
use mdshared_ui::Image;
use mdshared_ui::check::{TICK, Tick};
use mdshared_ui::controls::checkbox::State;
use mdshared_ui::controls::display::{
    Avatar, AvatarLook, Radius, StatusBadge, StatusTone, draw_avatar_with, draw_status_badge,
    initial, status_badge_width,
};
use mdshared_ui::expander;
use mdshared_ui::focus::draw_ring;
use mdshared_ui::gfx::{Face, Rect, Rgb, Wrap, mix, rgb};
use mdshared_ui::glyph;
use mdshared_ui::infobar::{InfoBar, InfoFill, Severity};
use mdshared_ui::picture::Picture;
use mdshared_ui::segments::{self, SEGMENT_H};
use mdshared_ui::slider::{ProgressLook, draw_progress_with};
use mdshared_ui::textfield::{FieldArea, FieldColors, FieldHit};
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use purge_ui_model::info_bar::{InfoBar as ModelBar, Severity as ModelSeverity};
use purge_ui_model::level::LevelAction;
use purge_ui_model::pipeline::NoticeKind;
use purge_ui_model::programs::overview::{self, AttentionKey, AttentionView, HeaderStat, StatKind};
use purge_ui_model::programs::page::ExpectState;
use purge_ui_model::programs::{ChipTone, LeftoverChip};

use crate::model::{Model, Program, SortKey, Tab};
use crate::ui::{BUTTON_H, Id, Key, Role, Style, Ui, bad_ink, id, ok_ink, tile_colour};
use crate::view::{View, program_table};

pub const TAB_IDS: [&str; 4] = ["TabApps", "TabComponents", "TabUnnamed", "TabRecent"];
pub const SORT_IDS: [&str; 4] = ["SortName", "SortSize", "SortJunk", "SortDate"];
/// The keys of the sortable columns, in [`SORT_IDS`] order (Publisher is the More menu's only).
pub const SORT_KEYS: [SortKey; 4] = [SortKey::Name, SortKey::Size, SortKey::Junk, SortKey::Date];
pub const LIST: Id = Id("ProgramList", 0);
pub const SEARCH: Id = Id("SearchBox", 0);
/// The folder field of a forced removal (M4 F2).
pub const FORCE_PATH: Id = Id("ForcePathField", 0);
/// The List | Footprint choice: `Id(VIEW_CHOICE, 1)` is List, `2` Footprint.
pub const VIEW_CHOICE: &str = "ViewChoice";
/// The page's More button.
pub const MORE: Id = Id("Commands", 0);
/// The details pane's More button.
pub const DMORE: Id = Id("DMoreButton", 0);
/// The Filter button.
pub const FILTER: Id = Id("FilterButton", 0);
/// The header's tick of every row the list shows.
pub const TICK_ALL: Id = Id("TickAll", 0);
/// The reclaimable statistic: text whose tooltip the pointer shows (`screens::shows_tip`).
pub const STAT_RECLAIMABLE: Id = Id("StatReclaimable", 0);
/// The Scan a folder… button.
const SCAN: Id = Id("ScanFolderButton", 0);
/// The details pane's folder button.
const DFOLDER: Id = Id("DFolderButton", 0);

/// The scrollbar's gutter at the list's right: the header and the rows stop short of it (TK-7
/// Final).
const GUTTER: f32 = 12.0;
/// A row of the list (`.prow`).
pub const ROW_H: f32 = 44.0;
/// A group label (`.glabel`).
const LABEL_H: f32 = 26.0;
/// The "Needs attention" header row when bulk actions sit beside the caption.
const ATTN_HEAD_H: f32 = 34.0;
/// A "Needs attention" row and the 2 under it (`.arow`).
pub const ATTN_H: f32 = 46.0;
/// The "Show all" row under the group.
const MORE_H: f32 = 30.0;

pub fn tab_id(tab: Tab) -> Id {
    id(TAB_IDS[tab.index()])
}

/// The page's widths: the mockup's container queries over `main`'s content.
#[derive(Clone, Copy, Debug)]
pub struct Fit {
    /// 1020 or narrower: Scan a folder… is its glyph, the filter field 200.
    pub narrow: bool,
    /// 900 or narrower: the pane 290, the compact columns, no reclaimable statistic.
    pub compact: bool,
    /// 640 or narrower: one column, the pane under the list.
    pub single: bool,
}

impl Fit {
    pub fn of(w: f32) -> Fit {
        Fit {
            narrow: w <= 1020.0,
            compact: w <= 900.0,
            single: w <= 640.0,
        }
    }
}

/// The row a "selected" fill is (`--rowsel`): the accent 10 % over the card, 15 % in a dark
/// palette.
pub fn rowsel(ui: &Ui) -> Rgb {
    let card = ui.card_fill();
    mix(card, ui.pal.accent, if ui.pal.dark { 0.15 } else { 0.10 })
}

/// The "Needs attention" row fill (`--attn`).
fn attn_fill(ui: &Ui) -> Rgb {
    if ui.pal.dark {
        rgb(0x3A3020)
    } else {
        rgb(0xFFF4CE)
    }
}

pub fn draw(ui: &mut Ui, m: &Model, v: &mut View, content: Rect) {
    let lk = ui.look;
    let left = content.x + lk.margin;
    let right = content.right() - lk.margin;
    let fit = Fit::of(right - left);

    header(ui, m, left, right, content.y + super::HEAD_CY, fit);
    let mut top = toolbar(ui, m, v, left, right, content.y + super::BODY_TOP, fit) + 10.0;
    top = bars(ui, m, left, right, top);

    let bottom = content.bottom() - 12.0;
    let pr = &m.programs;
    // The pane: 330 (290 at 900 or narrower); under the list at 640 or narrower. At a compact
    // width with nothing inspected the list takes the room (UI_TODO 13: names have first claim).
    let inspected = pr.view.details.is_some() || super::assist::open_program_scan(m).is_some();
    v.pane_shown = inspected || !fit.compact;
    let (list, pane) = if !v.pane_shown {
        (Rect::new(left, top, right - left, bottom - top), None)
    } else if fit.single {
        let h = ((bottom - top) * 0.45).max(160.0);
        (
            Rect::new(
                left,
                top,
                right - left,
                (bottom - top - h - 14.0).max(120.0),
            ),
            Some(Rect::new(left, bottom - h, right - left, h)),
        )
    } else {
        let pw = if fit.compact { 290.0 } else { 330.0 };
        (
            Rect::new(left, top, right - left - pw - 14.0, bottom - top),
            Some(Rect::new(right - pw, top, pw, bottom - top)),
        )
    };
    let mut tips = Vec::new();
    if v.footprint {
        v.list.area = Rect::default();
        v.list.painted.clear();
        tips = super::footprint::draw(ui, m, v, list);
    } else {
        v.tiles.clear();
        v.tiles_labelled.clear();
        program_list(ui, m, v, list, fit);
    }
    v.painted_details = None;
    if let Some(pane) = pane {
        details(ui, m, v, pane);
    } else {
        v.details_area = Rect::default();
    }
    page_tips(ui, m, v, fit, tips);
}

/// The page's More: what it holds (mockup `title`).
const MORE_TIP: &str = "More: Force remove a folder\u{2026}, Refresh, Record now";
/// The details pane's More: what it holds (mockup `title`).
const DMORE_TIP: &str = "More: look up on the web, force remove\u{2026}";

/// The mockup's hover labels (`title`) on Programs, each where its control was drawn this frame:
/// the quarantine and reclaimable statistics, the selection link, More, Scan a folder…, the
/// details pane's folder and More, each Dismiss and (from the Footprint) each tile. The
/// icon-only ones show theirs on keyboard focus too (DESIGN_1_0 "Component contracts").
fn page_tips(ui: &mut Ui, m: &Model, v: &mut View, fit: Fit, mut tips: Vec<super::Tip>) {
    let scan = if fit.narrow {
        "Scan a folder\u{2026} Or drop a program, folder or shortcut anywhere on the window"
    } else {
        "Or drop a program, folder or shortcut anywhere on the window"
    };
    let stats = stats(m);
    let tip_of = |kind: StatKind| {
        stats
            .iter()
            .find(|s| s.kind == kind)
            .and_then(|s| s.tooltip)
            .unwrap_or_default()
    };
    let fixed: [(Id, &str, bool); 7] = [
        (id("StatQuarantine"), tip_of(StatKind::Quarantine), false),
        (STAT_RECLAIMABLE, tip_of(StatKind::Reclaimable), false),
        (id("SelectionLink"), overview::text::SELECTION_TIP, false),
        (MORE, MORE_TIP, true),
        (SCAN, scan, fit.narrow),
        (DFOLDER, "Open install folder", true),
        (DMORE, DMORE_TIP, true),
    ];
    for (tid, text, on_focus) in fixed {
        if let Some(c) = ui.ctls.iter().rev().find(|c| c.id == tid)
            && !text.is_empty()
        {
            tips.push(super::Tip {
                id: tid,
                at: c.rect,
                text: text.to_string(),
                on_focus,
            });
        }
    }
    tips.extend(
        ui.ctls
            .iter()
            .filter(|c| matches!(c.id.0, "RemovedDismiss" | "RetentionDismiss") && !c.disabled)
            .map(|c| super::Tip {
                id: c.id,
                at: c.rect,
                text: "Dismiss".to_string(),
                on_focus: true,
            }),
    );
    super::choose_tip(ui, v, &tips);
}

// ---- the header ------------------------------------------------------------------------------

/// A header statistic's tooltip, which is also its accessible description: the quarantine
/// link's purpose and what "reclaimable" counts, said to the keyboard and a screen reader too.
pub fn stat_description(m: &Model, c: Id) -> Option<&'static str> {
    let kind = if c == id("StatQuarantine") {
        StatKind::Quarantine
    } else if c == STAT_RECLAIMABLE {
        StatKind::Reclaimable
    } else {
        return None;
    };
    stats(m)
        .into_iter()
        .find(|s| s.kind == kind)
        .and_then(|s| s.tooltip)
}

/// The statistics of the header, from the model and the vault.
pub fn stats(m: &Model) -> Vec<HeaderStat> {
    use purge_ui_model::programs::ProgramTab;
    let page = &m.programs.page;
    // Every app, whatever the search and the filters (the list's label says "1 of 27").
    let apps = m.programs.tab_total(Tab::Apps);
    overview::header_stats(
        apps,
        page.tab_bytes(ProgramTab::Apps),
        page.unmeasured(ProgramTab::Apps),
        &m.vault_facts(),
    )
}

fn header(ui: &mut Ui, m: &Model, left: f32, right: f32, cy: f32, fit: Fit) {
    let pal = ui.pal;
    let pr = &m.programs;
    let tw = ui.p.measure(Face::Semibold, ui.look.h1, "Programs");
    ui.heading(left, cy, "Programs", id("PageTitle"), "", tw + 4.0);

    // The actions, laid from the right: More, Uninstall N, the selection link.
    let more = Rect::new(right - 32.0, cy - 16.0, 32.0, BUTTON_H);
    let n = pr.page.ticked().len();
    let label = pr.view.commands.uninstall_label.clone();
    let uw = ui.button_w(&label, Some(glyph::DELETE));
    let ur = Rect::new(more.x - 8.0 - uw, cy - 16.0, uw, BUTTON_H);
    let link = overview::selection_link(n, pr.page.hidden_count());
    let link_w = link.as_ref().map_or(0.0, |(a, b)| {
        let mut w = ui.p.measure(Face::Ui, 13.0, a) + 16.0;
        if let Some(b) = b {
            w += ui.p.measure(Face::Ui, 13.0, " \u{b7} ") + ui.p.measure(Face::Semibold, 13.0, b);
        }
        w
    });
    let actions_left = ur.x - if link.is_some() { 8.0 + link_w } else { 0.0 };

    // The statistics, between the title and the actions, aligned to the row's foot; dropped from
    // the end while they would not fit (reclaimable first, then quarantine).
    let mut list = stats(m);
    if fit.compact {
        list.retain(|s| s.kind != StatKind::Reclaimable);
    }
    let sx = left + tw + 14.0;
    let room = (actions_left - 14.0 - sx).max(0.0);
    let widths = |ui: &mut Ui, l: &[HeaderStat]| -> Vec<f32> {
        l.iter()
            .enumerate()
            .map(|(k, s)| stat_width(ui, s) + if k == 0 { 12.0 } else { 24.0 })
            .collect()
    };
    let mut w = widths(ui, &list);
    while w.iter().sum::<f32>() > room && !list.is_empty() {
        list.pop();
        w = widths(ui, &list);
    }
    let baseline = cy + 20.0 - 6.0 - 9.0;
    let all_said: Vec<String> = stats(m).iter().map(HeaderStat::text).collect();
    let mut x = sx;
    let start = x;
    for (k, s) in list.iter().enumerate() {
        if k > 0 {
            let px = ui.p.px();
            ui.p.fill(Rect::new(x, baseline - 9.0, px, 18.0), pal.line);
            x += 12.0;
        }
        let g = match s.kind {
            StatKind::Apps => glyph::OUTLINE,
            StatKind::Quarantine => glyph::BOX,
            StatKind::Reclaimable => glyph::CLOCK,
        };
        let sw = stat_width(ui, s);
        let r = Rect::new(x - 2.0, baseline - 11.0, sw + 4.0, 22.0);
        if s.kind == StatKind::Quarantine {
            // A link to History's storage: the whole statistic is the target.
            let sid = id("StatQuarantine");
            ui.reg(sid, r, Role::Link, &s.text(), true);
            if ui.hot(sid) {
                ui.p.rbox_a(r, 4.0, pal.text, 0.05);
            }
            ui.ring(sid, r, 4.0);
        }
        if s.kind == StatKind::Reclaimable {
            // Text, which the pointer still takes for its tooltip (`page_tips`).
            ui.reg(STAT_RECLAIMABLE, r, Role::Text, &s.text(), false);
        }
        ui.p.icon(g, 14.0, x + 7.0, baseline, pal.muted);
        let mut tx = x + 20.0;
        for part in &s.parts {
            let (face, ink) = if part.strong {
                (Face::Semibold, pal.text)
            } else {
                (Face::Ui, pal.muted)
            };
            tx += ui.p.text(face, 12.5, tx, baseline, &part.text, ink, 400.0);
        }
        x += sw + 12.0;
    }
    // The statistics as one text a test and a reader read ("Summary"), every one of them.
    ui.reg(
        id("Summary"),
        Rect::new(start, baseline - 10.0, (x - start).max(1.0), 20.0),
        Role::Text,
        &all_said.join(" \u{b7} "),
        false,
    );

    if let Some((count, hidden)) = &link {
        let r = Rect::new(actions_left, cy - 16.0, link_w, BUTTON_H);
        let lid = id("SelectionLink");
        let said = match hidden {
            Some(h) => format!("{count} \u{b7} {h}"),
            None => count.clone(),
        };
        ui.reg(lid, r, Role::Link, &said, true);
        if ui.hot(lid) {
            ui.p.rbox(r, 4.0, pal.hover);
        }
        let ink = ui.link_ink.unwrap_or(pal.accent);
        let mut tx = r.x + 8.0;
        tx += ui.p.text(Face::Ui, 13.0, tx, r.cy(), count, ink, 300.0);
        if let Some(h) = hidden {
            tx += ui.p.text(Face::Ui, 13.0, tx, r.cy(), " \u{b7} ", ink, 40.0);
            ui.p.text(Face::Semibold, 13.0, tx, r.cy(), h, ink, 300.0);
        }
        ui.ring(lid, r, 4.0);
    }
    let can = if m.sample() {
        pr.page.uninstallable_ticked() > 0
    } else {
        pr.view.commands.uninstall_enabled
    };
    ui.button(
        id("UninstallButton"),
        ur,
        &label,
        Style::Accent,
        Some(glyph::DELETE),
        can,
    );
    ui.icon_button(MORE, more, glyph::MORE, "More commands", Style::Standard);
}

fn stat_width(ui: &mut Ui, s: &HeaderStat) -> f32 {
    20.0 + s
        .parts
        .iter()
        .map(|p| {
            let face = if p.strong { Face::Semibold } else { Face::Ui };
            ui.p.measure(face, 12.5, &p.text)
        })
        .sum::<f32>()
}

// ---- the toolbar -----------------------------------------------------------------------------

/// The toolbar; returns the y under it (two rows when one would not hold it).
fn toolbar(ui: &mut Ui, m: &Model, v: &mut View, left: f32, right: f32, y: f32, fit: Fit) -> f32 {
    let pal = ui.pal;
    let pr = &m.programs;
    let counts: Vec<u64> = Tab::ALL.iter().map(|t| pr.count(*t) as u64).collect();
    let segs: Vec<segments::Segment> = Tab::ALL
        .iter()
        .zip(&counts)
        .map(|(t, c)| segments::Segment::new(t.title()).with_count(*c))
        .collect();
    let tw = segments::bar_width_with(ui.p, &segs);
    let views = [
        segments::Segment::new("List"),
        segments::Segment::new("Footprint"),
    ];
    let vw = segments::bar_width_with(ui.p, &views);
    let field_w = if fit.narrow { 200.0 } else { 240.0 };
    let filter_label = pr.view.filter_text.clone();
    let fw = ui.button_w(&filter_label, Some(glyph::FILTER)) - 6.0;
    let scan_label = "Scan a folder\u{2026}";
    let sw = if fit.narrow {
        32.0
    } else {
        ui.button_w(scan_label, Some(glyph::DOWNLOAD)) - 6.0
    };
    let right_w = field_w + 8.0 + fw + 8.0 + sw;
    let left_w = tw + 8.0 + vw;
    // Wrap the right group to its own row before anything clips.
    let (ry, bottom) = if left_w + 16.0 + right_w > right - left {
        (y + 40.0, y + 40.0 + BUTTON_H)
    } else {
        (y, y + BUTTON_H)
    };

    let sy = y + (BUTTON_H - SEGMENT_H) / 2.0;
    let hovered = Tab::ALL.iter().position(|t| ui.hot(tab_id(*t)));
    let rects = segments::draw_selector_animated_with(
        ui.p,
        &pal,
        ui.cx.anim(),
        "program-tabs",
        Rect::new(left, sy, tw, SEGMENT_H),
        &segs,
        Some(pr.tab.index()),
        hovered,
    );
    for ((t, r), s) in Tab::ALL.iter().zip(&rects).zip(&segs) {
        // The tab's name is the bare title (`Segment::label`); the count is its description
        // (TK-10, `Segment::count_text`, set where the node is built).
        ui.reg(tab_id(*t), *r, Role::Tab(*t == pr.tab), s.label(), true);
        ui.ring(tab_id(*t), *r, 4.0);
    }
    let vx = left + tw + 8.0;
    let hovered = (1..=2).position(|k| ui.hot(Id(VIEW_CHOICE, k)));
    let chosen = usize::from(v.footprint);
    let vrects = segments::draw_selector_animated_with(
        ui.p,
        &pal,
        ui.cx.anim(),
        "program-view",
        Rect::new(vx, sy, vw, SEGMENT_H),
        &views,
        Some(chosen),
        hovered,
    );
    for (k, r) in vrects.iter().enumerate() {
        let vid = Id(VIEW_CHOICE, k as u32 + 1);
        ui.reg(
            vid,
            *r,
            Role::Segment {
                on: k == chosen,
                group: "View",
            },
            views[k].label(),
            true,
        );
        ui.ring(vid, *r, 4.0);
    }

    let mut x = right - right_w;
    search_box(ui, v, Rect::new(x, ry, field_w, BUTTON_H));
    x += field_w + 8.0;
    ui.button(
        FILTER,
        Rect::new(x, ry, fw, BUTTON_H),
        &filter_label,
        Style::Subtle,
        Some(glyph::FILTER),
        true,
    );
    x += fw + 8.0;
    let scan = SCAN;
    if fit.narrow {
        ui.icon_button(
            scan,
            Rect::new(x, ry, 32.0, BUTTON_H),
            glyph::DOWNLOAD,
            scan_label,
            Style::Subtle,
        );
    } else {
        ui.button(
            scan,
            Rect::new(x, ry, sw, BUTTON_H),
            scan_label,
            Style::Subtle,
            Some(glyph::DOWNLOAD),
            true,
        );
    }
    bottom
}

/// The filter field: 32 high, radius 4, the search glyph, no shortcut.
fn search_box(ui: &mut Ui, v: &mut View, r: Rect) {
    let pal = ui.pal;
    let focused =
        ui.focus.is_focused(SEARCH) && (ui.cx.focused() || v.script_search_window_focused);
    ui.reg(
        SEARCH,
        r,
        Role::Edit(v.search.text().to_string()),
        // The page's own filter (DESIGN_1_0 "Search"): no shortcut; the title row's search is
        // Ctrl+F's and Ctrl+K's.
        "Filter this list",
        true,
    );
    let edge = if focused { pal.accent } else { pal.popup_line };
    ui.p.frame(r, 4.0, pal.field, edge);
    ui.p.icon(glyph::SEARCH, 14.0, r.x + 17.0, r.cy(), pal.muted);
    let colors = FieldColors {
        text: pal.text,
        placeholder: pal.muted,
        selection: pal.selection,
        caret: pal.text,
    };
    let area = Rect::new(r.x + 32.0, r.y + 1.0, r.w - 40.0, r.h - 2.0);
    v.search_area = area;
    // The whole box takes the press (the icon and the padding too); the text is hit as drawn.
    v.search_field = Some(FieldArea::new(
        r,
        FieldHit {
            area,
            face: Face::Ui,
            size: 13.0,
            scale: ui.p.scale,
        },
    ));
    let caret_on = v
        .search
        .blink_caret(ui.cx.anim(), "search-caret", v.blink, focused);
    v.search_ime_caret = Some(v.search.draw_highlighted(
        ui.p,
        area,
        Face::Ui,
        13.0,
        &colors,
        mdshared_ui::tokens::highlight_pair(&pal, ui.hc),
        "Filter this list",
        focused,
        caret_on,
    ));
    ui.ring(SEARCH, r, 4.0);
}

/// The page's bars (why the engine could not be used, a program list that could not be saved, the
/// one-time records bar, Purge's level, a newer version) over the list and the pane; returns the y under them.
fn bars(ui: &mut Ui, m: &Model, left: f32, right: f32, mut top: f32) -> f32 {
    let pr = &m.programs;
    let notices = [
        (&pr.view.notice, "NoticeDismiss"),
        (&pr.view.list_not_saved, "ListNotSavedDismiss"),
    ];
    let mut shown = 0;
    for (notice, close) in notices {
        let Some(notice) = notice else { continue };
        let severity = match notice.kind {
            NoticeKind::Info => Severity::Info,
            NoticeKind::Warning => Severity::Warning,
            NoticeKind::Error => Severity::Error,
        };
        let bar = InfoBar::new(severity, "", &notice.message).info_fill(InfoFill::Fixed);
        top = ui.infobar(
            Id("InfoBarHost", shown),
            left,
            top,
            right - left,
            &bar,
            Some(id(close)),
        ) + 8.0;
        shown += 1;
    }
    // M4-EXT-UI (F3): the one-time bar about recording, until "Record now" or its close.
    let live = matches!(
        m.mode,
        crate::model::Mode::Sample | crate::model::Mode::Live
    );
    if live && let Some(bar) = m.records.page.programs_bar() {
        let record = purge_ui_model::records::text::RECORD_NOW;
        top = super::model_bars::bar(
            ui,
            Id("InfoBarHost", shown),
            left,
            top,
            right - left,
            &bar,
            Some(Id("BarClose", 1)),
            &[(Id("BarButton", 1), record, None)],
        ) + 8.0;
        shown += 1;
    }
    // UI-LEVEL: Purge's level against the desktop's.
    if let Some(level) = m.level {
        let actions: Vec<_> = level
            .actions()
            .into_iter()
            .map(|a| {
                let host = match a {
                    LevelAction::RestartNormally => "LevelRestartButton",
                    LevelAction::Dismiss => "LevelDismissButton",
                };
                (id(host), a.label(), None)
            })
            .collect();
        top = super::model_bars::bar(
            ui,
            Id("InfoBarHost", shown),
            left,
            top,
            right - left,
            &level.info_bar(),
            None,
            &actions,
        ) + 8.0;
        shown += 1;
    }
    if let Some(stage) = m.update.updates.bar() {
        use mdshared_app::updater::{GO, Stage, Updates};
        let offered = matches!(stage, Stage::Available(_));
        let text = Updates::bar_label(&crate::update::APP, stage);
        let bar = ModelBar::<()>::new(ModelSeverity::Informational, "", text, offered);
        let go = [(id("UpdateButton"), GO, None)];
        top = super::model_bars::bar(
            ui,
            Id("InfoBarHost", shown),
            left,
            top,
            right - left,
            &bar,
            Some(id("UpdateClose")),
            if offered { &go } else { &[] },
        ) + 8.0;
    }
    top
}

// ---- the list --------------------------------------------------------------------------------

/// The list's label: "All apps · 27", "Components · 3", "All apps · 1 of 27" while filtered.
pub fn inventory_label(m: &Model) -> String {
    let pr = &m.programs;
    let shown = pr.rows.len();
    let of = pr.tab_total(pr.tab);
    let name = if pr.tab == Tab::Apps {
        "All apps"
    } else {
        pr.tab.title()
    };
    if shown < of {
        format!("{name} \u{b7} {shown} of {of}")
    } else {
        format!("{name} \u{b7} {shown}")
    }
}

/// The "Needs attention" group as the page shows it now.
pub fn attention(m: &Model) -> Option<AttentionView> {
    let pr = &m.programs;
    overview::attention(
        pr.page.plain_list(),
        pr.view.removed.as_ref(),
        &m.past_retention(),
        &pr.attn_dismissed,
        pr.page.removed_all(),
    )
}

fn program_list(ui: &mut Ui, m: &Model, v: &mut View, r: Rect, fit: Fit) {
    let pal = ui.pal;
    let pr = &m.programs;
    ui.card(r);
    ui.reg(id("ProgramsCard"), r, Role::Text, "Programs", false);
    if v.table_compact != fit.compact || v.table.columns().len() != if fit.compact { 5 } else { 6 }
    {
        v.table = program_table(fit.compact);
        v.table_compact = fit.compact;
    }
    // Header and rows share the columns, laid out short of the scrollbar's gutter.
    let inner = Rect::new(r.x + 6.0, r.y, r.w - 12.0, r.h - 6.0);
    v.table.layout(inner.w - GUTTER);
    let header = Rect::new(inner.x, r.y, inner.w - GUTTER, 30.0);
    list_header(ui, m, v, header);
    let px = ui.p.px();
    ui.p.fill(Rect::new(r.x, header.bottom(), r.w, px), pal.line);

    let view = Rect::new(
        r.x,
        header.bottom() + 1.0,
        r.w,
        (r.bottom() - header.bottom() - 7.0).max(0.0),
    );
    let attn = attention(m);
    let x = inner.x;
    let w = inner.w - GUTTER;
    // The lead: the group (its label, bulk actions, rows and Show all) and the list's label.
    let attn_h = attn.as_ref().map_or(0.0, |a| {
        let (head_h, _) = attention_header_layout(ui, a, w);
        head_h + ATTN_H * a.rows.len() as f32 + if a.more.is_some() { MORE_H } else { 0.0 }
    });
    let lead = attn_h + LABEL_H;
    let count = pr.rows.len();
    let empty_h = if count == 0 { 220.0 } else { 0.0 };
    v.list.area = view;
    v.list.row_h = ROW_H;
    let shown = pr.rows.iter().map(|&i| &pr.all[i].id);
    if v.list.painted.iter().ne(shown.clone()) {
        v.list.painted.clear();
        v.list.painted.extend(shown.cloned());
    }
    v.list.lead = lead;
    if let Some(id) = v.reveal_program.take()
        && let Some(row) = pr.row_of(&id)
    {
        v.list.jump_reveal(row);
    }
    let content = lead + count as f32 * ROW_H + empty_h;
    let off = v
        .list
        .scroll
        .offset(ui.cx.anim(), "programs-scroll", content, view.h);
    v.list.offset = off;
    ui.reg(LIST, view, Role::List, "Programs", true);

    let old = ui.clip(view);
    // The lead's controls (Needs attention's rows, bulk actions, Show all) are declared whole and
    // brought into view when the keyboard or UIA reveals one cut off, then clipped; the rows take
    // the list's clip.
    let lead_first = ui.ctls.len();
    let mut y = view.y - off;
    if let Some(a) = &attn {
        y = attention_group(ui, v, a, x, y, w);
    }
    super::reveal_ringed(ui, lead_first, view, off, &mut v.list.scroll, content);
    ui.scroll_targets(
        lead_first,
        crate::ui::ScrollTarget {
            pane: Pane::Programs,
            view,
            offset: off,
            content,
        },
    );
    let saved = ui.hit_clip.replace(view);
    // The list's label: "All apps · 27".
    let label = inventory_label(m);
    caption(
        ui,
        id("AllAppsLabel"),
        x + 8.0,
        y + 6.0 + 10.0,
        &label,
        pal.muted,
        None,
    );
    y += LABEL_H;

    if count == 0 {
        empty_state(ui, m, x, y, w);
    }
    let list_ring = ui.ringed(LIST);
    v.list.painted_cursor = pr
        .sel()
        .cursor()
        .and_then(|i| v.list.painted.get(i))
        .cloned();
    v.list.painted_inventory = pr.page.inventory_generation();
    for i in v.list.visible() {
        let row = Rect::new(x, y + i as f32 * ROW_H, w, ROW_H);
        program_row(ui, m, v, row, i);
        if list_ring && pr.sel().cursor() == Some(i) {
            draw_ring(ui.p, &pal, row.inset(1.0), 5.0);
        }
    }
    ui.hit_clip = saved;
    ui.p.restore(old);

    // The list's scrollbar in its gutter: its thumb drags and its track pages (TK-4).
    v.list.bar = ui.scrollbar(
        Pane::Programs,
        "programs-bar",
        Rect::new(view.x, view.y + 2.0, r.right() - 3.0 - view.x, view.h - 4.0),
        content,
        view.h,
        off.clamp(0.0, (content - view.h).max(0.0)),
        false,
    );
}

/// A section caption (`.cap`): 11 px, 600, upper case, muted; with a glyph before it.
fn caption(ui: &mut Ui, cid: Id, x: f32, cy: f32, text: &str, ink: Rgb, g: Option<&str>) {
    let mut tx = x;
    if let Some(g) = g {
        ui.p.icon(g, 13.0, x + 6.5, cy, ink);
        tx += 19.0;
    }
    let upper = text.to_uppercase();
    ui.text(cid, Face::Semibold, 11.0, tx, cy, &upper, ink, 600.0);
    // A reader says it as written, not in capitals.
    ui.say_whole(text);
}

/// The state of the header's tick over `on` ticked of `of` shown rows: none, all, or some.
pub fn tick_state(on: usize, of: usize) -> State {
    if on == 0 || of == 0 {
        State::Unchecked
    } else if on >= of {
        State::Checked
    } else {
        State::Mixed
    }
}

/// The header row: the tick of every shown row, the icon column, the sort buttons.
fn list_header(ui: &mut Ui, m: &Model, v: &View, header: Rect) {
    let pal = ui.pal;
    let pr = &m.programs;
    let cell = |k: usize| v.table.cell(header, k);
    // The tri-state tick of the rows the list shows.
    let shown = pr.rows.len();
    let on = pr.sel().len().min(shown);
    let state = tick_state(on, shown);
    let c0 = cell(0);
    let checked = match state {
        State::Checked => Some(true),
        State::Unchecked => Some(false),
        State::Mixed => None,
    };
    ui.reg(
        TICK_ALL,
        c0,
        Role::Check(checked),
        "Select all in this list",
        shown > 0,
    );
    // TK-7: the header's box for "all rows", with the mixed bar on whole device pixels.
    let tick = Tick {
        on: false,
        enabled: shown > 0,
        focused: ui.ringed(TICK_ALL),
    };
    mdshared_ui::table::draw_header_check(ui.p, &pal, c0, state, tick);

    let px = ui.p.px();
    let compact = v.table_compact;
    for (k, key) in SORT_KEYS.into_iter().enumerate() {
        if compact && key == SortKey::Date {
            continue;
        }
        let c = cell(k + 2);
        let sid = id(SORT_IDS[k]);
        let sorted = pr.sort == key || (key == SortKey::Name && pr.sort == SortKey::Publisher);
        let way = match (sorted, pr.descending) {
            (false, _) => "",
            (true, false) => ", ascending",
            (true, true) => ", descending",
        };
        ui.reg(
            sid,
            c,
            Role::Button,
            &format!("Sort by {}{way}", key.title()),
            true,
        );
        // The mockup's `.cols button{border-left:1px solid var(--line)}`: the header's height.
        ui.p.fill(Rect::new(c.x, c.y, px, c.h), pal.line);
        let hot = ui.hot(sid);
        let (face, ink) = if sorted {
            (Face::Semibold, pal.text)
        } else if hot {
            (Face::Ui, pal.text)
        } else {
            (Face::Ui, pal.muted)
        };
        let title = match key {
            SortKey::Name if pr.sort == SortKey::Publisher => "Publisher",
            _ => key.title(),
        };
        let title = if key == SortKey::Junk {
            "Expected leftovers"
        } else if key == SortKey::Date {
            "Installed"
        } else {
            title
        };
        let tw = ui.p.measure(face, 12.0, title);
        let arrow = if sorted { 16.0 } else { 0.0 };
        let tx = if key == SortKey::Size {
            c.right() - 10.0 - tw - arrow
        } else {
            c.x + 10.0
        };
        ui.p.text(face, 12.0, tx, c.cy(), title, ink, c.w - 20.0);
        if sorted {
            let g = if pr.descending {
                glyph::DOWN
            } else {
                glyph::UP
            };
            ui.p.icon(g, 12.0, tx + tw + 4.0 + 6.0, c.cy(), ink);
        }
        ui.ring(sid, c.inset(2.0), 3.0);
    }
}

/// Height of the "Needs attention" header and whether its bulk actions wrap onto a second line.
fn attention_header_layout(ui: &mut Ui, a: &AttentionView, w: f32) -> (f32, bool) {
    let Some(bulk) = &a.removed_bulk else {
        return (LABEL_H, false);
    };
    use purge_ui_model::programs::strings::removed as rs;
    let cap_w = 8.0 + 19.0 + ui.p.measure(Face::Semibold, 11.0, &a.label.to_uppercase());
    let sw = ui.small_button_w(rs::SELECT_ALL, None);
    let cw = ui.small_button_w(rs::CLEAR_SELECTION, None);
    let dw = ui.small_button_w(&bulk.dismiss_label, Some(glyph::CLOSE));
    let btns_w = sw + 4.0 + cw + 4.0 + dw + 6.0;
    if cap_w + 12.0 + btns_w <= w {
        (ATTN_HEAD_H, false)
    } else {
        (LABEL_H + 30.0, true)
    }
}

/// The "Needs attention" group; returns the y under it.
fn attention_group(ui: &mut Ui, v: &mut View, a: &AttentionView, x: f32, y: f32, w: f32) -> f32 {
    use purge_ui_model::programs::strings::removed as rs;
    let pal = ui.pal;
    let warn = if ui.hc { pal.text } else { pal.warn };
    let (head_h, wrapped) = attention_header_layout(ui, a, w);
    let cap_cy = if a.removed_bulk.is_some() && !wrapped {
        y + head_h / 2.0
    } else {
        y + 6.0 + 10.0
    };
    caption(
        ui,
        id("AttnLabel"),
        x + 8.0,
        cap_cy,
        &a.label,
        warn,
        Some(glyph::WARN),
    );
    if let Some(bulk) = &a.removed_bulk {
        let by = if wrapped { y + LABEL_H + 2.0 } else { y + 4.0 };
        let dw = ui.small_button_w(&bulk.dismiss_label, Some(glyph::CLOSE));
        let cw = ui.small_button_w(rs::CLEAR_SELECTION, None);
        let sw = ui.small_button_w(rs::SELECT_ALL, None);
        let dx = x + w - 6.0 - dw;
        let cx = dx - 4.0 - cw;
        let sx = cx - 4.0 - sw;
        ui.button(
            id("RemovedSelectAll"),
            Rect::new(sx, by, sw, 26.0),
            rs::SELECT_ALL,
            Style::Subtle,
            None,
            bulk.dismissable_count > 0,
        );
        ui.button(
            id("RemovedClear"),
            Rect::new(cx, by, cw, 26.0),
            rs::CLEAR_SELECTION,
            Style::Subtle,
            None,
            bulk.selected_count > 0,
        );
        ui.button(
            id("RemovedDismissSelected"),
            Rect::new(dx, by, dw, 26.0),
            &bulk.dismiss_label,
            Style::Standard,
            Some(glyph::CLOSE),
            bulk.can_dismiss,
        );
        if !bulk.can_dismiss {
            ui.describe(rs::DISMISS_SELECTED_HINT);
        }
    }
    let mut y = y + head_h;
    let mut kept_k = 0u32;
    for row in &a.rows {
        let r = Rect::new(x, y, w, ATTN_H - 2.0);
        let (row_id, tick_id, name_id, line_id, check_id, dismiss_id, key) = match &row.key {
            AttentionKey::Removed(p) => {
                let k = v.removed_key(p);
                (
                    Some(Id("RemovedRow", k)),
                    Some(Id("RemovedTick", k)),
                    Id("RemovedName", k),
                    Id("RemovedLine", k),
                    Id("RemovedCheck", k),
                    Id("RemovedDismiss", k),
                    Key::Program(p.clone()),
                )
            }
            AttentionKey::Retention(name) => {
                let k = kept_k;
                kept_k += 1;
                (
                    None,
                    None,
                    Id("RetentionName", k),
                    Id("RetentionLine", k),
                    Id("RetentionReview", k),
                    Id("RetentionDismiss", k),
                    Key::Bar(name.clone()),
                )
            }
        };
        if let Some(rid) = row_id {
            let label = format!("{}, {}", row.name, row.line);
            if row.can_dismiss {
                ui.reg(rid, r, Role::Item(row.selected), &label, true);
            } else {
                ui.reg_disabled(rid, r, Role::Item(false), &label);
                ui.describe(overview::text::DISMISS_WAITS);
            }
            ui.key(rid, key.clone());
        }
        if row.selected {
            if ui.hc {
                ui.p.frame(r, 5.0, pal.page, pal.accent);
            } else {
                ui.p.rbox(r, 5.0, rowsel(ui));
            }
            ui.p.rbox(Rect::new(r.x, r.y + 10.0, 3.0, r.h - 20.0), 2.0, pal.accent);
        } else {
            if ui.hc {
                ui.p.frame(r, 5.0, pal.page, pal.text);
            } else {
                ui.p.rbox(r, 5.0, attn_fill(ui));
            }
            if row.can_dismiss
                && (row_id.is_some_and(|rid| ui.hot(rid)) || tick_id.is_some_and(|tid| ui.hot(tid)))
            {
                ui.p.rbox_a(r, 5.0, pal.text, 0.05);
            }
        }
        if let Some(rid) = row_id {
            ui.ring(rid, r.inset(1.0), 5.0);
        }
        if let Some(tid) = tick_id {
            // One Tab stop per row (`RemovedRow`): the checkbox is clickable and exposed to UIA
            // under its row without adding a second Tab stop (matching the Programs list).
            let tick_hit = Rect::new(x, r.y, 38.0, r.h);
            let tick_label = rs::select_row(&row.name);
            if row.can_dismiss {
                ui.reg(
                    tid,
                    tick_hit,
                    Role::Check(Some(row.selected)),
                    &tick_label,
                    false,
                );
            } else {
                ui.reg_disabled(tid, tick_hit, Role::Check(Some(false)), &tick_label);
                ui.describe(overview::text::DISMISS_WAITS);
            }
            ui.key(tid, key.clone());
            let tr = Rect::new(x + (38.0 - TICK) / 2.0, r.cy() - TICK / 2.0, TICK, TICK);
            mdshared_ui::check::draw_tick(
                ui.p,
                &pal,
                tr,
                Tick {
                    on: row.selected,
                    enabled: row.can_dismiss,
                    focused: false,
                },
            );
        }
        // The gone tile: hover fill, muted letter.
        let t = Rect::new(x + 38.0 + 4.0, r.cy() - 14.0, 28.0, 28.0);
        let look = AvatarLook::new()
            .radius(Radius::Share(0.23))
            .fill(pal.hover)
            .ink(pal.muted)
            .high_contrast(ui.hc);
        draw_avatar_with(ui.p, &pal, t, Avatar::Initials(&row.initial), look);
        // The actions at the right: a small button with its glyph, then Dismiss.
        let dw = 26.0;
        let dx = r.right() - 6.0 - dw;
        let bw = row
            .button
            .as_ref()
            .map_or(0.0, |b| ui.small_button_w(b.label, Some(glyph::SEARCH)));
        let bx = dx - 4.0 - bw;
        let nx = x + 38.0 + 36.0 + 10.0;
        let nw = (bx - 8.0 - nx).max(40.0);
        let name_face = if row.selected {
            Face::Semibold
        } else {
            Face::Ui
        };
        let name = ui.p.elide(name_face, 13.5, &row.name, nw);
        ui.text(
            name_id,
            name_face,
            13.5,
            nx,
            r.cy() - 8.0,
            &name,
            pal.text,
            nw,
        );
        ui.say_whole(&row.name);
        let line = ui.p.elide(Face::Ui, 11.5, &row.line, nw);
        ui.text(
            line_id,
            Face::Ui,
            11.5,
            nx,
            r.cy() + 9.0,
            &line,
            pal.muted,
            nw,
        );
        ui.say_whole(&row.line);
        if let Some(b) = &row.button {
            let g = match &row.key {
                AttentionKey::Retention(_) => glyph::CLOCK,
                AttentionKey::Removed(_) if b.stop => glyph::CLOSE,
                AttentionKey::Removed(_) => glyph::SEARCH,
            };
            ui.button(
                check_id,
                Rect::new(bx, r.cy() - 13.0, bw, 26.0),
                b.label,
                Style::Standard,
                Some(g),
                b.enabled,
            );
            ui.key(check_id, key.clone());
            if !b.enabled
                && let Some(hint) = b.hint
            {
                ui.describe(hint);
            }
        }
        let dr = Rect::new(dx, r.cy() - 13.0, dw, 26.0);
        if row.can_dismiss {
            ui.icon_button(
                dismiss_id,
                dr,
                glyph::CLOSE,
                &overview::text::dismiss(&row.name),
                Style::Subtle,
            );
            ui.key(dismiss_id, key);
        } else {
            ui.reg_disabled(
                dismiss_id,
                dr,
                Role::Button,
                &overview::text::dismiss(&row.name),
            );
            ui.p.icon(glyph::CLOSE, 14.0, dr.cx(), dr.cy(), pal.faint);
        }
        y += ATTN_H;
    }
    if let Some(more) = &a.more {
        let mw = ui.small_button_w(more, None);
        ui.button(
            id("AttnShowAll"),
            Rect::new(x + 74.0, y + 2.0, mw, 26.0),
            more,
            Style::Subtle,
            None,
            true,
        );
        y += MORE_H;
    }
    y
}

/// "No matching programs": the emblem, the words and Clear filters.
fn empty_state(ui: &mut Ui, m: &Model, x: f32, y: f32, w: f32) {
    let pal = ui.pal;
    let pr = &m.programs;
    let cx = x + w / 2.0;
    let top = y + 24.0;
    if !pr.loaded {
        let t = "Reading the installed programs\u{2026}";
        let tw = ui.p.measure(Face::Ui, 13.0, t).min(w - 24.0);
        ui.text(
            id("NoMatchText"),
            Face::Ui,
            13.0,
            cx - tw / 2.0,
            top + 20.0,
            t,
            pal.muted,
            w - 24.0,
        );
        return;
    }
    let e = Rect::new(cx - 26.0, top, 52.0, 52.0);
    if ui.hc {
        ui.p.frame(e, 14.0, pal.page, pal.text);
    } else {
        ui.p.rbox(e, 14.0, pal.on);
    }
    ui.p.icon(
        glyph::SEARCH,
        24.0,
        e.cx(),
        e.cy(),
        if ui.hc { pal.text } else { pal.accent },
    );
    let what = "No matching programs";
    let tw = ui.p.measure(Face::Semibold, 16.0, what).min(w - 24.0);
    ui.text(
        id("NoMatchText"),
        Face::Semibold,
        16.0,
        cx - tw / 2.0,
        e.bottom() + 22.0,
        what,
        pal.text,
        w - 24.0,
    );
    let hint = format!(
        "Nothing in {} matches the search and filters.",
        pr.tab.title()
    );
    let hw = ui.p.measure(Face::Ui, 13.0, &hint).min(w - 24.0);
    ui.text(
        id("NoMatchHint"),
        Face::Ui,
        13.0,
        cx - hw / 2.0,
        e.bottom() + 46.0,
        &hint,
        pal.muted,
        w - 24.0,
    );
    let bw = ui.button_w("Clear filters", None);
    ui.button(
        id("ClearFiltersButton"),
        Rect::new(cx - bw / 2.0, e.bottom() + 66.0, bw, BUTTON_H),
        "Clear filters",
        Style::Standard,
        None,
        true,
    );
}

/// The Expected leftovers chip of a row (TK-9): its tone from the model.
pub fn leftover_badge(c: &LeftoverChip) -> StatusBadge<'_> {
    let tone = match c.tone {
        ChipTone::Ok => StatusTone::Success,
        ChipTone::Warn => StatusTone::Warning,
        ChipTone::Bad => StatusTone::Error,
        ChipTone::Neutral => StatusTone::Neutral,
        ChipTone::Outline => StatusTone::Outline,
    };
    StatusBadge::new(&c.text, tone)
}

fn program_row(ui: &mut Ui, m: &Model, v: &View, row: Rect, i: usize) {
    let pal = ui.pal;
    let pr = &m.programs;
    let Some(&at) = pr.rows.get(i) else {
        return;
    };
    let g = &pr.all[at];
    let ticked = pr.sel().contains(i);
    let inspected = pr.current() == Some(at);
    let hot = v.list.hot == Some(i) && !v.list.bar_held;
    if inspected {
        if ui.hc {
            ui.p.frame(row, 5.0, pal.page, pal.accent);
        } else {
            ui.p.rbox(row, 5.0, rowsel(ui));
        }
        ui.p.rbox(
            Rect::new(row.x, row.y + 10.0, 3.0, row.h - 20.0),
            2.0,
            pal.accent,
        );
    } else if hot {
        ui.p.rbox_a(row, 5.0, pal.text, 0.05);
    }
    let cell = |k: usize| v.table.cell(row, k);

    // The tick: the whole cell takes the press (`PurgeApp::press_list`).
    let c0 = cell(0);
    let tr = Rect::new(c0.cx() - TICK / 2.0, c0.cy() - TICK / 2.0, TICK, TICK);
    mdshared_ui::check::draw_tick(ui.p, &pal, tr, Tick::new(ticked));
    let t = cell(1);
    icon_tile(
        ui,
        Rect::new(t.cx() - 14.0, row.cy() - 14.0, 28.0, 28.0),
        g,
        false,
    );

    // The name, semibold when ticked, and "publisher · installer" under it.
    let c = cell(2);
    let x = c.x + 10.0;
    let max = (c.w - 20.0).max(10.0);
    let face = if ticked { Face::Semibold } else { Face::Ui };
    // No "new" tag after the name (mockup `.prow .nm`): recency is the Recent tab's.
    let name = ui.p.elide(face, 13.5, &g.name, max);
    ui.p.text(face, 13.5, x, row.cy() - 8.5, &name, pal.text, max);
    let by = ui.p.elide(Face::Ui, 11.5, &g.sub, max);
    ui.p.text(Face::Ui, 11.5, x, row.cy() + 8.5, &by, pal.muted, max);

    // The size, right-aligned, and under it its bar: a share of the largest program shown.
    let s = cell(3);
    if !g.size.is_empty() {
        let sw = ui.p.measure(Face::Ui, 13.0, &g.size);
        ui.p.text(
            Face::Ui,
            13.0,
            s.right() - 10.0 - sw,
            row.cy() - 3.5,
            &g.size,
            pal.text,
            s.w,
        );
        let bar = Rect::new(s.x + 10.0, row.cy() + 6.0, (s.w - 20.0).max(0.0), 2.0);
        // TK-8: 2 high, radius 1, at least 2 wide; the track `hover`, the fill `hover` 75 %
        // toward the accent; under contrast the fill alone, ringed (`thin_outline`).
        let mut look = ProgressLook::default();
        look.height = Some(2.0);
        look.radius = Some(1.0);
        look.min_fill = Some(2.0);
        look.track = Some(if ui.hc { pal.page } else { pal.hover });
        look.fill = Some(mix(pal.hover, pal.accent, 0.75));
        look.high_contrast = ui.hc;
        // The contrast form rings even a thin bar (TK-8 `thin_outline`, toolkit PR #262).
        look.thin_outline = true;
        if g.bar > 0.0 {
            draw_progress_with(ui.p, &pal, bar, g.bar, look);
        }
    }

    // The chip, and the date.
    let lc = cell(4);
    let chip = &g.chip;
    let badge = leftover_badge(chip);
    let cw = status_badge_width(ui.p, badge).min(lc.w - 20.0);
    draw_status_badge(
        ui.p,
        &pal,
        Rect::new(lc.x + 10.0, row.cy() - 10.0, cw, 20.0),
        badge,
        ui.hc,
    );
    if !v.table_compact {
        let d = cell(5);
        ui.p.text(
            Face::Ui,
            12.5,
            d.x + 10.0,
            row.cy(),
            &g.installed,
            pal.muted,
            d.w - 20.0,
        );
    }
}

/// The program's own icon, or its tile with its initial (TK-19): radius 23 %, the publisher's
/// colour, a white initial at 600; a gone program's tile is the hover fill with a muted letter.
pub fn icon_tile(ui: &mut Ui, r: Rect, g: &Program, gone: bool) {
    let pal = ui.pal;
    if let Some(icon) = &g.icon
        && !ui.hc
        && !gone
        && draw_program_icon(ui.p, &pal, r, icon)
    {
        return;
    }
    let initial = initial(&g.name);
    let look = if gone {
        AvatarLook::new().fill(pal.hover).ink(pal.muted)
    } else {
        AvatarLook::new()
            .fill(tile_colour(&g.publisher))
            .ink([255, 255, 255])
    }
    .radius(Radius::Share(0.23))
    .high_contrast(ui.hc);
    draw_avatar_with(ui.p, &pal, r, Avatar::Initials(&initial), look);
}

/// An icon's pictures by its identity and drawn size, each with the icon it was made from.
type IconPictures = HashMap<(usize, u32), (Rc<AtlasIcon>, Option<Picture>)>;

thread_local! {
    /// The programs' icons as the toolkit draws them: one `Picture` per icon and drawn size (it
    /// prepares one size at a time), each with the icon it was made from, so a replaced icon
    /// (`Rc` identity, never reused while the entry holds it) makes a new picture.
    static ICON_PICTURES: RefCell<IconPictures> = RefCell::new(HashMap::new());
}

/// Entries kept before the cache starts over (the list shows a few hundred rows at most).
const ICON_PICTURES_MAX: usize = 512;

/// The toolkit's picture of an atlas icon. The icon is BGRA (as the engine sends it and the atlas
/// file keeps it); this is the one place its red and blue are swapped, to the RGBA a toolkit
/// `Picture` takes, once per picture.
fn icon_picture(icon: &AtlasIcon) -> Option<Picture> {
    let px = u32::from(icon.px);
    Image::new(px, px, rgba_of(icon)).map(Picture::new)
}

/// The icon's pixels with red and blue swapped.
fn rgba_of(icon: &AtlasIcon) -> Vec<u8> {
    icon.bgra
        .chunks_exact(4)
        .flat_map(|c| [c[2], c[1], c[0], c[3]])
        .collect()
}

/// Draws the icon square with the toolkit's avatar; false when it has no usable picture.
pub fn draw_program_icon(
    p: &mut mdshared_ui::gfx::Painter,
    pal: &mdshared_ui::theme::Palette,
    r: Rect,
    icon: &Rc<AtlasIcon>,
) -> bool {
    let key = (Rc::as_ptr(icon) as usize, r.w.min(r.h).to_bits());
    ICON_PICTURES.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.len() >= ICON_PICTURES_MAX && !cache.contains_key(&key) {
            cache.clear();
        }
        let entry = cache
            .entry(key)
            .or_insert_with(|| (Rc::clone(icon), icon_picture(icon)));
        let Some(picture) = entry.1.as_mut() else {
            return false;
        };
        // Square corners: the icon's own shape, as before.
        draw_avatar_with(
            p,
            pal,
            r,
            Avatar::Picture(picture),
            AvatarLook::new().radius(Radius::Px(0.0)),
        );
        true
    })
}

/// A tile for a name and publisher with no program row (the dialogs' 22 DIP tiles).
pub fn name_tile(ui: &mut Ui, r: Rect, name: &str, publisher: &str) {
    let pal = ui.pal;
    let look = AvatarLook::new()
        .fill(tile_colour(publisher))
        .ink([255, 255, 255])
        .radius(Radius::Share(0.23))
        .high_contrast(ui.hc);
    let initial = initial(name);
    draw_avatar_with(ui.p, &pal, r, Avatar::Initials(&initial), look);
}

// ---- the details pane ------------------------------------------------------------------------

fn details(ui: &mut Ui, m: &Model, v: &mut View, r: Rect) {
    let pr = &m.programs;
    ui.card(r);
    let open_scan = super::assist::open_program_scan(m);
    const SCROLL: &str = "details-scroll";
    let (Some(g), Some(d)) = (pr.current().map(|i| &pr.all[i]), pr.view.details.as_ref()) else {
        ui.reg(id("DetailsCard"), r, Role::Text, "Details", false);
        v.details_area = Rect::default();
        if let Some(program) = open_scan {
            let body = r.inset(1.0);
            let first = ui.ctls.len();
            v.details_area = body;
            let draw_body = |ui: &mut Ui, v: &mut View, off| {
                ask_entry(
                    ui,
                    m,
                    v,
                    program,
                    true,
                    Rect::new(body.x + 12.0, body.y + 12.0 - off, body.w - 24.0, 0.0),
                    body,
                ) + off
                    - body.y
                    + 12.0
            };
            let content =
                ui.measure_scrolled_body(v.details_scroll, SCROLL, |ui| draw_body(ui, v, 0.0));
            let off = v
                .details_scroll
                .offset(ui.cx.anim(), SCROLL, content, body.h);
            let old = ui.clip(body);
            v.details_content = draw_body(ui, v, off);
            ui.p.restore(old);
            reveal_details_focus(ui, v, first, body, off);
            ui.scroll_targets(
                first,
                crate::ui::ScrollTarget {
                    pane: Pane::Details,
                    view: body,
                    offset: off,
                    content: v.details_content,
                },
            );
            ui.scrollbar(
                Pane::Details,
                "details-bar",
                body,
                v.details_content,
                body.h,
                off,
                false,
            );
            return;
        }
        let pal = ui.pal;
        let cy = r.y + (r.h / 2.0).min(160.0);
        ui.p.icon(glyph::INFO, 20.0, r.cx(), cy - 24.0, pal.faint);
        let t = "Select a program to see what uninstalling it involves.";
        let tw = ui.p.paragraph_height(Face::Ui, 13.0, r.w - 48.0, t);
        let _ = tw;
        ui.para(Face::Ui, 13.0, r.x + 24.0, cy, r.w - 48.0, t, pal.muted);
        return;
    };
    v.painted_details = Some(d.program_id.clone());
    ui.reg(
        id("DetailsCard"),
        r,
        Role::Text,
        &format!("Details of {}", d.name),
        false,
    );
    // The body scrolls on its own (UI_TODO 14), its controls clipped to what shows.
    let body = Rect::new(r.x, r.y + 1.0, r.w, r.h - 2.0);
    v.details_area = body;
    let content = ui.measure_scrolled_body(v.details_scroll, SCROLL, |ui| {
        details_body(ui, m, v, (g, d), r, body, 0.0)
    });
    let off = v
        .details_scroll
        .offset(ui.cx.anim(), SCROLL, content, body.h);
    let old = ui.clip(body);
    // Keep the full rectangles for keyboard reveal and clip pointer hits to the pane.
    let first = ui.ctls.len();
    v.details_content = details_body(ui, m, v, (g, d), r, body, off);
    ui.p.restore(old);
    reveal_details_focus(ui, v, first, body, off);
    ui.scroll_targets(
        first,
        crate::ui::ScrollTarget {
            pane: Pane::Details,
            view: body,
            offset: off,
            content: v.details_content,
        },
    );
    ui.scrollbar(
        Pane::Details,
        "details-bar",
        Rect::new(r.x, body.y + 4.0, r.w - 3.0, body.h - 8.0),
        v.details_content,
        body.h,
        off,
        false,
    );
}

fn details_body(
    ui: &mut Ui,
    m: &Model,
    v: &mut View,
    (g, d): (&Program, &purge_ui_model::programs::page::DetailsView),
    r: Rect,
    body: Rect,
    off: f32,
) -> f32 {
    let pal = ui.pal;
    let pr = &m.programs;
    let x = r.x + 16.0;
    let w = r.w - 32.0;
    let top = r.y + 14.0 - off;
    let mut y = top;

    // The header: the 40 tile, the name (it wraps), "publisher · version · installer".
    icon_tile(ui, Rect::new(x, y, 40.0, 40.0), g, false);
    let tx = x + 50.0;
    let tw = w - 50.0;
    let nh =
        ui.p.paragraph_height(Face::Semibold, 16.0, tw, &d.name)
            .max(22.0);
    ui.p.paragraph(Face::Semibold, 16.0, tx, y, tw, &d.name, pal.text);
    ui.reg(
        id("DName"),
        Rect::new(tx, y, tw, nh),
        Role::Text,
        &d.name,
        false,
    );
    let sub = ui.p.elide(Face::Ui, 12.0, &d.sub, tw);
    ui.text(
        id("DSub"),
        Face::Ui,
        12.0,
        tx,
        y + nh + 9.0,
        &sub,
        pal.muted,
        tw,
    );
    ui.say_whole(&d.sub);
    y += (nh + 20.0).max(40.0) + 10.0;

    // The actions: Uninstall (the width), the folder, More. The pane's Uninstall acts on the
    // program it shows (mockup `confirmOne`), whatever is ticked; "Uninstall N" in the header is
    // the ticked set's.
    let label = "Uninstall";
    let no_uninstaller = pr.view.commands.details_no_uninstaller;
    let can =
        (m.sample() || pr.view.commands.details_uninstall_enabled) && no_uninstaller.is_none();
    // One filled primary on the page: the pane's is filled only while the header's waits for a
    // tick (DESIGN_1_0 "at most one filled primary"; DECISIONS 2026-12-04).
    let style = if pr.page.ticked().is_empty() {
        Style::Accent
    } else {
        Style::Standard
    };
    let bw = w - 2.0 * (32.0 + 8.0);
    ui.button(
        id("DUninstallButton"),
        Rect::new(x, y, bw, BUTTON_H),
        label,
        style,
        Some(glyph::DELETE),
        can,
    );
    let fr = Rect::new(x + bw + 8.0, y, 32.0, BUTTON_H);
    ui.icon_button_enabled(
        DFOLDER,
        fr,
        glyph::FOLDER_OPEN,
        "Open install folder",
        Style::Standard,
        pr.view.commands.open_folder_enabled,
    );
    ui.icon_button(
        DMORE,
        Rect::new(fr.right() + 8.0, y, 32.0, BUTTON_H),
        glyph::MORE,
        "More actions",
        Style::Standard,
    );
    y += BUTTON_H + 10.0;
    if let Some(reason) = no_uninstaller {
        let h = ui.p.paragraph_height(Face::Ui, 12.5, w - 22.0, reason);
        ui.p.icon(glyph::INFO, 13.0, x + 7.0, y + 8.0, pal.muted);
        ui.p.paragraph(Face::Ui, 12.5, x + 22.0, y, w - 22.0, reason, pal.text);
        ui.reg(
            id("DNoUninstallerText"),
            Rect::new(x, y, w, h),
            Role::Text,
            reason,
            false,
        );
        y += h + 10.0;
    }

    if v.footprint {
        y = where_it_would_be(ui, d, x, y, w);
    } else {
        y = expects(ui, d, x, y, w);
    }

    // A rule, then the facts.
    y += 2.0;
    ui.divider(x, y, w);
    y += 10.0;
    // The mockup's `.fact`: an 86 label column, then 10 to the value.
    let label_w = 86.0 + 10.0;
    ui.p.text(Face::Ui, 12.5, x, y + 9.0, "Location", pal.muted, 86.0);
    if d.location_tooltip.is_some() && !d.location.trim().is_empty() {
        // The folder opens in File Explorer; a long path wraps anywhere.
        let lh = ui.p.paragraph_height_wrapped(
            Face::Mono,
            12.0,
            w - label_w,
            &d.location,
            Wrap::Anywhere,
        );
        let lr = Rect::new(x + label_w, y, w - label_w, lh);
        let lid = id("DLocationText");
        ui.reg(lid, lr, Role::Link, &d.location, true);
        let ink = ui.link_ink.unwrap_or(pal.accent);
        ui.p.paragraph_wrapped(
            Face::Mono,
            12.0,
            lr.x,
            lr.y,
            lr.w,
            &d.location,
            ink,
            Wrap::Anywhere,
        );
        if ui.hot(lid) {
            let px = ui.p.px();
            for line in ui.p.paragraph_lines_wrapped(
                Face::Mono,
                12.0,
                lr.w,
                &d.location,
                ink,
                Wrap::Anywhere,
            ) {
                let uw = line.stops.iter().copied().fold(0.0, f32::max).min(lr.w);
                let uy = lr.y + line.y + line.height - px;
                ui.p.fill(Rect::new(lr.x, uy, uw, px), ink);
            }
        }
        ui.ring(lid, lr, 3.0);
        y += lh + 5.0;
    } else {
        let location = if d.location.trim().is_empty() {
            purge_ui_model::programs::strings::details::NOT_RECORDED
        } else {
            &d.location
        };
        y = ui.fact(id("DLocation"), x, y, label_w, w, "", location) - 1.0;
    }
    y = ui.fact(
        id("DInstalled"),
        x,
        y,
        label_w,
        w,
        "Installed",
        &d.installed,
    ) - 1.0;
    y = ui.fact(id("DSize"), x, y, label_w, w, "Size", &d.size_fact) - 1.0;
    y = ui.fact(
        id("DUninstaller"),
        x,
        y,
        label_w,
        w,
        "Uninstaller",
        &d.uninstaller,
    ) - 1.0;
    y += 4.0;

    // "Commands and registry key" (TK-18): the commands in wells, wrapping anywhere.
    let cmd = id("Commands.Expander");
    let mut lines = vec![(
        "Uninstall command",
        "DUninstall",
        d.uninstall_command.as_str(),
    )];
    if !d.quiet_command.is_empty() && d.quiet_command != "None" {
        lines.push(("Quiet command", "DQuiet", d.quiet_command.as_str()));
    }
    if let Some(code) = &d.product_code {
        lines.push(("Product code", "DProductCode", code.as_str()));
    }
    lines.push(("Registry key", "DKey", d.key_path.as_str()));
    let text_w = w - 40.0;
    let wrapped: Vec<_> = lines
        .into_iter()
        .map(|(l, n, t)| {
            let h =
                ui.p.paragraph_height_wrapped(Face::Mono, 12.0, text_w, t, Wrap::Anywhere);
            (l, n, t, h)
        })
        .collect();
    let full: f32 = wrapped
        .iter()
        .map(|l| 18.0 + 6.0 + 16.0 + l.3 + 6.0)
        .sum::<f32>()
        + 4.0;
    let area = Rect::new(x, y, w, 34.0 + full);
    let head = Rect::new(x, y, w, 34.0);
    ui.reg(
        cmd,
        head,
        Role::Expander(v.commands_open),
        "Commands and registry key",
        true,
    );
    let look = expander::Look {
        hovered: ui.hot(cmd),
        pressed: ui.down(cmd),
        focused: ui.ringed(cmd),
        disabled: false,
    };
    let fill = if v.commands_open { 34.0 + full } else { 34.0 };
    ui.p.frame(Rect::new(x, y, w, fill), 5.0, pal.popup, pal.line);
    let body_r = expander::draw_expander_animated(
        ui.p,
        &pal,
        ui.cx.anim(),
        cmd,
        area,
        "Commands and registry key",
        v.commands_open,
        look,
        full,
    );
    if body_r.h > 0.5 {
        let inner = ui.clip(body_r);
        let mut cy = body_r.y + 2.0;
        for &(label, name, text, height) in &wrapped {
            ui.p.text(
                Face::Ui,
                12.0,
                x + 10.0,
                cy + 9.0,
                label,
                pal.muted,
                w - 20.0,
            );
            cy += 18.0 + 6.0;
            let well = Rect::new(x + 10.0, cy, w - 20.0, 16.0 + height);
            ui.well(well);
            ui.p.paragraph_wrapped(
                Face::Mono,
                12.0,
                well.x + 10.0,
                well.y + 8.0,
                text_w,
                text,
                pal.text,
                Wrap::Anywhere,
            );
            ui.reg(id(name), well, Role::Text, text, false);
            cy = well.bottom() + 6.0;
        }
        ui.p.restore(inner);
    }
    y += body_r.h + 34.0 + 10.0;

    if m.assist
        .ready()
        .is_some_and(|r| r.reach != purge_ui_model::assist::Reach::OutsideClient)
    {
        y = ask_entry(
            ui,
            m,
            v,
            &d.name,
            super::assist::matching_scan(m, &d.program_id),
            Rect::new(x, y, w, 0.0),
            body,
        ) + 10.0;
    }

    y + off - r.y + 4.0
}

fn reveal_details_focus(ui: &mut Ui, v: &mut View, first: usize, body: Rect, off: f32) {
    if v.details_paging_focus != ui.focus.focused() {
        v.details_paging_focus = None;
    }
    // The keyboard's focus event aligns a tall control once. A page key also lets the
    // reader pass a short focused control without bringing it back on each frame.
    if v.details_paging_focus.is_none()
        && ui.ctls[first..]
            .iter()
            .any(|c| c.focusable && ui.ringed(c.id) && c.layout_rect.h <= body.h)
    {
        super::reveal_ringed(
            ui,
            first,
            body,
            off,
            &mut v.details_scroll,
            v.details_content,
        );
    }
}

/// "What Purge expects", its basis at the right, and the checklist; returns the y under it.
fn expects(
    ui: &mut Ui,
    d: &purge_ui_model::programs::page::DetailsView,
    x: f32,
    y: f32,
    w: f32,
) -> f32 {
    let pal = ui.pal;
    let mut y = y;
    ui.text(
        id("DExpectsTitle"),
        Face::Semibold,
        13.5,
        x,
        y + 9.0,
        "What Purge expects",
        pal.text,
        w,
    );
    let bw = ui.p.measure(Face::Ui, 12.0, d.basis);
    ui.text(
        id("DBasis"),
        Face::Ui,
        12.0,
        x + w - bw,
        y + 9.0,
        d.basis,
        pal.muted,
        bw + 2.0,
    );
    y += 24.0;
    let ok = if ui.hc { pal.text } else { ok_ink(&pal) };
    let warn = if ui.hc { pal.text } else { pal.warn };
    for (k, l) in d.expects.iter().enumerate() {
        let (g, ink) = match l.state {
            ExpectState::Expected => (glyph::CHECK, ok),
            ExpectState::MayStay => (glyph::WARN, warn),
            ExpectState::Note => (glyph::INFO, pal.faint),
        };
        let fw = if l.detail.is_empty() {
            0.0
        } else {
            ui.p.measure(Face::Ui, 12.5, &l.detail) + 6.0
        };
        let tw = (w - 24.0 - fw).max(40.0);
        let h = ui.p.paragraph_height(Face::Ui, 12.5, tw, &l.text).max(17.0);
        ui.p.icon(g, 14.0, x + 7.0, y + 9.0, ink);
        ui.p.paragraph(Face::Ui, 12.5, x + 24.0, y, tw, &l.text, pal.text);
        if !l.detail.is_empty() {
            ui.p.text(
                Face::Ui,
                12.5,
                x + w - fw + 6.0,
                y + 9.0,
                &l.detail,
                pal.muted,
                fw,
            );
        }
        // The name says the state, the sentence and the whole figure (TK-16 Final).
        ui.reg(
            Id("DExpects", k as u32),
            Rect::new(x, y, w, h),
            Role::Text,
            &l.accessible,
            false,
        );
        y += h + 5.0;
    }
    y + 4.0
}

/// The Footprint view's "Where it would be"; returns the y under it.
fn where_it_would_be(
    ui: &mut Ui,
    d: &purge_ui_model::programs::page::DetailsView,
    x: f32,
    y: f32,
    w: f32,
) -> f32 {
    let pal = ui.pal;
    let mut y = y;
    ui.text(
        id("DWhereTitle"),
        Face::Semibold,
        13.5,
        x,
        y + 9.0,
        "Where it would be",
        pal.text,
        w,
    );
    let ew = ui.p.measure(Face::Ui, 12.0, "estimate");
    ui.p.text(
        Face::Ui,
        12.0,
        x + w - ew,
        y + 9.0,
        "estimate",
        pal.muted,
        ew + 2.0,
    );
    y += 24.0;
    if d.locations.is_empty() {
        ui.text(
            id("DWhereNone"),
            Face::Ui,
            12.0,
            x,
            y + 9.0,
            "No recorded leftover locations.",
            pal.muted,
            w,
        );
        return y + 24.0;
    }
    for (k, l) in d.locations.iter().enumerate() {
        let g = if l.key { glyph::KEY } else { glyph::FOLDER };
        ui.p.icon(g, 14.0, x + 7.0, y + 9.0, pal.text);
        let fw = ui.p.measure(Face::Ui, 12.5, &l.detail) + 8.0;
        let pw = (w - 22.0 - fw).max(20.0);
        let path = ui.p.elide(Face::Mono, 12.0, &l.path, pw);
        ui.p.text(Face::Mono, 12.0, x + 22.0, y + 9.0, &path, pal.text, pw);
        ui.p.text(
            Face::Ui,
            12.5,
            x + w - fw + 8.0,
            y + 9.0,
            &l.detail,
            pal.muted,
            fw,
        );
        let said = if l.detail.is_empty() {
            l.path.clone()
        } else {
            format!("{}, {}", l.path, l.detail)
        };
        ui.reg(
            Id("DWhere", k as u32),
            Rect::new(x, y, w, 18.0),
            Role::Text,
            &said,
            false,
        );
        y += 22.0;
    }
    y + 4.0
}

// The open review is identified by ProgramId. Recorded forecast data stays in Programs.
fn ask_entry(
    ui: &mut Ui,
    m: &Model,
    v: &mut View,
    program: &str,
    matching: bool,
    r: Rect,
    viewport: Rect,
) -> f32 {
    let title = format!("Ask about {program}");
    let line = if matching {
        let opened = m
            .assist
            .scan_opened
            .as_ref()
            .map_or_else(String::new, |time| format!(" · review opened {time}"));
        format!("Open scan of {program}{opened} · shares this scan after you approve")
    } else {
        "Without a scan, you can review Purge’s forecast above. An Assistant question needs a leftover scan. The scan removes nothing.".into()
    };
    let w = r.w - 20.0;
    ui.p.icon(glyph::SPARK, 14.0, r.x + 17.0, r.y + 16.0, ui.pal.text);
    let th = ui.p.paragraph_wrapped(
        Face::Semibold,
        13.5,
        r.x + 30.0,
        r.y + 7.0,
        r.w - 40.0,
        &title,
        ui.pal.text,
        mdshared_ui::gfx::Wrap::Anywhere,
    );
    ui.reg(
        id("AskTitle"),
        Rect::new(r.x + 30.0, r.y + 7.0, r.w - 40.0, th),
        Role::Text,
        &title,
        false,
    );
    let mut y = r.y + th + 14.0;
    let h = ui.p.paragraph_wrapped(
        Face::Ui,
        12.0,
        r.x + 10.0,
        y,
        w,
        &line,
        ui.pal.muted,
        mdshared_ui::gfx::Wrap::Anywhere,
    );
    ui.reg(
        id("AskLine"),
        Rect::new(r.x + 10.0, y, w, h),
        Role::Text,
        &line,
        false,
    );
    y += h + 9.0;
    if matching && m.assist.program_question {
        y += super::assist::program_question(ui, m, v, Rect::new(r.x + 10.0, y, w, 0.0), viewport);
    } else {
        let (control, label, icon) = if matching {
            ("AskWriteButton", "Write a question", glyph::EDIT)
        } else {
            ("AssistProgramScan", "Scan for leftovers…", glyph::SEARCH)
        };
        let bw = ui.button_w(label, Some(icon));
        ui.button(
            id(control),
            Rect::new(r.x + 10.0, y, bw, BUTTON_H),
            label,
            Style::Standard,
            Some(icon),
            matching || m.sample() || m.programs.view.commands.force_enabled,
        );
        y += BUTTON_H + 8.0;
    }
    y
}
// ---- the force-remove dialogs (M4 F1, F2) -------------------------------------------------------

/// The folder dialog's text field's frame, for the hits of its input (`app::force_event`).
const FIELD_H: f32 = 32.0;

/// The force-remove dialog: "Force remove <name>?" for a program, "Force remove a folder" with
/// `ForcePathField` (wired whole, AGENTS.md rule 2), `ForceBrowseButton` and `ForcePathError` for
/// a folder; then the mandatory `ForceUnderstandBox`, `DialogCloseButton` "Not now" and
/// `DialogPrimaryButton` "Force remove", which waits for the box and for `ARM_DELAY` after the
/// dialog first shows. Nothing starts but through that button.
pub fn force_dialog(ui: &mut Ui, m: &Model, v: &mut View) {
    use purge_ui_model::pipeline::strings as s;
    let Some(d) = &m.flow.force else { return };
    let pal = ui.pal;
    let cw = 480.0;
    let now = ui.cx.now();
    let opened = d.drawn(now);
    if !d.armed(now) {
        ui.cx.anim().wake_at(opened + super::ARM_DELAY);
    }
    let title = d.title();
    let detail = d.text();
    let th =
        ui.p.paragraph_height(Face::Semibold, 20.0, cw, &title)
            .max(24.0);
    let text_h = ui.p.paragraph_height(Face::Ui, 14.0, cw, detail);
    let box_w = cw - TICK - 12.0;
    let tick_h =
        ui.p.paragraph_height(Face::Ui, 13.0, box_w, s::FORCE_UNDERSTAND)
            .max(TICK);
    let error_h = d
        .error()
        .map_or(0.0, |e| ui.p.paragraph_height(Face::Ui, 12.5, cw, e) + 8.0);
    let folder_h = if d.is_folder() {
        20.0 + FIELD_H + 8.0 + error_h + 8.0
    } else {
        0.0
    };
    let ch = super::DIALOG_PAD
        + th
        + 16.0
        + text_h
        + 16.0
        + folder_h
        + tick_h
        + super::DIALOG_PAD
        + super::DIALOG_FOOTER;
    let o = super::open_dialog(ui, "force", cw, ch);
    v.force_rising = o.t < 1.0 && ui.p.origin().1 > 0;
    let x = o.card.x + super::DIALOG_PAD;
    let mut y = o.card.y + super::DIALOG_PAD;
    ui.p.paragraph(Face::Semibold, 20.0, x, y, cw, &title, pal.text);
    ui.reg(
        id("DialogTitle"),
        Rect::new(x, y, cw, th),
        Role::Text,
        &title,
        false,
    );
    y += th + 16.0;
    let a = ui.p.paragraph(Face::Ui, 14.0, x, y, cw, detail, pal.text);
    ui.reg(
        id("DialogText"),
        Rect::new(x, y, cw, a),
        Role::Text,
        detail,
        false,
    );
    y += a + 16.0;

    if d.is_folder() {
        ui.p.text(
            Face::Ui,
            12.5,
            x,
            y + 8.0,
            s::FORCE_PATH_LABEL,
            pal.muted,
            cw,
        );
        y += 20.0;
        let bw = ui.button_w("Browse…", None);
        let field = Rect::new(x, y, cw - bw - 8.0, FIELD_H);
        path_field(ui, v, field);
        // The toolkit's folder dialog (`platform::pick_folder_async`) fills the field.
        ui.button(
            id("ForceBrowseButton"),
            Rect::new(field.right() + 8.0, y, bw, FIELD_H),
            "Browse…",
            Style::Standard,
            None,
            true,
        );
        y += FIELD_H + 8.0;
        if let Some(e) = d.error() {
            let ink = if ui.hc { pal.text } else { bad_ink(&pal) };
            let h = ui.p.paragraph(Face::Ui, 12.5, x, y, cw, e, ink);
            ui.reg(
                id("ForcePathError"),
                Rect::new(x, y, cw, h),
                Role::Text,
                e,
                false,
            );
            y += h + 8.0;
        }
        y += 8.0;
    } else {
        v.force_field = None;
    }

    // The box and its words are one control: a press on either ticks it.
    let bid = id("ForceUnderstandBox");
    ui.tick(
        bid,
        x,
        y + TICK / 2.0,
        Some(d.understood()),
        true,
        s::FORCE_UNDERSTAND,
    );
    ui.p.paragraph(
        Face::Ui,
        13.0,
        x + TICK + 12.0,
        y,
        box_w,
        s::FORCE_UNDERSTAND,
        pal.text,
    );
    if let Some(c) = ui.ctls.iter_mut().rev().find(|c| c.id == bid) {
        c.rect = Rect::new(x - 4.0, y - 4.0, cw + 8.0, tick_h + 8.0);
    }

    let list = [
        (
            id("DialogCloseButton"),
            s::FORCE_NOT_NOW,
            Style::Standard,
            None,
            true,
        ),
        (
            id("DialogPrimaryButton"),
            d.primary_label(),
            Style::Accent,
            None,
            d.primary_enabled(now),
        ),
    ];
    let by = o.footer.y + (super::DIALOG_FOOTER - BUTTON_H) / 2.0;
    ui.buttons_right(o.footer.right() - super::DIALOG_PAD, by, &list);
    super::close_dialog(ui, o);
    // The field's edit menu, over everything else.
    if d.is_folder() {
        let window = Rect::new(0.0, 0.0, ui.size.0, ui.size.1);
        v.force_input.draw_menu(ui.p, &pal, window);
    }
}

/// `ForcePathField`: the folder to force remove, in its box.
fn path_field(ui: &mut Ui, v: &mut View, r: Rect) {
    use purge_ui_model::pipeline::strings as s;
    let pal = ui.pal;
    let focused = ui.focus.is_focused(FORCE_PATH) && ui.cx.focused();
    ui.reg(
        FORCE_PATH,
        r,
        Role::Edit(v.force_path.text().to_string()),
        s::FORCE_PATH_LABEL,
        true,
    );
    let edge = if focused { pal.accent } else { pal.popup_line };
    ui.p.frame(r, 5.0, pal.field, edge);
    let colors = FieldColors {
        text: pal.text,
        placeholder: pal.muted,
        selection: pal.selection,
        caret: pal.text,
    };
    let area = Rect::new(r.x + 10.0, r.y + 1.0, r.w - 20.0, r.h - 2.0);
    v.force_field = Some(FieldArea::new(
        r,
        FieldHit {
            area,
            face: Face::Ui,
            size: 13.0,
            scale: ui.p.scale,
        },
    ));
    let active = focused && ui.cx.focused();
    let caret_on = v
        .force_path
        .blink_caret(ui.cx.anim(), "force-path-caret", v.blink, active);
    let caret = v.force_path.draw_highlighted(
        ui.p,
        area,
        Face::Ui,
        13.0,
        &colors,
        mdshared_ui::tokens::highlight_pair(&pal, ui.hc),
        s::FORCE_PATH_PLACEHOLDER,
        focused,
        caret_on,
    );
    v.force_ime_caret = Some(super::client_rect(ui.p, caret));
    ui.ring(FORCE_PATH, r, 5.0);
}

#[cfg(test)]
mod icon_tests {
    use super::*;

    #[test]
    fn an_icon_is_turned_from_bgra_to_rgba_exactly_once() {
        // One pixel as the engine sends it: B=0x10, G=0x20, R=0x30, A=0x40.
        let icon = AtlasIcon {
            px: 1,
            bgra: vec![0x10, 0x20, 0x30, 0x40],
        };
        assert_eq!(rgba_of(&icon), [0x30, 0x20, 0x10, 0x40]);
        assert!(icon_picture(&icon).is_some());
    }
}
