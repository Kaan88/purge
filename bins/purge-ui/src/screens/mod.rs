//! The window: title row, sidebar, the content card with the page and the status strip in it,
//! and what lies over the page (the confirmation, a drop-down's menu, the command palette, a
//! toast). One shell for every theme (docs/DESIGN_1_0.md, "Shell and navigation").

use mdshared_ui::anim::fluent;
use mdshared_ui::chrome::{WIN_BTN_W, WinButton, draw_win_button};
use mdshared_ui::dropdown::{DROPDOWN_H, draw_dropdown_menu_animated};
use mdshared_ui::gfx::{Face, Rect, Wrap, mix};
use mdshared_ui::infobar::{InfoBar, InfoFill, Look, Severity, draw_infobar_with};
use mdshared_ui::overlay::{
    Bubble, DIALOG_FOOTER, DIALOG_PAD, DIALOG_RISE, Side, dialog_bounds, dialog_card,
    draw_backdrop_presence, draw_dialog_card,
};
use mdshared_ui::toggle::TOGGLE_W;

use crate::rail::{Background, Card};
use mdshared_ui::glyph;
use purge_ui_model::pipeline::page::ConfirmButton;

use crate::model::{Dest, Model, Page};
use crate::ui::{BUTTON_H, Id, Role, Style, Ui, id};
use crate::view::{DD_ALL, DD_RESTORE, View};

pub(crate) mod assist;
mod footprint;
pub(crate) mod history;
mod intake;
pub(crate) mod leftovers;
// UI-PAGES2: the bars of the History and Quarantine models.
mod model_bars;
pub(crate) mod pipeline;
mod programs;
mod quarantine;
mod settings;

pub use crate::rail::{NAV, NAV_COLLAPSE};

/// The status strip that closes the content card (DESIGN_1_0 "Shell and navigation").
pub const STRIP_H: f32 = 30.0;

/// Where every page's header row is centred, below the top of the content card: the mockup's
/// `main` top padding (14) plus half of `.pagehead`'s 40. The same on every page and with the
/// sidebar either way (`.compact main` changes only the side padding).
pub const HEAD_CY: f32 = 14.0 + 20.0;

/// Where a page's body starts below the top of the content card: the header row's bottom (54)
/// plus `main`'s 10 gap.
pub const BODY_TOP: f32 = 14.0 + 40.0 + 10.0;

/// What the strip says at its right whenever the window shows the sample data.
pub const SAMPLE_NOTICE: &str = "Sample data \u{b7} changes stay in this demo";

pub use footprint::{REST as TILE_REST, TILE, tile_id, tile_index};
pub use intake::DIALOG_ROW_H;
pub use pipeline::IDLE_TEXT;
pub use programs::TAB_IDS as TAB_NAMES;
pub use programs::{
    ATTN_H, DMORE, FILTER, FORCE_PATH, LIST as LIST_ID, MORE, TICK_ALL, VIEW_CHOICE,
    draw_program_icon, tick_state,
};
pub use programs::{SORT_IDS as SORT_NAMES, SORT_KEYS as SORT_COLUMN_KEYS};
pub use programs::{STAT_RECLAIMABLE, stat_description};
pub use settings::{
    AFTER_TITLES, ASSISTANT_SECTION, Anchor, KEEP_NONE, SECTIONS, baseline_line, caption_id,
    search_settings, section_id, swatch_id,
};

/// The tab of the Programs page a control is, if it is one.
pub fn programs_tab(id: Id) -> Option<crate::model::Tab> {
    TAB_NAMES
        .iter()
        .position(|n| *n == id.0)
        .map(|i| crate::model::Tab::ALL[i])
}

pub fn programs_tab_id(tab: crate::model::Tab) -> Id {
    programs::tab_id(tab)
}

pub fn nav_id(dest: Dest) -> Id {
    id(NAV[dest.index()].1)
}

/// The destination whose sidebar row is `name`.
pub fn nav_dest(name: &str) -> Option<Dest> {
    NAV.iter().find(|(_, n)| *n == name).map(|(d, _)| *d)
}

pub const CAPTIONS: [(WinButton, &str, &str); 3] = [
    (WinButton::Min, "Minimize", "Minimize"),
    (WinButton::Max, "Maximize", "Maximize"),
    (WinButton::Close, "Close", "Close"),
];

/// Whether the search field takes the pointer and the keys now: drawn on the Programs page,
/// with nothing open over it (no dialog, no palette, no drop-down's menu). Its edit menu is
/// drawn only then, and its drag and menu end when it stops being so.
pub fn search_live(m: &Model, v: &View) -> bool {
    m.page == Page::Programs
        && v.search_field.is_some()
        && !m.flow.dialog_open()
        && m.assist.dialog.is_none()
        && v.dds.open().is_none()
        && v.menu.is_none()
        && v.pmodal.is_none()
        && !v.file_hover.is_hovering()
}

/// The content card: everything right of the sidebar and under the title row.
pub fn content_rect(ui: &Ui) -> Rect {
    let (w, h) = ui.size;
    let lk = ui.look;
    Rect::new(lk.rail_w, lk.title_h, w - lk.rail_w, h - lk.title_h)
}

/// The page's part of the content card: all of it above the status strip.
pub fn page_rect(content: Rect) -> Rect {
    Rect::new(
        content.x,
        content.y,
        content.w,
        (content.h - STRIP_H).max(0.0),
    )
}

/// The sidebar under the title row.
pub fn rail_area(ui: &Ui) -> Rect {
    let lk = ui.look;
    Rect::new(
        0.0,
        lk.title_h,
        lk.rail_w,
        (ui.size.1 - lk.title_h).max(0.0),
    )
}

/// Where the sidebar's rail is laid out this frame (the sidebar itself), and its measures.
pub fn rail_layout(ui: &Ui) -> (Rect, mdshared_ui::rail::Look) {
    (rail_area(ui), crate::rail::look(ui.hc))
}

fn reset_covered_assistant(dialog: Option<&crate::link::assist::Dialog>) {
    if let Some(opened) = dialog.and_then(crate::link::assist::Dialog::opened) {
        opened.reset();
    }
}

#[test]
fn covered_outside_dialogs_rearm_on_the_next_draw() {
    use crate::link::assist::Dialog;
    let now = std::time::Instant::now();
    for dialog in [
        Dialog::OutsideConsent(Default::default()),
        Dialog::ShareScan {
            app: "Sample".into(),
            body: "{}".into(),
            opened: Default::default(),
        },
    ] {
        let opened = dialog.opened().unwrap();
        opened.drawn(now);
        assert!(opened.armed(now + ARM_DELAY));
        reset_covered_assistant(Some(&dialog));
        let shown = now + ARM_DELAY * 2;
        assert!(!opened.armed(shown));
        assert_eq!(opened.drawn(shown), shown);
        assert!(!opened.armed(shown + ARM_DELAY / 2));
        assert!(opened.armed(shown + ARM_DELAY));
    }
}

/// Draws the whole window and declares its controls.
pub(crate) fn prefs_notice() -> mdshared_ui::infobar::InfoBar {
    mdshared_ui::infobar::InfoBar::new(
        mdshared_ui::infobar::Severity::Warning,
        "Applied for this session",
        "Purge could not save your settings for next time.",
    )
    .closable(false)
    .action(0, "Retry")
}

pub fn draw(ui: &mut Ui, m: &Model, v: &mut View) {
    // The sidebar's rail takes the page, its counts and the collapsed state, and gives the width
    // it has this frame: it moves between its two on the animator, and jumps under Windows'
    // "Show animations" off (TK-2). The content card starts there.
    crate::rail::sync(&mut v.rail, m, ui.look.rail_icons);
    let rail_look = crate::rail::look(ui.hc);
    ui.look.rail_w = v.rail.width(ui.cx.anim(), &rail_look);
    let (w, h) = ui.size;
    let pal = ui.pal;
    let lk = ui.look;
    let card = content_rect(ui);
    let content = card;
    let notice = v.prefs_save_failed.then(prefs_notice);
    let notice_width = card.w - 2.0 * lk.margin;
    let mut page_area = page_rect(content);
    if let Some(bar) = &notice {
        page_area.h = (page_area.h - bar.height(ui.p, notice_width) - 16.0).max(0.0);
    }
    v.dds.sync(m);

    // The sidebar's width moved (collapsed or expanded): the content card moved under any
    // switch's picture, so the switches end and the page is drawn where it is now (`rail`).
    let moved = v.shown_rail.is_some_and(|w| w != lk.rail_w);
    v.shown_rail = Some(lk.rail_w);
    if moved {
        v.page_tx.cancel(ui.cx.anim());
    }

    // A place that changed comes in over the old one, which the bitmap still holds, by 1.0's
    // one entrance (`transition::ENTRANCE`, 120 ms ease-out); a switch still running ends where
    // it is (rapid navigation cancels the old entrance). A change of theme redraws plainly. The
    // chrome stays still. The Uninstall page's stages (confirm, run, leftovers review, receipt)
    // change in place, the run's page and the review's page alike: the spec gives a state
    // change inside a page no motion (docs/DESIGN_1_0.md "Tokens", Motion; user 2026-12-04,
    // "uninstall steps slides the page in after every step").
    let theme = m.prefs.theme;
    if let Some((page, shown_theme)) = v.shown
        && shown_theme == theme
        && enters(page, m.page)
        && !moved
    {
        // UI-FULLFROST: the old page as drawn, not as the glass keyed it.
        v.glass.restore(ui.p, page_area);
        v.entrances = v.entrances.wrapping_add(1);
        v.page_tx.begin(
            ui.cx.anim(),
            ui.p,
            page_area,
            crate::transition::ENTRANCE,
            v.entrance,
        );
    }
    v.shown = Some((m.page, theme));
    chrome(ui, m, v);

    // While a page comes in, the page as the switch's first frame drew it is laid over the old
    // one, and it is drawn again only when what it shows changed (`View::page_dirty`); the
    // controls it declared then stand for it in the frames between. So a frame of a switch
    // costs the chrome and the blend, not the page.
    let dirty = std::mem::take(&mut v.page_dirty);
    let running = v.page_tx.step(ui.cx.anim(), ui.p, page_area);
    if running && dirty {
        v.page_tx.drop_held();
    }
    v.page_drawn = !(running && v.page_tx.holds());
    if v.page_drawn {
        for edit in &mut v.assist.edits {
            edit.area = None;
            edit.key_area = None;
            edit.ime_caret = None;
        }
        for prompt in &mut v.assist.prompts {
            prompt.area = None;
            prompt.ime_caret = None;
        }
        v.assist.cards_area = Rect::default();
        v.assist.model_area = Rect::default();
        v.assist.model_ime_caret = None;
        let first = ui.ctls.len();
        page(ui, m, v, content, page_area);
        if running {
            v.page_tx.hold(ui.p);
            v.page_ctls = ui.ctls[first..].to_vec();
            v.page_descs = ui
                .descs
                .iter()
                .filter(|(id, _)| v.page_ctls.iter().any(|ctl| ctl.id == *id))
                .cloned()
                .collect();
        }
    } else {
        ui.descs.extend(v.page_descs.iter().cloned());
        for c in &v.page_ctls {
            if c.focusable {
                if c.modal {
                    ui.focus.add_in(crate::ui::SCOPE, c.id);
                } else {
                    ui.focus.add(c.id);
                }
            }
            ui.ctls.push(c.clone());
        }
    }
    if running {
        v.page_tx.lay(ui.p);
    } else {
        v.page_ctls.clear();
        v.page_descs.clear();
    }
    // The status strip under the page: chrome, drawn every frame and never moved by a switch.
    status_strip(ui, m, card);
    // UI-FULLFROST: the page is laid (drawn, or the switch's pictures blended): its opaque
    // surfaces become the glass's second layer. What follows (the sidebar's labels, dialogs,
    // menus, the palette, toasts) stays opaque.
    if whole_glass(ui, m, v) {
        crate::glass::raise(ui.p, content);
    }
    if let Some(bar) = &notice {
        let id = id("PrefsSaveNotice");
        let y = page_area.bottom() + 8.0;
        ui.infobar_with(
            id,
            card.x + lk.margin,
            y,
            notice_width,
            bar,
            None,
            &[Id("PrefsRetry", 0)],
        );
        if let Some(ctl) = ui.ctls.iter_mut().rev().find(|ctl| ctl.id == id) {
            ctl.role = Role::Live;
        }
    }
    rail_tips(ui, m, v);
    page_tip(ui, v);
    watch_count_tip(ui, m);

    if m.assist.shutdown_prompt() {
        assist::dialog(ui, &m.assist, &mut v.assist);
    } else if m.flow.confirm.is_some() {
        confirm(ui, m, v);
    } else {
        v.confirm_scroll = mdshared_ui::scroll::SmoothScroll::new();
        v.confirm_area = Rect::default();
        if m.flow.elevation.showing().is_some() {
            elevation(ui, m.flow.elevation.showing_read_only());
        } else if let Some(t) = &m.flow.takeover {
            takeover(ui, t);
        } else if m.flow.force.is_some() {
            // M4 F1, F2: the force-remove dialogs (`programs::force_dialog`).
            programs::force_dialog(ui, m, v);
        } else if m.assist.dialog.is_some() {
            assist::dialog(ui, &m.assist, &mut v.assist);
        } else if v.pmodal.is_some() && m.page == Page::Programs {
            // Programs step 3: Selected programs, the dropped-target sheet, a list to inspect.
            intake::modal(ui, m, v, content);
        } else if let Some(a) = &v.ask
            && m.page.dest() == Dest::Uninstall
        {
            ask(ui, a);
        }
    }
    if m.flow.dialog_open() && !m.assist.shutdown_prompt() {
        reset_covered_assistant(m.assist.dialog.as_ref());
    }
    // A force-remove dialog another dialog covers waits its ARM_DELAY again when it shows.
    if let Some(d) = &m.flow.force
        && (m.flow.confirm.is_some()
            || m.flow.elevation.showing().is_some()
            || m.flow.takeover.is_some())
    {
        d.covered();
    }
    if m.flow.force.is_none() {
        v.force_field = None;
    }
    // A takeover question another dialog covers is not shown: it waits its ARM_DELAY again when
    // it shows once more.
    if let Some(t) = &m.flow.takeover
        && (m.flow.confirm.is_some() || m.flow.elevation.showing().is_some())
    {
        t.opened.reset();
    }
    v.dialog_opened = m.flow.dialog_open() || m.assist.dialog.is_some();

    // The open drop-down's menu, over everything.
    let window = Rect::new(0.0, 0.0, w, h);
    for dd in DD_ALL {
        if let Some(d) = v.dds.get(dd)
            && d.is_open()
        {
            draw_dropdown_menu_animated(ui.p, &pal, ui.cx.anim(), (dd, "menu"), d, window);
        }
    }
    // Programs step 3: the open menu, over everything but a toast.
    intake::menu(ui, v);
    if let Some(toast) = &v.toast {
        let t = ui.cx.anim().toggle("toast", true, fluent::ENTER);
        let bubble = Bubble::toast(ui.p, &toast.text, content);
        bubble.draw_presence(ui.p, &pal, t);
        ui.reg(id("Toast"), bubble.rect, Role::Live, &toast.text, false);
    }

    // The drop overlay (TK-13): the whole window, title row included, while files are dragged
    // over it and nothing is open over the page.
    if !m.flow.dialog_open() && m.assist.dialog.is_none() && v.pmodal.is_none() {
        intake::veil(ui, v);
    }

    // The search field's edit menu (right click, Shift+F10), last, over everything (AGENTS
    // rule 2, review N5), and only while the field is live: a menu left open as the page or an
    // overlay changed is not painted over them (review S2) and is closed by the app.
    if search_live(m, v) {
        v.search_input.draw_menu(ui.p, &pal, window);
    }
    if !v.title_search.widget.is_open() && v.dds.open().is_none() && v.menu.is_none() {
        if !v.dialog_opened && v.assist.model_area.w > 0.0 {
            mdshared_ui::combo::draw_combo_menu(ui.p, &pal, &mut v.assist.model_combo, window);
            v.assist.model_input.draw_menu(ui.p, &pal, window);
        }
        if !v.dialog_opened {
            for prompt in &mut v.assist.prompts {
                prompt.field.draw_menu(ui.p, &pal, window);
            }
        }
        for edit in &mut v.assist.edits {
            if edit.area.is_some()
                && (!v.dialog_opened || edit.id == assist::PICKER && !m.flow.dialog_open())
            {
                edit.input.draw_menu(ui.p, &pal, window);
            }
        }
    }
    // The title row's search list (TK-23), over the page and its menus, while nothing modal is
    // up (the same test as `PurgeApp::overlay`, which closes the search when one opens).
    let modal = v.dialog_opened
        || (v.pmodal.is_some() && m.page == Page::Programs)
        || (v.ask.is_some() && m.page.dest() == crate::model::Dest::Uninstall);
    if !modal && v.drag_target.is_none() {
        crate::search_bar::draw_list(ui, &mut v.title_search, m, window);
    }
}

/// The content card and the page in it, clipped to the page's part of it, then the pipeline's
/// stage push over its body (`flow`).
fn page(ui: &mut Ui, m: &Model, v: &mut View, content: Rect, area: Rect) {
    let pal = ui.pal;
    let lk = ui.look;
    // The scrolled areas are the ones this frame draws: a page left behind keeps none, or the
    // wheel over Settings would scroll the leftovers list it last drew there.
    v.left_area = Rect::default();
    v.page_area = Rect::default();
    v.run.log_area = Rect::default();
    v.ev_area = Rect::default();
    if m.page != Page::Programs {
        v.list.area = Rect::default();
        v.details_area = Rect::default();
    }
    card(ui, content, lk.radius.min(10.0));
    v.shell.band = lk.wash && !ui.hc;
    if v.shell.band {
        // Bold: the accent falls away behind the page's title. Over the whole window it is
        // glass, and the glass's clamp counts it as a ground (`glass::hero_tint`).
        let band = Rect::new(
            content.x + 1.0,
            content.y + 1.0,
            content.w + 10.0,
            crate::look::BAND_H,
        );
        let from = mix(pal.page, pal.accent, crate::look::BAND);
        crate::paint::gradient_down(ui.p, band, lk.radius.min(10.0) - 1.0, from, pal.page, 1.0);
    }
    // UI-FULLFROST: over the whole window the content card is glass like the chrome; what the
    // page draws on it opaquely becomes the second layer once it is laid (`glass::raise`).
    if whole_glass(ui, m, v) {
        ui.cx.frost(ui.p, content);
    }
    let old = ui.clip(area);
    match m.page {
        Page::Programs => programs::draw(ui, m, v, area),
        // The leftovers review is the Uninstall page's last step (`ui::Look::flow`); the old
        // page stays only as a route (`app::go`).
        Page::Pipeline | Page::Leftovers => pipeline::draw(ui, m, v, area),
        Page::History => history::draw(ui, m, v, area),
        Page::Quarantine => quarantine::draw(ui, m, v, area),
        Page::Settings => settings::draw(ui, m, v, area),
    }
    ui.p.restore(old);
}

/// Whether going from page `from` to `to` plays the page entrance: only when the page changes
/// and it is not a stage of the Uninstall page (the run's page and the leftovers review's page
/// are its stages, docs/DESIGN_1_0.md "Where everything lives").
pub fn enters(from: Page, to: Page) -> bool {
    from != to && !(from.dest() == Dest::Uninstall && to.dest() == Dest::Uninstall)
}

#[test]
fn only_a_change_of_place_or_page_enters() {
    for a in Page::ALL {
        for b in Page::ALL {
            let stage = a.dest() == Dest::Uninstall && b.dest() == Dest::Uninstall;
            assert_eq!(enters(a, b), a != b && !stage, "{a:?} -> {b:?}");
        }
    }
    // The run's page and the review's page are one place.
    assert!(!enters(Page::Pipeline, Page::Leftovers));
    assert!(!enters(Page::Leftovers, Page::Pipeline));
    assert!(enters(Page::Programs, Page::Pipeline));
    assert!(enters(Page::Leftovers, Page::History));
    assert!(enters(Page::History, Page::Quarantine));
}

/// UI-FULLFROST: the backdrop covers the whole window, and the window is frosted just now. 1.0's
/// backdrop is the chrome's only (`glass::FIXED`). Not while the dropped-target sheet is open:
/// its scrim lies over opaque page pixels, as in the mockup (TOOLKIT_ANSWERS TK-14).
fn whole_glass(ui: &Ui, m: &Model, v: &View) -> bool {
    let sheet =
        m.page == Page::Programs && matches!(v.pmodal, Some(crate::view::ProgramsModal::Drop(_)));
    crate::glass::FIXED.0 == crate::look::Covers::Window && ui.cx.frosted() && !sheet
}

/// The content card: `content` and 12 px past the window's right and bottom edges, so only its
/// top-left corner is round and shows. Outside the round the chrome's colour shows: the chrome
/// fills only the title row and the sidebar (each pixel is written once), so it is laid here.
/// Bold outlines its top and left edges; Light and Dark have no outline (a contrast theme keeps
/// it: there a shade says nothing).
fn card(ui: &mut Ui, content: Rect, radius: f32) {
    let pal = ui.pal;
    let card = Rect::new(content.x, content.y, content.w + 12.0, content.h + 12.0);
    let (x0, y0, _, _) = ui.p.dev_rect(card);
    let s = ui.p.scale;
    // The corner's square, in device px: the round and a pixel more.
    let b = (radius * s).ceil() as i32 + 1;
    let corner = Rect::new(x0 as f32 / s, y0 as f32 / s, b as f32 / s, b as f32 / s);
    let old = ui.p.clip(corner);
    // Under the corner, the chrome's colour at that place (Bold's wash begins at the title
    // row's foot, but the card's corner is right of the sidebar: the title colour).
    ui.p.fill(card, pal.title);
    ui.p.restore(old);
    if ui.look.outlined || ui.hc {
        crate::paint::frame(ui.p, card, radius, pal.page, pal.line);
    } else {
        ui.p.rbox(card, radius, pal.page);
    }
}

/// What a page holds, in a few words: the status strip's left part and the second line of a
/// collapsed sidebar row's label.
pub fn page_status(m: &Model, dest: Dest) -> String {
    match dest {
        Dest::Programs => {
            let pr = &m.programs;
            let mut s = pr.view.status_left.clone();
            // Every ticked program, the hidden ones too (the count Uninstall N says).
            let n = pr.page.ticked().len();
            if n > 0 {
                s.push_str(&format!(" \u{b7} {n} selected"));
            }
            // While sizes are measured, the engine's line says how far it is.
            if let Some(more) = pr
                .view
                .status_right
                .strip_prefix(purge_ui_model::programs::strings::ENGINE_CONNECTED)
                && !more.is_empty()
            {
                s.push_str(more);
            }
            s
        }
        Dest::Uninstall => {
            if m.flow.showing_external() {
                let l = &m.flow.leftovers;
                if l.phase() == purge_ui_model::leftovers::LeftoversPhase::Empty {
                    l.subtitle()
                } else {
                    let mode = match l.scan().map(|s| s.mode) {
                        Some(purge_model::ScanMode::Forced) => {
                            purge_ui_model::leftovers::text::MODE_FORCED
                        }
                        Some(purge_model::ScanMode::Post) => {
                            purge_ui_model::leftovers::text::MODE_POST
                        }
                        Some(purge_model::ScanMode::External) | None => {
                            purge_ui_model::leftovers::text::MODE_STORED
                        }
                    };
                    let name = l.program_name();
                    if name.is_empty() {
                        mode.to_string()
                    } else {
                        format!("{name} \u{b7} {mode}")
                    }
                }
            } else {
                let pv = m.flow.page.view(m.flow_env());
                if pv.empty {
                    "Nothing is running".to_string()
                } else {
                    pv.subtitle
                }
            }
        }
        // UI-PAGES2.
        Dest::History => format!(
            "{} held for recovery",
            purge_ui_model::leftovers::format_size(m.quarantine.total_bytes())
        ),
        Dest::Settings => settings::about_facts(m),
    }
}

/// The strip that closes the content card: the page's facts at the left and, while the window
/// shows the sample data, the one notice that says so at the right (no page spends a row on it).
/// Routine "ready" status is silent.
fn status_strip(ui: &mut Ui, m: &Model, content: Rect) {
    let pal = ui.pal;
    let r = Rect::new(content.x, content.bottom() - STRIP_H, content.w, STRIP_H);
    ui.p.fill(Rect::new(r.x + 1.0, r.y, r.w, r.h), pal.page);
    ui.divider(r.x + 1.0, r.y, r.w);
    let cy = r.cy();
    // The page's own side margin: the strip's text lines up with the page title's at every
    // width (32, or 20 at the compact width).
    let pad = ui.look.margin;
    let mut right = r.right() - pad;
    if m.sample() {
        let notice = if matches!(m.page, Page::History | Page::Quarantine) {
            "Sample data · restore and delete unavailable"
        } else {
            SAMPLE_NOTICE
        };
        let tw = ui.p.measure(Face::Ui, 12.0, notice);
        let x = right - tw;
        ui.p.icon(glyph::INFO, 13.0, x - 6.0 - 6.5, cy, pal.muted);
        ui.text(
            id("StatusRight"),
            Face::Ui,
            12.0,
            x,
            cy,
            notice,
            pal.muted,
            tw + 2.0,
        );
        right = x - 6.0 - 13.0 - 16.0;
    }
    let facts = page_status(m, m.page.dest());
    let room = (right - (r.x + pad)).max(0.0);
    let shown = ui.p.elide(Face::Ui, 12.0, &facts, room);
    ui.text(
        id("StatusLeft"),
        Face::Ui,
        12.0,
        r.x + pad,
        cy,
        &shown,
        pal.muted,
        room,
    );
    ui.say_whole(&facts);
}

/// The watch count explains the coverage limit on hover.
fn watch_count_tip(ui: &mut Ui, m: &Model) {
    let status = id("TraceStatusText");
    let Some(text) = m.flow.page.controller().watch().count_hint() else {
        return;
    };
    let Some(anchor) = ui.ctls.iter().find(|c| c.id == status).map(|c| c.rect) else {
        return;
    };
    let hot = ui.hot(status);
    let fade = ui.cx.anim().toggle((status, "tip"), hot, fluent::FADE);
    if fade <= 0.01 {
        return;
    }
    let area = Rect::new(0.0, 0.0, ui.size.0, ui.size.1);
    let tip = Bubble::tip_beside(ui.p, text, anchor, area, 320.0, Side::Below, 6.0);
    tip.draw_presence(ui.p, &ui.pal, fade);
    if hot {
        ui.reg(id("TraceStatusTip"), tip.rect(), Role::Text, text, false);
    }
}

/// The label beside a collapsed sidebar row (`rail_tips`): a control of its own, so the pointer
/// on it keeps it (WCAG 1.4.13, hoverable) and a press on it reaches nothing under it.
pub const NAV_TIP: Id = Id("NavTip", 0);

/// A collapsed sidebar shows icons only, so a row says what it is in a card beside it on hover
/// and on keyboard focus: the page, what it holds, and its shortcut (TK-2's label). One card at
/// a time: the row under the pointer's, else the ringed row's. The pointer may move onto the
/// card (it and, while the pointer shows it, the gap to the row hold it); Esc dismisses it, until
/// neither the pointer nor the ring is on that row (`View::rail_tip_hidden`). The collapse
/// control's tooltip says what a press does, in either state, on hover and on keyboard focus; it
/// is one of the same one-at-a-time tips, and between it and a row's card the later input wins:
/// the pointer on the collapse row wins over a ringed row's card when it moved there after the
/// last key, the ring on the collapse control wins over the card of the row under the pointer
/// when a key came after the pointer's last move, and a shown card hides it otherwise
/// (DECISIONS, step 2 fix rounds 2 (b) and 3).
fn rail_tips(ui: &mut Ui, m: &Model, v: &mut View) {
    let pal = ui.pal;
    let lk = ui.look;
    let rail = v.rail.clone();
    let area = rail_area(ui);
    let (at, look) = rail_layout(ui);
    let rows = rail.layout(at, &look);
    let within = Rect::new(0.0, lk.title_h, ui.size.0, area.h);
    let on_card = ui.hot(NAV_TIP);
    // The pointer on the collapse row or its tooltip: that tooltip is shown, over a ringed row's
    // label too when the pointer moved after the last key.
    let on_fold = ui.hot(NAV_COLLAPSE) || ui.hot(FOLD_TIP);
    let fold_first = on_fold && v.pointer_newer;
    // The ring on the collapse control, put there after the pointer last moved: its tooltip is
    // shown over the card of the row the pointer rests on (unless Esc dismissed it).
    let fold_ringed =
        ui.ringed(NAV_COLLAPSE) && !v.pointer_newer && v.rail_tip_hidden != Some(NAV_COLLAPSE);
    if let Some(d) = v.rail_tip_hidden
        && !(ui.hot(d) || ui.ringed(d) || on_card || ui.hot(FOLD_TIP))
    {
        v.rail_tip_hidden = None;
    }
    let open = |n: Id| v.rail_tip_hidden != Some(n);
    let navs = || NAV.iter().map(|(_, name)| id(name));
    let pointed = navs()
        .find(|n| ui.hot(*n) && !ui.down(*n) && open(*n))
        .or(v.rail_tip_shown.filter(|n| on_card && open(*n)))
        .filter(|_| lk.rail_icons && !fold_ringed);
    let pick = pointed.or_else(|| {
        navs()
            .find(|n| ui.ringed(*n) && open(*n) && !fold_first)
            .filter(|_| lk.rail_icons)
    });
    v.rail_tip_shown = None;
    for (k, (dest, name)) in NAV.iter().enumerate() {
        let nid = id(name);
        let shown = pick == Some(nid);
        // Each card fades in and out by itself, so one can leave as the next arrives.
        let t = ui.cx.anim().toggle((nid, "tip"), shown, fluent::FADE);
        if t <= 0.01 {
            continue;
        }
        // The rail's tip of the row (only while collapsed): its shortcut and where it stands.
        let (Some(tip), Some(row)) = (rail.tip(at, &look, k as u32), rows.get(k)) else {
            continue;
        };
        let card = Card::of(tip, *dest, page_status(m, *dest));
        // What the card covers, for its fade: right of the row, the card's widest and tallest.
        let under =
            ui.p.snapshot(Rect::new(row.right(), within.y, 480.0, within.h));
        let drawn = card.draw(ui.p, &pal, within);
        if t < 1.0 {
            ui.p.fade(&under, t);
        }
        if shown {
            let said = card.said();
            hold_tip(ui, NAV_TIP, drawn, *row, &said, pointed.is_some());
            v.rail_tip_shown = Some(nid);
        }
    }
    // The collapse control's tooltip (what a press does), on hover and on keyboard focus; held
    // and dismissed as the cards are.
    let fold = rail.index_of(mdshared_ui::rail::COLLAPSE);
    if let Some(row) = fold.and_then(|k| rows.get(k)) {
        let by_pointer = on_fold && !ui.down(NAV_COLLAPSE);
        let shown = (by_pointer || ui.ringed(NAV_COLLAPSE))
            && v.rail_tip_shown.is_none()
            && !ui.down(NAV_COLLAPSE)
            && v.rail_tip_hidden != Some(NAV_COLLAPSE);
        let t = ui
            .cx
            .anim()
            .toggle((NAV_COLLAPSE, "tip"), shown, fluent::FADE);
        if t > 0.01 {
            let words = crate::rail::fold_words(lk.rail_icons);
            let tip = crate::rail::fold_tip(ui.p, &pal, words, *row, within, t);
            if shown {
                hold_tip(ui, FOLD_TIP, tip, *row, words, by_pointer);
                v.rail_tip_shown = Some(NAV_COLLAPSE);
            }
        }
    }
}

/// Declares a sidebar tip `tid` shown at `card` beside its `row`: the card itself, which a reader
/// finds and the pointer may rest on; and, while the pointer shows it (`by_pointer`), the gap
/// between row and card too, so the pointer crossing to the card keeps it. The tree takes a
/// control's first declaration and the pointer its last (`PurgeApp::build_tree`, `hit`), so the
/// tip's bounds in the tree stay the card's. Shown by the keyboard alone, it holds nothing
/// beside the card.
fn hold_tip(ui: &mut Ui, tid: Id, card: Rect, row: Rect, said: &str, by_pointer: bool) {
    ui.reg(tid, card, Role::Text, said, false);
    if by_pointer {
        ui.reg(tid, tip_gap(card, row), Role::Text, said, false);
    }
}

/// The card and the gap between it and its `row`, on whichever side the card was placed: a tip
/// asked for below flips above, and one asked for beside flips to the left, when there is no
/// room (`Bubble::tip_beside`).
fn tip_gap(card: Rect, row: Rect) -> Rect {
    let (x0, y0, x1, y1) = if card.x >= row.right() {
        // Right of the row.
        (
            row.right(),
            card.y.min(row.y),
            card.right(),
            card.bottom().max(row.bottom()),
        )
    } else if card.right() <= row.x {
        // Left of it.
        (
            card.x,
            card.y.min(row.y),
            row.x,
            card.bottom().max(row.bottom()),
        )
    } else if card.bottom() <= row.y {
        // Above it.
        (card.x, card.y, card.right(), row.y)
    } else {
        // Below it.
        (card.x, row.bottom(), card.right(), card.bottom())
    };
    Rect::new(x0, y0, x1 - x0, y1 - y0)
}

/// Review round 3: the pointer crossing from the row to its card stays on the tip on every side
/// the card can be placed, the flipped ones too.
#[test]
fn a_tip_holds_the_gap_to_its_row_on_every_side() {
    let row = Rect::new(100.0, 100.0, 40.0, 40.0);
    for (card, between) in [
        (Rect::new(150.0, 105.0, 80.0, 28.0), (145.0, 120.0)),
        (Rect::new(10.0, 105.0, 80.0, 28.0), (95.0, 120.0)),
        (Rect::new(90.0, 150.0, 80.0, 28.0), (120.0, 145.0)),
        (Rect::new(90.0, 62.0, 80.0, 28.0), (120.0, 95.0)),
    ] {
        let gap = tip_gap(card, row);
        assert!(gap.w > 0.0 && gap.h > 0.0, "{card:?}: {gap:?}");
        assert!(gap.contains(between.0, between.1), "{card:?}: {gap:?}");
        assert!(
            gap.contains(card.x + 1.0, card.y + 1.0),
            "{card:?}: {gap:?}"
        );
        assert!(
            !gap.contains(row.x + 1.0, row.y + 1.0),
            "not the row itself"
        );
    }
}

/// The page's tooltip (an accent swatch's name in Settings → Appearance, a Programs control's
/// label), as the page chose it (`View::page_tip`): over the page, held under the pointer and
/// dismissed by Esc as the sidebar's tips are.
pub const PAGE_TIP: Id = Id("PageTip", 0);

/// A control's tooltip (the mockup's `title`): its words on hover, and on keyboard focus too
/// for an icon-only control (DESIGN_1_0 "Component contracts").
pub struct Tip {
    pub id: Id,
    pub at: Rect,
    pub text: String,
    pub on_focus: bool,
}

/// Chooses the page's tooltip from `tips`, drawn this frame: the control under the pointer's,
/// or the one whose tip the pointer rests on, else the ringed control's when it shows one on
/// focus (WCAG 1.4.13, as `settings::swatches` chooses a swatch's). Leaves `View::page_tip`
/// alone when none of them has the pointer or the ring.
pub fn choose_tip(ui: &Ui, v: &mut View, tips: &[Tip]) {
    let on_tip = ui.hot(PAGE_TIP);
    if let Some(d) = v.page_tip_hidden
        && tips.iter().any(|t| t.id == d)
        && !(ui.hot(d) || ui.ringed(d) || on_tip)
    {
        v.page_tip_hidden = None;
    }
    let open = |n: Id| v.page_tip_hidden != Some(n);
    let pointed = tips
        .iter()
        .find(|t| ui.hot(t.id) && !ui.down(t.id) && open(t.id))
        .or_else(|| {
            tips.iter()
                .find(|t| on_tip && v.page_tip_shown == Some(t.id) && open(t.id))
        });
    let ringed = tips
        .iter()
        .find(|t| t.on_focus && ui.ringed(t.id) && open(t.id));
    if let Some(t) = pointed {
        v.page_tip = Some((t.id, t.at, t.text.clone(), true));
    } else if let Some(t) = ringed {
        v.page_tip = Some((t.id, t.at, t.text.clone(), false));
    }
}

/// The keyboard went to a control a scrolled area cut off: brings it into view (DESIGN_1_0
/// "Input and access": reveal offscreen items before focusing them). `first` is the first
/// control the area declared this frame, at its full rectangle (clip the rectangles after), `view`
/// the area, `off` its offset this frame, `content` its height. As the confirmation's body does.
pub fn reveal_ringed(
    ui: &mut Ui,
    first: usize,
    view: Rect,
    off: f32,
    scroll: &mut mdshared_ui::scroll::SmoothScroll,
    content: f32,
) {
    let ringed = ui.ctls[first..]
        .iter()
        .find(|c| c.focusable && ui.ringed(c.id))
        .map(|c| c.rect);
    if let Some(rr) = ringed
        && (rr.y < view.y || rr.bottom() > view.bottom())
    {
        let top = rr.y - view.y + off;
        let to = if rr.y < view.y {
            top - 8.0
        } else {
            top + rr.h + 8.0 - view.h
        };
        if scroll.scroll_to(to, content, view.h) {
            ui.cx.request_redraw_all();
        }
    }
}

fn keep_error(ui: &mut Ui, x: f32, y: f32, w: f32, error: &str) -> f32 {
    let ink = if ui.hc {
        ui.pal.text
    } else {
        crate::ui::bad_ink(&ui.pal)
    };
    let height = ui.p.paragraph(Face::Ui, 12.0, x, y, w, error, ink);
    ui.reg(
        id("KeepRuleError"),
        Rect::new(x, y, w, height),
        Role::Live,
        error,
        false,
    );
    height + 8.0
}

/// Text that takes the pointer for its tooltip alone (it does nothing when pressed).
pub fn shows_tip(id: Id) -> bool {
    id == programs::STAT_RECLAIMABLE
}

fn page_tip(ui: &mut Ui, v: &mut View) {
    v.page_tip_shown = None;
    let Some((sid, anchor, text, by_pointer)) = v.page_tip.take() else {
        return;
    };
    let window = Rect::new(0.0, 0.0, ui.size.0, ui.size.1);
    let t = Bubble::tip_beside(ui.p, &text, anchor, window, 240.0, Side::Below, 8.0);
    t.draw_presence(ui.p, &ui.pal, 1.0);
    hold_tip(ui, PAGE_TIP, t.rect(), anchor, &text, by_pointer);
    v.page_tip_shown = Some(sid);
}

/// The collapse control's tooltip: held under the pointer like [`NAV_TIP`].
pub const FOLD_TIP: Id = Id("NavCollapseTip", 0);

/// The tooltips that take the pointer (they hold themselves under it and cover the page), though
/// they are text.
pub fn holds_pointer(id: Id) -> bool {
    id == NAV_TIP || id == FOLD_TIP || id == PAGE_TIP
}

fn chrome(ui: &mut Ui, m: &Model, v: &mut View) {
    let w = ui.size.0;
    let pal = ui.pal;
    let lk = ui.look;
    // The title row, flat in every theme; the sidebar under it, the title colour or Bold's wash
    // of the accent. The content card covers the rest (`card`), or the page switch's blend does.
    let title = Rect::new(0.0, 0.0, w, lk.title_h);
    ui.p.fill(title, pal.title);
    let area = rail_area(ui);
    let bg = if lk.wash && !ui.hc {
        // Over a backdrop (Mica) the wash is a tint of the glass instead: what differs from the
        // flat colour stays over the desktop (`frost`), so the accent is laid on a little
        // stronger and never fades out wholly. The glass's clamp counts these tints as grounds
        // (`glass::RAIL_TINT`).
        let (top, bottom) = if ui.cx.frosted() {
            crate::glass::RAIL_TINT
        } else {
            crate::look::WASH
        };
        Background::Wash {
            top: mix(pal.title, pal.accent, top),
            bottom: mix(pal.title, pal.accent, bottom),
        }
    } else {
        Background::Flat(pal.title)
    };
    // While the window is frosted the sidebar's background is laid here, so the frost mark comes
    // before the rows; otherwise the rail draws it with the rows (`rail::with_background`).
    let frosted = ui.cx.frosted();
    if frosted {
        crate::rail::draw_background(ui.p, area, bg);
    }
    v.shell.rail = Some(bg);
    ui.cx.frost(ui.p, title);
    ui.cx.frost(ui.p, area);

    // The brand: the mark in the accent and the name.
    let cy = lk.title_h / 2.0;
    ui.p.icon(glyph::DELETE, 16.0, 22.0, cy, pal.accent);
    let name_w =
        ui.p.text(Face::Semibold, 13.0, 40.0, cy, "Purge", pal.text, 80.0);

    let captions = w - 3.0 * WIN_BTN_W;
    let title_search = &mut v.title_search;
    title_search.area = crate::search_bar::rect(
        w,
        lk.title_h,
        40.0 + name_w + 16.0,
        captions - 12.0,
        title_search.widget.field().height(),
    );
    if let Some(r) = title_search.area {
        v.shell.field_open = title_search.widget.is_open();
        crate::search_bar::draw_field(ui, title_search, r, v.blink);
    }

    for (i, (b, name, label)) in CAPTIONS.into_iter().enumerate() {
        let x = w - WIN_BTN_W * (3 - i) as f32;
        // The full title row high, the glyph at its middle (mockup `.caption span`: 46 wide,
        // `height:100%`).
        let r = Rect::new(x, 0.0, WIN_BTN_W, lk.title_h);
        let bid = id(name);
        ui.reg(bid, r, Role::Button, label, false);
        let maximized = ui.cx.maximized();
        draw_win_button(ui.p, &pal, b, r, maximized, ui.hot(bid), ui.down(bid));
        if b == WinButton::Max {
            // Snap layouts over the maximize button, less the resize band at the top.
            let mut snap = r;
            if !maximized {
                snap.y += mdshared_ui::window::EDGE;
                snap.h -= mdshared_ui::window::EDGE;
            }
            ui.cx
                .set_maximize_button((!m.flow.dialog_open()).then_some(snap));
        }
    }

    // The sidebar: the toolkit's rail (TK-2) lays the rows out; each place is a tab and the
    // collapse row an expander among the window's controls, so the pointer, the Tab order and
    // the labels of a collapsed rail treat them as every other control; the rows are drawn in
    // the approved look over the rail's state (`crate::rail`). The tree takes the rail's own
    // tab list (`PurgeApp::build_tree`).
    let (at, look) = rail_layout(ui);
    v.rail_rows = at;
    let rows = v.rail.layout(at, &look);
    for (k, row) in rows.iter().enumerate() {
        let Some(nid) = v.rail.id_at(k).and_then(crate::rail::ctl_of) else {
            continue;
        };
        match v.rail.items().get(k) {
            Some(item) => {
                let on = v.rail.selected() == Some(item.id());
                let name = match item.badge_of() {
                    Some(b) => format!("{}, {}", item.label(), b.count),
                    None => item.label().to_string(),
                };
                ui.reg(nid, *row, Role::Tab(on), &name, true);
            }
            None => ui.reg(
                nid,
                *row,
                Role::Expander(!v.rail.collapsed()),
                crate::rail::COLLAPSE_NAME,
                true,
            ),
        }
    }
    // The window's view of each row (hot, held, ringed) goes to the rail, which draws the rows.
    let look = crate::rail::with_background(look, bg, frosted);
    let rail = &mut v.rail;
    let (mut hot, mut held, mut ring) = (None, None, None);
    for (k, row) in rows.iter().enumerate() {
        let (Some(rid), Some(nid)) = (rail.id_at(k), rail.id_at(k).and_then(crate::rail::ctl_of))
        else {
            continue;
        };
        if ui.ringed(nid) {
            ring = Some(rid);
        }
        if ui.hot(nid) {
            hot = Some(*row);
            if ui.down(nid) {
                held = Some(*row);
            }
        }
    }
    match hot {
        Some(r) => rail.hover(at, &look, r.cx(), r.cy()),
        None => rail.leave(),
    };
    match held {
        Some(r) => rail.press(at, &look, r.cx(), r.cy()),
        None => rail.cancel(),
    };
    rail.focus(ring);
    // Over the glass the rail draws rows only and would lift its muted ink against the title
    // colour; it is given the ink that reads on the tint Purge laid (`glass::rail_muted`).
    let rail_pal = if frosted && matches!(bg, Background::Wash { .. }) {
        mdshared_ui::theme::Palette {
            muted: crate::glass::rail_muted(&pal),
            ..pal
        }
    } else {
        pal
    };
    rail.draw(ui.p, &rail_pal, area, &look);
    // Nothing of this stays: the keys and the tips read the window's own state.
    rail.focus(None);
    rail.leave();
    rail.cancel();
}

/// A dialog's card rising into place over the backdrop: what `anim::pop` does, here by hand
/// because the drawing needs the whole `Ui`. [`close_dialog`] ends it.
pub(super) struct Opened {
    pub(super) card: Rect,
    pub(super) footer: Rect,
    under: mdshared_ui::anim::Snapshot,
    origin: (i32, i32),
    t: f32,
}

pub(super) fn open_dialog(ui: &mut Ui, key: &'static str, cw: f32, ch: f32) -> Opened {
    let (w, h) = ui.size;
    let pal = ui.pal;
    let card = dialog_card(cw + DIALOG_PAD * 2.0, ch, w, h);
    let t = ui
        .cx
        .anim()
        .value_from(key, 0.0_f32, 1.0, fluent::ENTER_LARGE);
    draw_backdrop_presence(ui.p, &pal, w, h, t);
    let bounds = dialog_bounds(card);
    let dy = DIALOG_RISE * (1.0 - t);
    let covered = Rect::new(bounds.x, bounds.y, bounds.w, bounds.h + dy);
    let under = ui.p.snapshot(crate::ui::grow(covered, 1.0));
    let origin = ui.p.offset(0.0, dy);
    ui.modal = true;
    let footer = draw_dialog_card(ui.p, &pal, card);
    Opened {
        card,
        footer,
        under,
        origin,
        t,
    }
}

/// Converts a drawn rectangle to logical client coordinates, including the entrance offset.
fn client_rect(p: &mdshared_ui::gfx::Painter, mut rect: Rect) -> Rect {
    let (x, y) = p.origin();
    rect.x += x as f32 / p.scale;
    rect.y += y as f32 / p.scale;
    rect
}

pub(super) fn close_dialog(ui: &mut Ui, o: Opened) {
    ui.modal = false;
    ui.p.restore_offset(o.origin);
    if o.t < 1.0 {
        ui.p.fade(&o.under, o.t);
    }
}

/// How long the confirmation's Uninstall stays disabled after the dialog appears, so a click
/// meant for what was under it never lands on it.
pub const ARM_DELAY: std::time::Duration = std::time::Duration::from_millis(400);

/// The gap under each wrapped step of the confirmation.
const STEP_GAP: f32 = 4.0;
/// The command box's padding above and below its wrapped text.
const COMMAND_PAD: f32 = 8.0;

/// The heights of the confirmation's wrapped parts, `cw` wide: each step, the command, the
/// quiet line.
struct ConfirmSizes {
    steps: Vec<f32>,
    command: f32,
    quiet_line: f32,
}

fn confirm_sizes(ui: &mut Ui, c: &crate::flow::Confirm, cw: f32) -> ConfirmSizes {
    let d = &c.dialog;
    ConfirmSizes {
        steps: d
            .steps
            .iter()
            .map(|s| ui.p.paragraph_height(Face::Ui, 13.0, cw - 8.0, s).max(17.0))
            .collect(),
        command: ui
            .p
            .paragraph_height_wrapped(Face::Mono, 12.0, cw - 20.0, c.command(), Wrap::Anywhere)
            .max(16.0),
        quiet_line: ui.p.paragraph_height(Face::Ui, 12.0, cw, &d.quiet_line),
    }
}

/// The height the confirmation needs for all it shows, the command and the steps in full.
fn confirm_height(ui: &mut Ui, c: &crate::flow::Confirm, cw: f32) -> f32 {
    let d = &c.dialog;
    let z = confirm_sizes(ui, c, cw);
    let mut h = DIALOG_PAD + 40.0 + 24.0;
    h += z.steps.iter().map(|s| s + STEP_GAP).sum::<f32>();
    h += 10.0 + 20.0 + z.command + 2.0 * COMMAND_PAD + 8.0 + 24.0;
    if let Some(running) = &d.still_running {
        let bar = InfoBar::new(Severity::Warning, "", running)
            .info_fill(InfoFill::Fixed)
            .closable(false);
        h += bar.height(ui.p, cw) + 16.0;
    }
    h += 28.0 + z.quiet_line + 14.0;
    let last = purge_ui_model::pipeline::strings::confirm::CONFIRM_LEFTOVERS;
    h += 22.0 + DROPDOWN_H + 14.0 + ui.p.paragraph_height(Face::Ui, 12.0, cw, last) + 12.0;
    h + DIALOG_FOOTER
}

/// The confirmation before an uninstall (the model's [`ConfirmDialog`]): what will happen, the
/// exact command for the quiet switch's position, the restore point and the three buttons.
/// Nothing reaches the pipeline except through its "Uninstall", which waits [`ARM_DELAY`] after
/// the dialog appears.
///
/// The steps and the command are wrapped and shown in full (the WinUI dialog wrapped its
/// command and scrolled); when it all is taller than the window, the part above the buttons
/// scrolls, by the wheel and to the control the keyboard is on.
///
/// [`ConfirmDialog`]: purge_ui_model::pipeline::page::ConfirmDialog
fn confirm(ui: &mut Ui, m: &Model, v: &mut View) {
    let Some(c) = &m.flow.confirm else { return };
    let d = &c.dialog;
    let pal = ui.pal;
    let cw = 540.0;
    let full = confirm_height(ui, c, cw);
    let z = confirm_sizes(ui, c, cw);
    let ch = full.min(ui.size.1 - 24.0);
    let now = ui.cx.now();
    let opened = c.opened.drawn(now);
    let armed = c.opened.armed(now);
    if !armed {
        ui.cx.anim().wake_at(opened + ARM_DELAY);
    }
    let o = open_dialog(ui, "confirm", cw, ch);
    let r = o.card;
    let x = r.x + DIALOG_PAD;

    // The part above the buttons, scrolled when it does not fit.
    let body = Rect::new(r.x, r.y, r.w, (o.footer.y - r.y).max(0.0));
    let content = full - DIALOG_FOOTER;
    v.confirm_area = body;
    v.confirm_content = content;
    let off = v
        .confirm_scroll
        .offset(ui.cx.anim(), "confirm-scroll", content, body.h);
    let clip = ui.clip(body);
    let first = ui.ctls.len();
    let mut y = r.y + DIALOG_PAD - off;

    let drawn = ui.p.elide(Face::Semibold, 20.0, &d.title, cw);
    ui.text(
        id("DialogTitle"),
        Face::Semibold,
        20.0,
        x,
        y + 10.0,
        &drawn,
        pal.text,
        cw,
    );
    ui.say_whole(&d.title);
    y += 40.0;
    ui.p.text(
        Face::Semibold,
        13.0,
        x,
        y + 8.0,
        "Purge will:",
        pal.text,
        cw,
    );
    y += 24.0;
    for (k, (step, sh)) in d.steps.iter().zip(&z.steps).enumerate() {
        // Each step is read by its text: step 2 says the route (the rig reads it).
        ui.p.paragraph(Face::Ui, 13.0, x + 8.0, y + 1.0, cw - 8.0, step, pal.text);
        ui.reg(
            Id("ConfirmStep", k as u32 + 1),
            Rect::new(x + 8.0, y, cw - 8.0, *sh),
            Role::Text,
            step,
            false,
        );
        y += sh + STEP_GAP;
    }
    y += 10.0;
    ui.p.text(Face::Ui, 12.0, x, y + 7.0, "Command", pal.muted, cw);
    y += 20.0;
    // The command in full, broken anywhere (a path has no spaces to break at): what runs is
    // never cut short. Its name is the whole command.
    let command = c.command();
    let box_r = Rect::new(x, y, cw, z.command + 2.0 * COMMAND_PAD);
    ui.p.frame(box_r, 5.0, pal.page, pal.line);
    ui.p.paragraph_wrapped(
        Face::Mono,
        12.0,
        x + 10.0,
        y + COMMAND_PAD,
        cw - 20.0,
        command,
        pal.text,
        Wrap::Anywhere,
    );
    ui.reg(id("CommandText"), box_r, Role::Text, command, false);
    y += box_r.h + 8.0;
    let signer = ui.p.elide(Face::Ui, 12.0, &d.signer, cw);
    ui.text(
        id("SignerText"),
        Face::Ui,
        12.0,
        x,
        y + 7.0,
        &signer,
        pal.muted,
        cw,
    );
    ui.say_whole(&d.signer);
    y += 24.0;
    if let Some(running) = &d.still_running {
        let bar = InfoBar::new(Severity::Warning, "", running)
            .info_fill(InfoFill::Fixed)
            .closable(false);
        let bh = bar.height(ui.p, cw);
        let br = Rect::new(x, y, cw, bh);
        let look = Look {
            high_contrast: ui.hc,
            ..Look::default()
        };
        draw_infobar_with(ui.p, &pal, br, &bar, look);
        ui.reg(id("RunningText"), br, Role::Text, running, false);
        y += bh + 16.0;
    }
    ui.p.text(
        Face::Ui,
        13.0,
        x,
        y + 10.0,
        d.quiet_label,
        pal.text,
        cw - TOGGLE_W - 12.0,
    );
    ui.switch_enabled(
        id("QuietSwitch"),
        x + cw - TOGGLE_W,
        y + 10.0,
        c.quiet_on,
        d.quiet_enabled,
        d.quiet_label,
    );
    y += 28.0;
    let qh =
        ui.p.paragraph(Face::Ui, 12.0, x, y, cw, &d.quiet_line, pal.muted);
    ui.reg(
        id("QuietLineText"),
        Rect::new(x, y, cw, qh),
        Role::Text,
        &d.quiet_line,
        false,
    );
    y += qh + 14.0;
    ui.p.text(
        Face::Ui,
        13.0,
        x,
        y + 8.0,
        "Restore point for the cleanup step",
        pal.text,
        cw,
    );
    y += 22.0;
    let field = Rect::new(x, y, 280.0, DROPDOWN_H);
    ui.dropdown(
        DD_RESTORE,
        field,
        &v.dds.restore,
        "Restore point for the cleanup step",
    );
    y += DROPDOWN_H + 14.0;
    let last = purge_ui_model::pipeline::strings::confirm::CONFIRM_LEFTOVERS;
    let bottom = ui.para(Face::Ui, 12.0, x, y, cw, last, pal.muted);
    ui.reg(
        id("ConfirmLeftoversText"),
        Rect::new(x, y, cw, bottom - y),
        Role::Text,
        last,
        false,
    );
    ui.p.restore(clip);

    ui.scroll_targets(
        first,
        crate::ui::ScrollTarget {
            pane: crate::bars::Pane::Confirm,
            view: body,
            offset: off,
            content,
        },
    );
    ui.scrollbar(
        crate::bars::Pane::Confirm,
        "confirm-bar",
        Rect::new(body.right() - 6.0, body.y + 4.0, 3.0, body.h - 8.0),
        content,
        body.h,
        off,
        false,
    );

    // Ids of their own, not the WinUI template parts: the rig presses these by id and name, so
    // a "Not now" or "Uninstall" elsewhere in the window can never be taken for them.
    let mut list = vec![(
        id("ConfirmNotNowButton"),
        "Not now",
        Style::Standard,
        None,
        true,
    )];
    if d.check_again {
        list.push((
            id("ConfirmCheckAgainButton"),
            "Check again",
            Style::Standard,
            None,
            true,
        ));
    }
    list.push((
        id("ConfirmUninstallButton"),
        "Uninstall",
        Style::Accent,
        None,
        armed && d.can_uninstall(c.quiet_on),
    ));
    let by = o.footer.y + (DIALOG_FOOTER - BUTTON_H) / 2.0;
    ui.buttons_right(o.footer.right() - DIALOG_PAD, by, &list);
    close_dialog(ui, o);
}

/// The button the confirmation's control `name` stands for.
pub fn confirm_button(name: &str) -> Option<ConfirmButton> {
    match name {
        "ConfirmUninstallButton" => Some(ConfirmButton::Uninstall),
        "ConfirmCheckAgainButton" => Some(ConfirmButton::CheckAgain),
        "ConfirmNotNowButton" => Some(ConfirmButton::NotNow),
        _ => None,
    }
}

pub const ELEVATION_TITLE: &str = "This needs administrator permission";
const ELEVATION_TEXT: &str = "For this, Purge starts a helper called purge-broker.exe with administrator permission. Windows asks you first, and may show the publisher as unknown until Purge is signed.";
const ELEVATION_CHANGES: &str = "Any program can show a prompt like that, so the Windows prompt is not your approval. Before anything is moved or removed, Purge shows its own review and waits for you.";
const ELEVATION_READS: &str = "The helper only reads Purge's records of earlier cleanups; nothing is moved or removed. Anything that would change your PC later is asked for in Purge's own review first.";

/// The explanation before the first Windows prompt of this run (`ElevationPrompts.cs`): every
/// page that starts the broker comes through it, so its words name no page.
fn elevation(ui: &mut Ui, read_only: bool) {
    let pal = ui.pal;
    let cw = 440.0;
    let second = if read_only {
        ELEVATION_READS
    } else {
        ELEVATION_CHANGES
    };
    let h1 = ui.p.paragraph_height(Face::Ui, 14.0, cw, ELEVATION_TEXT);
    let h2 = ui.p.paragraph_height(Face::Ui, 14.0, cw, second);
    let ch = DIALOG_PAD + 44.0 + h1 + 14.0 + h2 + DIALOG_PAD + DIALOG_FOOTER;
    let o = open_dialog(ui, "elevation", cw, ch);
    let x = o.card.x + DIALOG_PAD;
    let mut y = o.card.y + DIALOG_PAD;
    ui.text(
        id("DialogTitle"),
        Face::Semibold,
        20.0,
        x,
        y + 10.0,
        ELEVATION_TITLE,
        pal.text,
        cw,
    );
    y += 44.0;
    let a =
        ui.p.paragraph(Face::Ui, 14.0, x, y, cw, ELEVATION_TEXT, pal.text);
    ui.reg(
        id("DialogText"),
        Rect::new(x, y, cw, a),
        Role::Text,
        ELEVATION_TEXT,
        false,
    );
    y += a + 14.0;
    let b = ui.p.paragraph(Face::Ui, 14.0, x, y, cw, second, pal.text);
    ui.reg(
        id("DialogDetailText"),
        Rect::new(x, y, cw, b),
        Role::Text,
        second,
        false,
    );
    // The WinUI ContentDialog's template parts: the rig presses these by id.
    let list = [
        (
            id("DialogCloseButton"),
            "Not now",
            Style::Standard,
            None,
            true,
        ),
        (
            id("DialogPrimaryButton"),
            "Continue",
            Style::Accent,
            None,
            true,
        ),
    ];
    let by = o.footer.y + (DIALOG_FOOTER - BUTTON_H) / 2.0;
    ui.buttons_right(o.footer.right() - DIALOG_PAD, by, &list);
    close_dialog(ui, o);
}

/// A question of the Uninstall page (step 4; mockup rev 4's `confirm` dialogs): a title, a line,
/// Cancel (where the keyboard starts; Escape) and the primary that acts.
fn ask(ui: &mut Ui, a: &crate::view::Ask) {
    let pal = ui.pal;
    let (title, body, cancel, ok) = a.words();
    let cw = 440.0;
    let th =
        ui.p.paragraph_height(Face::Semibold, 20.0, cw, &title)
            .max(24.0);
    let wrap = if matches!(a, crate::view::Ask::KeepItem(..)) {
        Wrap::Anywhere
    } else {
        Wrap::Words
    };
    let bh =
        ui.p.paragraph_height_wrapped(Face::Ui, 14.0, cw, &body, wrap);
    let ch = DIALOG_PAD + th + 14.0 + bh + DIALOG_PAD + DIALOG_FOOTER;
    let o = open_dialog(ui, "uninstall-ask", cw, ch);
    let x = o.card.x + DIALOG_PAD;
    let mut y = o.card.y + DIALOG_PAD;
    ui.p.paragraph(Face::Semibold, 20.0, x, y, cw, &title, pal.text);
    ui.reg(
        id("DialogTitle"),
        Rect::new(x, y, cw, th),
        Role::Text,
        &title,
        false,
    );
    y += th + 14.0;
    let h =
        ui.p.paragraph_wrapped(Face::Ui, 14.0, x, y, cw, &body, pal.text, wrap);
    ui.reg(
        id("DialogText"),
        Rect::new(x, y, cw, h),
        Role::Text,
        &body,
        false,
    );
    let list = [
        (id("AskCancelButton"), cancel, Style::Standard, None, true),
        (id("AskOkButton"), ok, Style::Accent, None, true),
    ];
    let by = o.footer.y + (DIALOG_FOOTER - BUTTON_H) / 2.0;
    ui.buttons_right(o.footer.right() - DIALOG_PAD, by, &list);
    close_dialog(ui, o);
}

/// The takeover question's title: "End the leftovers review of Firefox?".
pub fn takeover_title(t: &crate::flow::Takeover) -> String {
    format!("End {}?", t.what)
}

/// The question before a launch ends work another page still holds in the one broker session
/// ([`crate::flow::Takeover`]). "Not now" is where the keyboard starts. "End it" sits where the
/// explanation's "Continue" was, so it waits [`ARM_DELAY`] after the question appears, as the
/// confirmation's Uninstall does: a double-click meant for the dialog before ends nothing.
fn takeover(ui: &mut Ui, t: &crate::flow::Takeover) {
    let pal = ui.pal;
    let now = ui.cx.now();
    let opened = t.opened.drawn(now);
    let armed = t.opened.armed(now);
    if !armed {
        ui.cx.anim().wake_at(opened + ARM_DELAY);
    }
    let cw = 440.0;
    let title = takeover_title(t);
    let first = format!(
        "Purge's administrator part works for one page at a time. The {} page needs it now, but the {} page still holds {}.",
        t.asking.page_name(),
        t.holder.page_name(),
        t.what
    );
    let second = "If you end it, that work has to be started again, and Windows may ask for permission again. Ending it moves or removes nothing.";
    let h1 = ui.p.paragraph_height(Face::Ui, 14.0, cw, &first);
    let h2 = ui.p.paragraph_height(Face::Ui, 14.0, cw, second);
    let th =
        ui.p.paragraph_height(Face::Semibold, 20.0, cw, &title)
            .max(24.0);
    let ch = DIALOG_PAD + th + 20.0 + h1 + 14.0 + h2 + DIALOG_PAD + DIALOG_FOOTER;
    let o = open_dialog(ui, "takeover", cw, ch);
    let x = o.card.x + DIALOG_PAD;
    let mut y = o.card.y + DIALOG_PAD;
    ui.p.paragraph(Face::Semibold, 20.0, x, y, cw, &title, pal.text);
    ui.reg(
        id("DialogTitle"),
        Rect::new(x, y, cw, th),
        Role::Text,
        &title,
        false,
    );
    y += th + 20.0;
    let a = ui.p.paragraph(Face::Ui, 14.0, x, y, cw, &first, pal.text);
    ui.reg(
        id("DialogText"),
        Rect::new(x, y, cw, a),
        Role::Text,
        &first,
        false,
    );
    y += a + 14.0;
    let b = ui.p.paragraph(Face::Ui, 14.0, x, y, cw, second, pal.text);
    ui.reg(
        id("DialogDetailText"),
        Rect::new(x, y, cw, b),
        Role::Text,
        second,
        false,
    );
    let list = [
        (
            id("TakeoverNotNowButton"),
            "Not now",
            Style::Standard,
            None,
            true,
        ),
        (
            id("TakeoverEndButton"),
            "End it",
            Style::Accent,
            None,
            armed,
        ),
    ];
    let by = o.footer.y + (DIALOG_FOOTER - BUTTON_H) / 2.0;
    ui.buttons_right(o.footer.right() - DIALOG_PAD, by, &list);
    close_dialog(ui, o);
}
