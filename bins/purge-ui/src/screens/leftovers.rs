//! The leftovers review, the Uninstall page's last step (DESIGN_1_0 steps 5 to 9; mockup rev 4
//! `review`, "Close lockers", "Security prompt" and the receipt), drawn from `purge-ui-model`'s
//! [`LeftoversModel`]: the header with the program's tile, "Ready to move" with the whole scan by
//! evidence band (TK-21), the groups with their boxes and cell meters, the evidence of the
//! selected item, the footer that wraps, the holder choice, the wait for the Purge security prompt,
//! and the receipt. The model decides what is ticked and what may be moved; this file only shows
//! it.

use crate::bars::Pane;
use mdshared_ui::controls::display::{
    STATUS_BADGE_H, StatusBadge, StatusTone, draw_status_badge, status_badge_width,
};
use mdshared_ui::gfx::{Face, Rect, Wrap};
use mdshared_ui::glyph;
use mdshared_ui::infobar::{InfoBar, InfoFill, Severity};
use mdshared_ui::pane::draw_row_fill;
use purge_rpc::methods::ItemKind;
use purge_ui_model::info_bar::Severity as ModelSeverity;
use purge_ui_model::leftovers::{
    BandPart, LeftoversModel, LeftoversPhase, LeftoversRow, Look, ScanBands, text,
};
use purge_ui_model::pipeline::page::UninstallPageView;

use crate::model::Model;
use crate::ui::{BUTTON_H, Id, Key, Role, Style, Tone, Ui, id, ok_ink, within};
use crate::view::View;
use mdshared_ui::controls::stackbar;

/// A row (mockup `.lrow` min 46) and a group header (`.ghead` 34).
const ROW_H: f32 = 46.0;
const HEAD_H: f32 = 34.0;
/// The line under a group that hides weak matches.
const WEAK_H: f32 = 32.0;
/// The columns of a header and a row (`.ghead` 22 | 22 | 1fr | 90 | 76; `.lrow` 22 | 22 | 20 |
/// 1fr | auto | 76), with the 8 DIP inset and 4 DIP gaps.
const COL: f32 = 22.0;
const KIND_W: f32 = 20.0;
const METER_W: f32 = 90.0;
const SIZE_W: f32 = 76.0;
const CELL_GAP: f32 = 4.0;
/// The evidence pane (330; 290 when the page body is 900 or less).
const PANE_W: f32 = 330.0;
const PANE_NARROW: f32 = 290.0;
/// The review grid's gap.
const GRID_GAP: f32 = 10.0;
/// The footer's padding (mockup `.footer` 9 / 32) and the height of one of its lines.
const FOOT_PAD: f32 = 9.0;
const FOOT_LINE: f32 = 36.0;
/// The receipt's width (DESIGN_1_0: up to 640; mockup `.center` 620).
const CENTRE_W: f32 = 620.0;

fn look_tone(l: Look) -> Tone {
    match l {
        Look::Safe => Tone::Good,
        Look::Likely => Tone::Caution,
        Look::Weak => Tone::Neutral,
        Look::Protected => Tone::Outline,
    }
}

fn look_glyph(l: Look) -> &'static str {
    match l {
        Look::Safe => glyph::CHECK,
        Look::Likely => glyph::DIAMOND,
        Look::Weak => glyph::SEARCH,
        Look::Protected => glyph::LOCK,
    }
}

fn severity(s: ModelSeverity) -> Severity {
    match s {
        ModelSeverity::Informational => Severity::Info,
        ModelSeverity::Success => Severity::Success,
        ModelSeverity::Warning => Severity::Warning,
        ModelSeverity::Error => Severity::Error,
    }
}

/// Whether an item's kind is a file or a folder (a path to open, a size to measure).
fn is_file(kind: ItemKind) -> bool {
    matches!(kind, ItemKind::File | ItemKind::Folder | ItemKind::Unknown)
}

/// The glyph of an item's kind (mockup: file `folder`, registry `key`, task `clock`).
fn kind_glyph(kind: ItemKind) -> &'static str {
    match kind {
        ItemKind::File | ItemKind::Folder | ItemKind::Unknown => glyph::FOLDER,
        ItemKind::RegistryKey | ItemKind::RegistryValue | ItemKind::RegistryData => glyph::KEY,
        ItemKind::Service | ItemKind::Task => glyph::CLOCK,
        ItemKind::FirewallRule => glyph::SHIELD,
        ItemKind::Package => glyph::BOX,
    }
}

/// The header's title, subtitle, tile letter and tile colour for the leftovers phase on screen.
pub(crate) fn header_content(
    m: &Model,
    v: &View,
    pv: &UninstallPageView,
) -> (String, String, String, usize) {
    let l = &m.flow.leftovers;
    let name = if !l.program_name().is_empty() {
        l.program_name().to_owned()
    } else if !m.flow.showing_external() && !pv.empty {
        pv.program_name.clone()
    } else {
        String::new()
    };
    let leftovers_of = if name.is_empty() {
        text::TITLE.to_owned()
    } else {
        text::title_of(&name)
    };
    let (title, subtitle) = match l.phase() {
        LeftoversPhase::Review => (leftovers_of, review_subtitle(l, v)),
        LeftoversPhase::Waiting if l.locker_offers().is_some() => {
            (leftovers_of, text::LOCKER_SUBTITLE.to_owned())
        }
        LeftoversPhase::Waiting | LeftoversPhase::Scanning => (leftovers_of, l.subtitle()),
        _ => (
            "Uninstall".to_owned(),
            if name.is_empty() {
                l.subtitle()
            } else {
                format!("Cleanup result \u{b7} {name}")
            },
        ),
    };
    let (initial, tile) = if !pv.empty && name == pv.program_name {
        (pv.initial.clone(), pv.tile)
    } else {
        (
            purge_ui_model::programs::row::initial_of(&name),
            purge_ui_model::programs::row::tile_for(&name),
        )
    };
    (title, subtitle, initial, tile)
}

/// The page's header from the scan on (mockup `review`, "Close lockers", "Security prompt" and
/// the receipt): the program's tile, "Leftovers of Mozilla Firefox" or "Uninstall", the line for
/// the phase, and the review's actions. Returns where the body starts.
pub fn header(
    ui: &mut Ui,
    m: &Model,
    v: &View,
    pv: &UninstallPageView,
    left: f32,
    right: f32,
    cy: f32,
) -> f32 {
    let l = &m.flow.leftovers;
    let (title, subtitle, initial, tile) = header_content(m, v, pv);
    let weak = l.weak_button_text();
    let mut actions: Vec<(Id, &str, Style, Option<&str>, bool)> = Vec::new();
    if l.phase() == LeftoversPhase::Review {
        if l.weak_count() > 0 {
            actions.push((
                id("WeakButton"),
                weak.as_str(),
                Style::Subtle,
                Some(glyph::VIEW),
                true,
            ));
        }
        actions.push((
            id("ExpandButton"),
            l.expand_all_text(),
            Style::Subtle,
            Some(glyph::OUTLINE),
            true,
        ));
        if m.assist.pane.toggle_visible(&m.assist.settings) {
            actions.push((
                id("AssistantToggle"),
                purge_ui_model::assist::text::TOGGLE,
                if m.assist.open {
                    Style::Accent
                } else {
                    Style::Subtle
                },
                Some(glyph::SPARK),
                true,
            ));
        }
    }
    let bottom = super::pipeline::tile_header(
        ui,
        (&initial, tile),
        id("LeftoversTitleText"),
        &title,
        &subtitle,
        left,
        right,
        cy,
        &actions,
    );
    bottom + 10.0
}

/// Uninstall time, scan time and file deletion eligibility, from what the page
/// stamped; the model's line for a forced or stored scan.
fn review_subtitle(l: &LeftoversModel, v: &View) -> String {
    let post = l
        .scan()
        .is_some_and(|s| s.mode == purge_model::ScanMode::Post);
    if !post {
        return l.subtitle();
    }
    let mut parts = Vec::new();
    if let Some(at) = &v.run.gone_at {
        parts.push(format!("Uninstalled {at}"));
    }
    if let Some(s) = v.run.scan_took {
        parts.push(format!("scanned in {s:.1} s"));
    }
    parts.push(format!(
        "held files eligible for deletion after {} days",
        purge_ui_model::pipeline::safety::PUT_BACK_DAYS
    ));
    parts.join(" \u{b7} ")
}

/// The page's bars from `y`; returns the y under them.
fn bars(ui: &mut Ui, m: &Model, x: f32, mut y: f32, w: f32) -> f32 {
    for (k, b) in m.flow_leftovers_bars().iter().enumerate() {
        let mut bar = InfoBar::new(severity(b.severity), &b.title, &b.message)
            .info_fill(InfoFill::Fixed)
            .closable(b.closable);
        let mut ids = Vec::new();
        if let Some(a) = b.action {
            bar = bar.action(0, a.text());
            ids.push(Id("LBarButton", k as u32 + 1));
        }
        let close = b.closable.then_some(Id("LBarClose", k as u32 + 1));
        y = ui.infobar_with(Id("InfoBarHost", k as u32), x, y, w, &bar, close, &ids) + 8.0;
        // Review SF3: a click acts on the bar it showed, never on its place among the bars.
        for cid in ids.iter().chain(&close) {
            ui.key(*cid, Key::bar(&b.title, &b.message));
        }
    }
    y
}

/// Everything under the header, for the phase the review is in. `area` is as wide as the page;
/// the side margins are kept inside it.
pub fn body(ui: &mut Ui, m: &Model, v: &mut View, area: Rect) {
    let lk = ui.look;
    let left = area.x + lk.margin;
    let w = area.w - 2.0 * lk.margin;
    // The sample data's notice is the status strip's (`screens::status_strip`).
    let y = bars(ui, m, left, area.y, w);
    let area = Rect::new(area.x, y, area.w, area.bottom() - y);
    let l = &m.flow.leftovers;
    // With another program waiting, the Next card above has the primary ("Uninstall next");
    // this card's own way on is a standard button then.
    let queued = m.flow.page.queued_next().is_some();
    match l.phase() {
        LeftoversPhase::Empty | LeftoversPhase::Interrupted => empty(ui, l, area, queued),
        LeftoversPhase::Scanning => scanning(ui, l, area),
        LeftoversPhase::Review => review(ui, m, v, area),
        LeftoversPhase::Waiting if l.locker_offers().is_some() => locker_choice(ui, l, v, area),
        LeftoversPhase::Waiting => waiting(ui, l, area),
        LeftoversPhase::Result => result(ui, l, v, area, queued),
        LeftoversPhase::Undone => undone(ui, l, v, area, queued),
    }
}

/// The mockup's `centre` card: up to 620 wide, centred, padding 28, an emblem (52, radius 14,
/// the `on` fill, the accent glyph 24), a heading and its line, centred. Returns the card and
/// the y under the line.
#[allow(clippy::too_many_arguments)] // a place, a glyph, two texts with their names, and the room below
fn centre_card(
    ui: &mut Ui,
    area: Rect,
    glyph_: &str,
    title_id: Id,
    title: &str,
    line_id: Id,
    line: &str,
    below: f32,
) -> (Rect, f32) {
    let lk = ui.look;
    let w = (area.w - 2.0 * lk.margin).min(CENTRE_W);
    let tw = w - 56.0;
    let th =
        ui.p.paragraph_height(Face::Semibold, 20.0, tw, title)
            .max(26.0);
    let lh = ui.p.paragraph_height(Face::Ui, 13.0, tw, line);
    let h = 28.0 + 52.0 + 10.0 + th + 10.0 + lh + 10.0 + below + 28.0;
    // `margin: 6vh auto 0`, never past the area's bottom.
    let top = area.y + (0.06 * ui.size.1).round().min((area.h - h).max(0.0));
    let card = Rect::new((area.cx() - w / 2.0).round(), top, w, h);
    ui.card(card);
    let y = centred_summary(
        ui,
        card,
        card.y + 28.0,
        glyph_,
        (title_id, title, th),
        (line_id, line, lh),
    );
    (card, y)
}

fn centred_summary(
    ui: &mut Ui,
    card: Rect,
    y: f32,
    glyph_: &str,
    (title_id, title, th): (Id, &str, f32),
    (line_id, line, lh): (Id, &str, f32),
) -> f32 {
    let pal = ui.pal;
    let tw = card.w - 56.0;
    let tile = Rect::new((card.cx() - 26.0).round(), y, 52.0, 52.0);
    let (on, _) = mdshared_ui::tokens::selected(&pal, ui.hc);
    ui.p.rbox(tile, 14.0, on);
    let ink = if ui.hc { pal.text } else { pal.accent };
    ui.p.icon(glyph_, 24.0, tile.cx(), tile.cy(), ink);
    let mut y = tile.bottom() + 10.0;
    centred_para(
        ui,
        Face::Semibold,
        20.0,
        card.x + 28.0,
        y,
        tw,
        title,
        pal.text,
    );
    ui.reg(
        title_id,
        Rect::new(card.x + 28.0, y, tw, th),
        Role::Text,
        title,
        false,
    );
    y += th + 10.0;
    centred_para(ui, Face::Ui, 13.0, card.x + 28.0, y, tw, line, pal.muted);
    ui.reg(
        line_id,
        Rect::new(card.x + 28.0, y, tw, lh.max(1.0)),
        Role::Text,
        line,
        false,
    );
    y += lh + 10.0;
    y
}

/// A paragraph with each line centred in `w`.
#[allow(clippy::too_many_arguments)] // a place, a width and a style
fn centred_para(
    ui: &mut Ui,
    face: Face,
    size: f32,
    x: f32,
    y: f32,
    w: f32,
    text: &str,
    ink: mdshared_ui::gfx::Rgb,
) {
    let lines = ui.p.paragraph_lines(face, size, w, text, ink);
    for l in &lines {
        let piece = text.get(l.range.clone()).unwrap_or("").trim_end();
        ui.p.text_center(face, size, Rect::new(x, y + l.y, w, l.height), piece, ink);
    }
}

/// Buttons centred in a card at `y` (mockup `.center .actions`).
fn centred_buttons(
    ui: &mut Ui,
    card: Rect,
    y: f32,
    list: &[(Id, &str, Style, Option<&str>, bool)],
) {
    let mut total = 0.0;
    for b in list {
        total += ui.button_w(b.1, b.3) + 8.0;
    }
    total -= 8.0;
    let right = (card.cx() + total / 2.0).min(card.right() - 28.0);
    ui.buttons_right(right, y, list);
}

/// The holder choice (mockup scene "Close lockers"; DESIGN_1_0 step 8): who holds the selected
/// files, what saving work means, what happens at a restart, the two choices (Close them and move
/// first, as DECISIONS 441 makes it the default) and "Back to review", which Escape is too: the
/// same ticks and no request to the broker.
fn locker_choice(ui: &mut Ui, l: &LeftoversModel, v: &mut View, area: Rect) {
    let Some(offers) = l.locker_offers() else {
        return;
    };
    let pal = ui.pal;
    let title = text::locker_title(offers);
    let facts: Vec<String> = offers.iter().map(text::locker_fact).collect();
    let cw = (area.w - 2.0 * ui.look.margin).min(CENTRE_W);
    let fact_w = cw - 56.0;
    let label_w = 86.0;
    let th =
        ui.p.paragraph_height(Face::Semibold, 20.0, fact_w, &title)
            .max(26.0);
    let lh =
        ui.p.paragraph_height(Face::Ui, 13.0, fact_w, text::LOCKER_SAVE_WORK);
    let mut facts_h = 0.0;
    for f in &facts {
        facts_h +=
            ui.p.paragraph_height(Face::Ui, 12.5, fact_w - label_w, f)
                .max(18.0)
                + 5.0;
    }
    facts_h +=
        ui.p.paragraph_height(Face::Ui, 12.5, fact_w - label_w, text::LOCKER_RESTART_FACT)
            .max(18.0)
            + 5.0;
    let close_w = ui.button_w(text::CLOSE_LOCKERS, Some(glyph::STOP));
    let reboot_w = ui.button_w(text::REBOOT_LOCKERS, Some(glyph::CLOCK));
    let inline = close_w + 8.0 + reboot_w <= fact_w;
    let buttons_h = if inline {
        BUTTON_H
    } else {
        2.0 * BUTTON_H + 8.0
    };
    // The emblem, the heading, its line and the facts scroll inside the card when it is taller
    // than the page (many holders at 1080 x 700); the buttons and the link stay pinned under
    // them, always in view.
    let body = 28.0 + 52.0 + 10.0 + th + 10.0 + lh + 10.0 + facts_h + 10.0;
    let actions_h = buttons_h + 10.0 + 20.0 + 28.0;
    let need = body + actions_h;
    let top = area.y + (0.06 * ui.size.1).round().min((area.h - need).max(0.0));
    let card = Rect::new(
        (area.cx() - cw / 2.0).round(),
        top,
        cw,
        need.min(area.bottom() - top - 12.0).max(actions_h + 60.0),
    );
    ui.card(card);
    let view = Rect::new(
        card.x + 1.0,
        card.y + 1.0,
        card.w - 2.0,
        (card.h - actions_h - 1.0).max(0.0),
    );
    v.page_area = view;
    v.page_content = body;
    let off = v.page_scroll.offset(
        ui.cx.anim(),
        "leftovers-locker-scroll",
        v.page_content,
        view.h,
    );
    let old = ui.clip(view);
    let x = card.x + 28.0;
    let mut y = card.y + 28.0 - off;
    let tile = Rect::new((card.cx() - 26.0).round(), y, 52.0, 52.0);
    let (on, _) = mdshared_ui::tokens::selected(&pal, ui.hc);
    ui.p.rbox(tile, 14.0, on);
    let ink = if ui.hc { pal.text } else { pal.accent };
    ui.p.icon(glyph::LOCK, 24.0, tile.cx(), tile.cy(), ink);
    y += 52.0 + 10.0;
    centred_para(ui, Face::Semibold, 20.0, x, y, fact_w, &title, pal.text);
    ui.reg(
        id("LockerTitleText"),
        crate::ui::within(Rect::new(x, y, fact_w, th), view),
        Role::Text,
        &title,
        false,
    );
    y += th + 10.0;
    centred_para(
        ui,
        Face::Ui,
        13.0,
        x,
        y,
        fact_w,
        text::LOCKER_SAVE_WORK,
        pal.muted,
    );
    ui.reg(
        id("LockerDetailText"),
        crate::ui::within(Rect::new(x, y, fact_w, lh.max(1.0)), view),
        Role::Text,
        text::LOCKER_SAVE_WORK,
        false,
    );
    y += lh + 10.0;
    // The facts (mockup `.fact`, left-aligned in the centred card).
    for (k, f) in facts.iter().enumerate() {
        let label = if k == 0 {
            if offers.len() == 1 {
                text::LOCKER_HOLDER
            } else {
                text::LOCKER_HOLDERS
            }
        } else {
            ""
        };
        ui.p.text(Face::Ui, 12.5, x, y + 9.0, label, pal.muted, label_w);
        let h = ui.p.paragraph(
            Face::Ui,
            12.5,
            x + label_w,
            y,
            fact_w - label_w,
            f,
            pal.text,
        );
        ui.reg(
            Id("LockerOfferText", k as u32 + 1),
            crate::ui::within(
                Rect::new(x + label_w, y, fact_w - label_w, h.max(18.0)),
                view,
            ),
            Role::Text,
            f,
            false,
        );
        y += h.max(18.0) + 5.0;
    }
    ui.p.text(
        Face::Ui,
        12.5,
        x,
        y + 9.0,
        text::LOCKER_AT_RESTART,
        pal.muted,
        label_w,
    );
    let h = ui.p.paragraph(
        Face::Ui,
        12.5,
        x + label_w,
        y,
        fact_w - label_w,
        text::LOCKER_RESTART_FACT,
        pal.text,
    );
    ui.reg(
        id("LockerRestartText"),
        crate::ui::within(Rect::new(x + label_w, y, fact_w - label_w, h), view),
        Role::Text,
        text::LOCKER_RESTART_FACT,
        false,
    );
    ui.p.restore(old);
    ui.scrollbar(
        Pane::Page,
        "leftovers-locker-bar",
        Rect::new(view.x, view.y + 2.0, view.w - 3.0, view.h - 4.0),
        v.page_content,
        view.h,
        off,
        false,
    );
    // Pinned: the two choices and the link back.
    let mut y = view.bottom() + 1.0;
    let can_close = offers.iter().any(|offer| offer.refusal.is_none());
    if inline {
        let list = [
            (
                id("CloseLockersButton"),
                text::CLOSE_LOCKERS,
                Style::Standard,
                Some(glyph::STOP),
                can_close,
            ),
            (
                id("RebootLockersButton"),
                text::REBOOT_LOCKERS,
                Style::Standard,
                Some(glyph::CLOCK),
                true,
            ),
        ];
        centred_buttons(ui, card, y, &list);
        y += BUTTON_H + 10.0;
    } else {
        for (bid, label, g, enabled) in [
            (
                id("CloseLockersButton"),
                text::CLOSE_LOCKERS,
                glyph::STOP,
                can_close,
            ),
            (
                id("RebootLockersButton"),
                text::REBOOT_LOCKERS,
                glyph::CLOCK,
                true,
            ),
        ] {
            let bw = ui.button_w(label, Some(g));
            ui.button(
                bid,
                Rect::new((card.cx() - bw / 2.0).round(), y, bw, BUTTON_H),
                label,
                Style::Standard,
                Some(g),
                enabled,
            );
            y += BUTTON_H + 8.0;
        }
        y += 2.0;
    }
    // "Back to review": a link with the back glyph, centred.
    let lw = ui.p.measure(Face::Ui, 13.0, text::BACK_TO_REVIEW) + 20.0;
    let lx = (card.cx() - lw / 2.0).round();
    ui.p.icon(glyph::BACK, 14.0, lx + 7.0, y + 10.0, pal.accent);
    ui.link(id("BackToReview"), lx + 20.0, y, text::BACK_TO_REVIEW);
}

/// Nothing to review (the scan found nothing, the link went, the review was skipped, or the
/// change was interrupted): a centred card (mockup `centre`) with the way on.
fn empty(ui: &mut Ui, l: &LeftoversModel, area: Rect, queued: bool) {
    let primary = if queued {
        Style::Standard
    } else {
        Style::Accent
    };
    let (title, line) = l.empty_panel().unwrap_or(("", ""));
    let interrupted = l.phase() == LeftoversPhase::Interrupted;
    let glyph_ = if interrupted {
        glyph::WARN
    } else if l.review_skipped() {
        glyph::CHECK
    } else {
        glyph::SEARCH
    };
    let (card, y) = centre_card(
        ui,
        area,
        glyph_,
        id("EmptyTitle"),
        title,
        id("EmptyText"),
        line,
        BUTTON_H,
    );
    let mut list = Vec::new();
    if interrupted {
        list.push((
            id("OpenHistory"),
            "Open History & undo",
            Style::Accent,
            Some(glyph::RECENT),
            true,
        ));
        list.push((
            id("GoPrograms"),
            "Go to Programs",
            Style::Standard,
            Some(glyph::OUTLINE),
            true,
        ));
    } else {
        list.push((
            id("GoPrograms"),
            "Go to Programs",
            primary,
            Some(glyph::OUTLINE),
            true,
        ));
    }
    centred_buttons(ui, card, y, &list);
}

fn scanning(ui: &mut Ui, l: &LeftoversModel, area: Rect) {
    let pal = ui.pal;
    let w = (area.w - 2.0 * ui.look.margin).min(560.0);
    let y = area.y + (area.h * 0.2).min(120.0);
    let title = l.subtitle();
    let t = ui.p.elide(Face::Semibold, 20.0, &title, w);
    let tw = ui.p.measure(Face::Semibold, 20.0, &t);
    ui.text(
        id("ScanTitleText"),
        Face::Semibold,
        20.0,
        area.cx() - tw / 2.0,
        y,
        &t,
        pal.text,
        w,
    );
    ui.say_whole(&title);
    let detail = "Comparing what is there now with what was recorded before the uninstall.";
    let dw = ui.p.measure(Face::Ui, 13.0, detail).min(w);
    ui.text(
        id("ScanDetailText"),
        Face::Ui,
        13.0,
        area.cx() - dw / 2.0,
        y + 30.0,
        detail,
        pal.muted,
        w,
    );
    let bar = Rect::new(area.cx() - 160.0, y + 58.0, 320.0, 3.0);
    ui.progress(id("ScanProgress"), bar, None, "Looking for leftovers");
}

/// The wait for the broker's security prompt (DESIGN_1_0 step 9; mockup "Security prompt", its
/// right pane "Waiting in Purge" in the real mode): what to confirm there, the code its footer
/// shows, that nothing has moved yet, and the items marked for attention (six, then "Showing 6
/// of N").
fn waiting(ui: &mut Ui, l: &LeftoversModel, area: Rect) {
    let pal = ui.pal;
    let w = (area.w - 2.0 * ui.look.margin).min(CENTRE_W);
    let x = area.cx() - w / 2.0;
    let attention = l.attention();
    let shown = attention.len().min(6);
    let inner = w - 56.0;
    let detail = l.waiting_detail();
    let dh = ui.p.paragraph_height(Face::Ui, 13.0, inner, detail);
    // The plan's scope (DESIGN_1_0 step 9: the selection, who selected it, the holder choice).
    const FACT_LABEL_W: f32 = 86.0;
    let facts = l.waiting_facts();
    let fact_h: Vec<f32> = facts
        .iter()
        .map(|(_, v)| {
            ui.p.paragraph_height(Face::Ui, 12.5, inner - FACT_LABEL_W, v)
                .max(18.0)
        })
        .collect();
    let facts_h: f32 = fact_h.iter().map(|h| h + 5.0).sum();
    let mut h = 28.0 + 26.0 + 12.0 + 44.0 + 12.0 + dh + 12.0 + 3.0 + 28.0;
    if !facts.is_empty() {
        h += 12.0 + facts_h - 5.0;
    }
    if shown > 0 {
        h += 12.0 + 22.0 + shown as f32 * 20.0;
        if attention.len() > shown {
            h += 20.0;
        }
    }
    let top = area.y + (0.06 * ui.size.1).round().min((area.h - h).max(0.0));
    let card = Rect::new(x.round(), top, w, h);
    ui.card(card);
    let ix = card.x + 28.0;
    let mut y = card.y + 28.0;
    let title = l.waiting_title();
    ui.text(
        id("WaitingTitleText"),
        Face::Semibold,
        16.0,
        ix,
        y + 11.0,
        "Waiting in Purge",
        pal.text,
        inner,
    );
    ui.say_whole(title);
    y += 26.0 + 12.0;
    // The code in a well, 16 px, centred (mockup).
    let code = l.waiting_code_text();
    let well = Rect::new(ix, y, inner, 44.0);
    ui.well(well);
    ui.p.text_center(Face::Mono, 16.0, well, &code, pal.text);
    ui.reg(id("WaitingCodeText"), well, Role::Text, &code, false);
    y += 44.0 + 12.0;
    ui.p.paragraph(Face::Ui, 13.0, ix, y, inner, detail, pal.muted);
    ui.reg(
        id("WaitingDetailText"),
        Rect::new(ix, y, inner, dh),
        Role::Text,
        detail,
        false,
    );
    y += dh + 12.0;
    let bar = Rect::new(ix, y, inner, 3.0);
    ui.progress(id("WaitingProgress"), bar, None, title);
    y += 3.0;
    if !facts.is_empty() {
        y += 12.0;
        for (k, ((label, value), fh)) in facts.iter().zip(&fact_h).enumerate() {
            ui.p.text(Face::Ui, 12.5, ix, y + 9.0, label, pal.muted, FACT_LABEL_W);
            ui.p.paragraph(
                Face::Ui,
                12.5,
                ix + FACT_LABEL_W,
                y,
                inner - FACT_LABEL_W,
                value,
                pal.text,
            );
            ui.reg(
                Id("WaitingFactText", k as u32 + 1),
                Rect::new(ix + FACT_LABEL_W, y, inner - FACT_LABEL_W, *fh),
                Role::Text,
                &format!("{label}: {value}"),
                false,
            );
            y += fh + 5.0;
        }
        y -= 5.0;
    }
    if shown > 0 {
        y += 12.0;
        if let Some(header) = l.attention_header() {
            ui.p.text(Face::Semibold, 13.0, ix, y + 11.0, &header, pal.text, inner);
        }
        y += 22.0;
        let warn = if ui.hc { pal.text } else { pal.warn };
        for (k, a) in attention.iter().enumerate().take(6) {
            let line = format!("{}  \u{b7}  {}", a.display_name, a.reasons_text());
            ui.p.icon(glyph::WARN, 12.0, ix + 6.0, y + 10.0, warn);
            let s = ui.p.elide(Face::Ui, 12.5, &line, inner - 20.0);
            ui.text(
                Id("AttentionText", k as u32 + 1),
                Face::Ui,
                12.5,
                ix + 20.0,
                y + 10.0,
                &s,
                pal.text,
                inner - 20.0,
            );
            ui.say_whole(&line);
            y += 20.0;
        }
        if attention.len() > shown {
            let more = format!(
                "Showing {shown} of {} \u{b7} review all {} in the security prompt",
                attention.len(),
                attention.len()
            );
            ui.text(
                id("AttentionMoreText"),
                Face::Ui,
                12.0,
                ix,
                y + 10.0,
                &more,
                pal.muted,
                inner,
            );
        }
    }
}

fn card_lines(
    ui: &mut Ui,
    x: f32,
    mut y: f32,
    w: f32,
    name: &'static str,
    lines: &[String],
) -> f32 {
    let pal = ui.pal;
    for (k, line) in lines.iter().enumerate() {
        let h =
            ui.p.paragraph_wrapped(Face::Ui, 13.0, x, y, w, line, pal.text, Wrap::Anywhere);
        ui.reg(
            Id(name, k as u32 + 1),
            Rect::new(x, y, w, h),
            Role::Text,
            line,
            false,
        );
        y += h + 4.0;
    }
    y
}

/// The height of `lines` drawn by [`card_lines`].
fn lines_height(ui: &mut Ui, w: f32, lines: &[String]) -> f32 {
    lines
        .iter()
        .map(|l| {
            ui.p.paragraph_height_wrapped(Face::Ui, 13.0, w, l, Wrap::Anywhere) + 4.0
        })
        .sum()
}

/// The receipt (mockup's default scene; DESIGN_1_0 step 9): a centred card with what moved, the
/// line under it, what was held (and why), failed, closed and deleted, the restore point, and
/// View in History, Put back all…, Try the held items again (when some are held) and Done. Its
/// body scrolls when it is taller than the page.
fn result(ui: &mut Ui, l: &LeftoversModel, v: &mut View, area: Rect, queued: bool) {
    let primary = if queued {
        Style::Standard
    } else {
        Style::Accent
    };
    let pal = ui.pal;
    let lk = ui.look;
    let cw = (area.w - 2.0 * lk.margin).min(CENTRE_W);
    let w = cw - 56.0;
    let title = l.result_title_text();
    let detail = l.result_detail().unwrap_or("");
    let locker_outcomes = l.locker_outcomes();
    let th =
        ui.p.paragraph_height(Face::Semibold, 20.0, w, title)
            .max(26.0);
    let mut body = 28.0 + 52.0 + 10.0 + th + 10.0;
    body += ui.p.paragraph_height(Face::Ui, 13.0, w, detail) + 10.0;
    body += lines_height(ui, w, l.held_lines())
        + lines_height(ui, w, l.failed_lines())
        + lines_height(ui, w, &locker_outcomes);
    for text in [l.delete_after_result(), l.restore_point_text()]
        .into_iter()
        .flatten()
    {
        body += ui.p.paragraph_height(Face::Ui, 13.0, w, text) + 6.0;
    }
    let mut list = vec![
        (
            id("OpenHistory"),
            "View in History",
            Style::Standard,
            Some(glyph::RECENT),
            true,
        ),
        (
            id("UndoAllButton"),
            l.undo_text(),
            Style::Standard,
            Some(glyph::UNDO),
            l.can_undo(),
        ),
    ];
    if l.can_retry_held() {
        list.push((
            id("RetryHeldButton"),
            "Try the held items again",
            Style::Standard,
            Some(glyph::RELOAD),
            true,
        ));
    }
    list.push((id("DoneButton"), "Done", primary, Some(glyph::CHECK), true));
    // Use the same row break to reserve the footer and to draw its actions.
    let total: f32 = list.iter().map(|b| ui.button_w(b.1, b.3) + 8.0).sum();
    let split = if total - 8.0 <= w { list.len() } else { 2 };
    let second_row_h = if split < list.len() {
        BUTTON_H + 8.0
    } else {
        0.0
    };
    let actions_h = BUTTON_H + second_row_h + 28.0;
    let (card, view, off) = receipt_frame(
        ui,
        v,
        area,
        cw,
        body,
        actions_h,
        ("leftovers-result-scroll", "Cleanup receipt"),
    );
    let old = ui.clip(view);
    let x = card.x + 28.0;
    let mut y = card.y + 28.0 - off;
    let tile = Rect::new((card.cx() - 26.0).round(), y, 52.0, 52.0);
    let (on, _) = mdshared_ui::tokens::selected(&pal, ui.hc);
    ui.p.rbox(tile, 14.0, on);
    let (g, ink) = if l.result_complete() {
        (glyph::CHECK, ok_ink(&pal))
    } else {
        (glyph::WARN, pal.warn)
    };
    ui.p.icon(
        g,
        24.0,
        tile.cx(),
        tile.cy(),
        if ui.hc { pal.text } else { ink },
    );
    y += 52.0 + 10.0;
    centred_para(ui, Face::Semibold, 20.0, x, y, w, title, pal.text);
    ui.reg(
        id("ResultTitleText"),
        Rect::new(x, y, w, th),
        Role::Text,
        title,
        false,
    );
    y += th + 10.0;
    let h = ui.p.paragraph_height(Face::Ui, 13.0, w, detail);
    centred_para(ui, Face::Ui, 13.0, x, y, w, detail, pal.muted);
    ui.reg(
        id("ResultDetailText"),
        Rect::new(x, y, w, h.max(1.0)),
        Role::Text,
        detail,
        false,
    );
    y += h + 10.0;
    y = card_lines(ui, x, y, w, "HeldText", l.held_lines());
    y = card_lines(ui, x, y, w, "FailedText", l.failed_lines());
    y = card_lines(ui, x, y, w, "LockerOutcomeText", &locker_outcomes);
    if let Some(text) = l.delete_after_result() {
        let h = ui.p.paragraph(Face::Ui, 13.0, x, y, w, text, pal.text);
        ui.reg(
            id("DeleteAfterResultText"),
            Rect::new(x, y, w, h),
            Role::Text,
            text,
            false,
        );
        y += h + 6.0;
    }
    if let Some(text) = l.restore_point_text() {
        let h = ui.p.paragraph(Face::Ui, 13.0, x, y, w, text, pal.muted);
        ui.reg(
            id("RestorePointText"),
            Rect::new(x, y, w, h),
            Role::Text,
            text,
            false,
        );
    }
    ui.p.restore(old);
    receipt_bar(ui, "leftovers-result-bar", view, body, off);
    let by = card.bottom() - 14.0 - BUTTON_H;
    let (first, second) = list.split_at(split);
    centred_buttons(ui, card, by - second_row_h, first);
    if !second.is_empty() {
        centred_buttons(ui, card, by, second);
    }
    if let Some(result) = l.result() {
        ui.key(id("OpenHistory"), Key::Session(result.session.clone()));
    }
}

fn receipt_frame(
    ui: &mut Ui,
    v: &mut View,
    area: Rect,
    cw: f32,
    body: f32,
    actions_h: f32,
    (scroll_id, label): (&'static str, &str),
) -> (Rect, Rect, f32) {
    let need = body + actions_h;
    let top = area.y + (0.06 * ui.size.1).round().min((area.h - need).max(0.0));
    let card = Rect::new(
        (area.cx() - cw / 2.0).round(),
        top,
        cw,
        need.min(area.bottom() - top - 12.0),
    );
    ui.card(card);
    let view = Rect::new(
        card.x + 1.0,
        card.y + 1.0,
        card.w - 2.0,
        (card.h - actions_h).max(0.0),
    );
    v.page_area = view;
    v.page_content = body;
    let off = v.page_scroll.offset(ui.cx.anim(), scroll_id, body, view.h);
    if body > view.h {
        ui.reg(id("ReceiptBody"), view, Role::ScrollRegion, label, true);
    }
    (card, view, off)
}

fn receipt_bar(ui: &mut Ui, bar_id: &'static str, view: Rect, content: f32, off: f32) {
    ui.scrollbar(
        Pane::Page,
        bar_id,
        Rect::new(view.x, view.y + 2.0, view.w - 3.0, view.h - 4.0),
        content,
        view.h,
        off,
        false,
    );
    ui.ring(id("ReceiptBody"), view.inset(2.0), 5.0);
}

fn undone(ui: &mut Ui, l: &LeftoversModel, v: &mut View, area: Rect, queued: bool) {
    let primary = if queued {
        Style::Standard
    } else {
        Style::Accent
    };
    let title = l.undo_title_text();
    let detail = l.undo_detail().unwrap_or("");
    let cw = (area.w - 2.0 * ui.look.margin).min(CENTRE_W);
    let w = cw - 56.0;
    let th =
        ui.p.paragraph_height(Face::Semibold, 20.0, w, title)
            .max(26.0);
    let lh = ui.p.paragraph_height(Face::Ui, 13.0, w, detail);
    let body =
        28.0 + 52.0 + 10.0 + th + 10.0 + lh + 10.0 + lines_height(ui, w, l.undo_conflict_lines());
    let (card, view, off) = receipt_frame(
        ui,
        v,
        area,
        cw,
        body,
        BUTTON_H + 28.0,
        ("leftovers-undo-scroll", "Undo receipt"),
    );
    let old = ui.clip(view);
    let y = centred_summary(
        ui,
        card,
        card.y + 28.0 - off,
        glyph::UNDO,
        (id("UndoTitleText"), title, th),
        (id("UndoDetailText"), detail, lh),
    );
    card_lines(
        ui,
        card.x + 28.0,
        y,
        w,
        "ConflictText",
        l.undo_conflict_lines(),
    );
    ui.p.restore(old);
    receipt_bar(ui, "leftovers-undo-bar", view, body, off);
    let list = [
        (
            id("OpenHistory"),
            "Open history",
            Style::Standard,
            Some(glyph::RECENT),
            true,
        ),
        (id("DoneButton"), "Done", primary, Some(glyph::CHECK), true),
    ];
    centred_buttons(ui, card, card.bottom() - 14.0 - BUTTON_H, &list);
    if let Some(result) = l.result() {
        ui.key(id("OpenHistory"), Key::Session(result.session.clone()));
    }
}

// ---- the review --------------------------------------------------------------------------------

/// The colours of the four bands (DESIGN_1_0 "Tokens", evidence bands): Safe the success ink,
/// Likely and Weak the attention ink (Weak hatched), Protected the faint ink.
fn band_fill(ui: &Ui, look: Look) -> mdshared_ui::gfx::Rgb {
    let pal = ui.pal;
    match look {
        Look::Safe => ok_ink(&pal),
        Look::Likely | Look::Weak => pal.warn,
        Look::Protected => pal.faint,
    }
}

/// "Ready to move" (mockup): what is ticked, at the left; at the right the whole scan by evidence
/// band (TK-21's stacked bar, `ScanBarImage`, named by its legend) and its legend, which wraps
/// under the bar before it reaches the verdict. Returns its height.
fn ready_card(ui: &mut Ui, m: &Model, r: Rect) -> f32 {
    let pal = ui.pal;
    let l = &m.flow.leftovers;
    let foot = l.footer();
    let bands: ScanBands = l.scan_bands();
    let values: Vec<String> = bands
        .parts
        .iter()
        .map(|p: &BandPart| {
            let (_, n, size) = ScanBands::part_text(p);
            match size {
                Some(s) => format!("{n} \u{b7} {s}"),
                None => n,
            }
        })
        .collect();
    let parts: Vec<stackbar::Part> = bands
        .parts
        .iter()
        .zip(&values)
        .map(|(p, value)| {
            // Weighted by measured bytes; a band of items without sizes still shows (a count of
            // one byte each keeps it visible at the least width).
            let weight = if bands.bytes > 0 {
                p.bytes as f32
            } else {
                p.count as f32
            };
            let part = stackbar::Part::new(weight, band_fill(ui, p.look), p.look.word(), value);
            if p.look == Look::Weak {
                part.hatched()
            } else {
                part
            }
        })
        .collect();
    let caption = bands.whole_text();
    let x = r.x + 16.0;
    let policy = text::ASSISTANT_TICK_POLICY;
    let left_w = (ui
        .p
        .measure(Face::Semibold, 18.0, &foot.verdict)
        .max(ui.p.measure(Face::Semibold, 11.0, "READY TO MOVE"))
        .max(ui.p.measure(Face::Ui, 12.5, policy))
        + 4.0)
        .min((r.w - 176.0).max(1.0));
    let policy_height = ui.p.paragraph_height(Face::Ui, 12.5, left_w, policy);
    let summary_height = 35.0 + policy_height;
    let bar_x = x + left_w + 24.0;
    let bar_w = (r.right() - 16.0 - bar_x).max(120.0);
    let legend = stackbar::legend(
        ui.p,
        Rect::new(bar_x, 0.0, bar_w, 0.0),
        Some(&caption),
        &parts,
    );
    let inner_h = (8.0 + 6.0 + legend.height).max(summary_height);
    let h = inner_h + 20.0;
    let card = Rect::new(r.x, r.y, r.w, h);
    ui.card(card);
    let summary_y = card.y + (card.h - summary_height) / 2.0;
    ui.p.text(
        Face::Semibold,
        11.0,
        x,
        summary_y + 6.0,
        "READY TO MOVE",
        pal.muted,
        left_w,
    );
    ui.text(
        id("VerdictText"),
        Face::Semibold,
        18.0,
        x,
        summary_y + 23.0,
        &foot.verdict,
        pal.text,
        left_w,
    );
    ui.say_whole(&foot.verdict);
    let policy_y = summary_y + 35.0;
    ui.para(Face::Ui, 12.5, x, policy_y, left_w, policy, pal.text);
    ui.reg(
        id("AssistantTickPolicy"),
        Rect::new(x, policy_y, left_w, policy_height),
        Role::Text,
        policy,
        false,
    );
    let top = card.y + (h - (8.0 + 6.0 + legend.height)) / 2.0;
    let bar = Rect::new(bar_x, top, bar_w, 8.0);
    let look = stackbar::StackLook::default()
        .track(pal.hover)
        .high_contrast(ui.hc);
    stackbar::draw_with(ui.p, &pal, bar, &parts, &look);
    let placed = stackbar::legend(
        ui.p,
        Rect::new(bar_x, top + 8.0 + 6.0, bar_w, 0.0),
        Some(&caption),
        &parts,
    );
    stackbar::draw_legend(ui.p, &pal, &placed, Some(&caption), &parts, ui.hc);
    ui.reg(
        id("ScanBarImage"),
        Rect::new(bar_x, top, bar_w, 8.0 + 6.0 + placed.height),
        Role::Image,
        &bands.said(),
        false,
    );
    h
}

/// The review (mockup `review`): "Ready to move", the groups and the evidence pane side by side
/// (the pane 330, 290 at 900 or less, under the list at 640 or less; the assistant beside them
/// when it is open and there is room), and the footer, which wraps to more lines before anything
/// in it gives way.
fn review(ui: &mut Ui, m: &Model, v: &mut View, area: Rect) {
    let lk = ui.look;
    let left = area.x + lk.margin;
    let right = area.right() - lk.margin;
    let w = right - left;
    let fy = footer(ui, m, area, left, right);
    let y = area.y + ready_card(ui, m, Rect::new(left, area.y, w, 0.0)) + GRID_GAP;
    let bottom = fy - 12.0;
    let assist_on = m.assist.open && m.assist.pane.toggle_visible(&m.assist.settings);
    let assist_w = if assist_on {
        340.0_f32.min(w * 0.45)
    } else {
        0.0
    };
    // Below 1160 of body the assistant takes the pane's place (Evidence / Assistant).
    let shared = assist_on && w < 1160.0;
    let show_details = !shared;
    let list_and_detail = w - if assist_on { assist_w + GRID_GAP } else { 0.0 };
    let single = list_and_detail <= 640.0;
    let pane_w = if !show_details {
        0.0
    } else if single {
        list_and_detail
    } else if w <= 900.0 {
        PANE_NARROW
    } else {
        PANE_W
    };
    if single && show_details {
        // One column: the list over the pane.
        let list_h = ((bottom - y) * 0.55).max(120.0);
        items(ui, m, v, Rect::new(left, y, list_and_detail, list_h));
        let py = y + list_h + GRID_GAP;
        evidence(
            ui,
            m,
            v,
            Rect::new(left, py, list_and_detail, (bottom - py).max(80.0)),
        );
    } else {
        let col_w = list_and_detail - if show_details { pane_w + GRID_GAP } else { 0.0 };
        items(ui, m, v, Rect::new(left, y, col_w, bottom - y));
        if show_details {
            let pane = Rect::new(left + col_w + GRID_GAP, y, pane_w, bottom - y);
            evidence(ui, m, v, pane);
        }
    }
    if assist_on {
        let x = right - assist_w;
        let pane_y = if shared {
            super::assist::tabs(
                ui,
                Rect::new(x, y, assist_w, BUTTON_H),
                m.assist.evidence_tab,
            );
            y + BUTTON_H + 6.0
        } else {
            y
        };
        let pane = Rect::new(x, pane_y, assist_w, bottom - pane_y);
        if shared && m.assist.evidence_tab {
            evidence(ui, m, v, pane);
        } else {
            super::assist::pane(ui, m, v, pane);
        }
    }
}

/// One piece of the footer, in the order the footer lays them.
#[derive(Clone, Copy, PartialEq, Debug)]
enum FootPart {
    Summary,
    DeleteAfter,
    Hint,
    Actions,
}

/// Lays the footer's pieces on lines `room` wide: each in turn on the line while it fits, else on
/// a new one; the actions always end at the right of their line. Returns each piece's line.
fn footer_lines(widths: &[(FootPart, f32)], room: f32) -> Vec<(FootPart, usize)> {
    const GAP: f32 = 14.0;
    let mut out = Vec::new();
    let mut line = 0;
    let mut used = 0.0;
    for &(part, w) in widths {
        let need = if used > 0.0 { GAP + w } else { w };
        if used > 0.0 && used + need > room {
            line += 1;
            used = w;
        } else {
            used += need;
        }
        out.push((part, line));
    }
    out
}

#[test]
fn the_footer_wraps_before_anything_gives_way() {
    use FootPart::*;
    let parts = [
        (Summary, 300.0),
        (DeleteAfter, 260.0),
        (Hint, 240.0),
        (Actions, 280.0),
    ];
    // Room for all: one line.
    assert!(footer_lines(&parts, 1200.0).iter().all(|(_, l)| *l == 0));
    // Less room: the actions go to a second line, nothing is dropped.
    let two = footer_lines(&parts, 900.0);
    assert_eq!(two.len(), 4);
    assert_eq!(two[3], (Actions, 1));
    // The least room: one piece a line, every piece kept.
    let narrow = footer_lines(&parts, 300.0);
    let lines: Vec<usize> = narrow.iter().map(|p| p.1).collect();
    assert_eq!(lines, [0, 1, 2, 3]);
}

/// The footer (mockup `.footer`): "8 of 12 selected · 2.7 MB" and the kinds, the delete-after box
/// whose whole label is its target, the prompt hint, Skip and the primary. It wraps to more lines
/// before the detail, the hint, the box or the label would be cut (UI_TODO 2026-12-04 step 4 item
/// 1; audit P1 11, 27). Returns its top.
fn footer(ui: &mut Ui, m: &Model, area: Rect, left: f32, right: f32) -> f32 {
    let pal = ui.pal;
    let l = &m.flow.leftovers;
    let foot = l.footer();
    let selected = l.selected_count();
    let count_w = ui.p.measure(Face::Semibold, 13.0, &foot.count);
    let detail_w = ui.p.measure(Face::Ui, 12.0, &foot.detail);
    let summary_w = count_w
        + if foot.detail.is_empty() {
            0.0
        } else {
            14.0 + detail_w
        };
    let box_w = 18.0 + 8.0 + ui.p.measure(Face::Ui, 13.0, foot.delete_after_text);
    let hint_w = ui.p.measure(Face::Ui, 12.0, foot.hint);
    let move_label = if selected == 0 {
        text::SELECT_TO_MOVE.to_owned()
    } else {
        foot.move_text.clone()
    };
    let move_icon = (selected > 0).then_some(glyph::SHIELD);
    let skip_w = ui.button_w(text::SKIP, None);
    let move_w = ui.button_w(&move_label, move_icon);
    let actions_w = skip_w + 8.0 + move_w;
    let room = right - left;
    let laid = footer_lines(
        &[
            (FootPart::Summary, summary_w.min(room)),
            (FootPart::DeleteAfter, box_w.min(room)),
            (FootPart::Hint, hint_w.min(room)),
            (FootPart::Actions, actions_w.min(room)),
        ],
        room,
    );
    let lines = laid.iter().map(|p| p.1).max().unwrap_or(0) + 1;
    let h = 2.0 * FOOT_PAD + lines as f32 * FOOT_LINE;
    let fy = area.bottom() - h;
    // The mockup's footer bleeds to the page's edges (`margin: 0 -32px`).
    let foot_r = Rect::new(area.x + 1.0, fy, area.w - 1.0, h);
    ui.p.fill(foot_r, pal.bar);
    ui.divider(foot_r.x, fy, foot_r.w);
    let line_cy = |k: usize| fy + FOOT_PAD + FOOT_LINE * (k as f32 + 0.5);
    let mut x_on = vec![left; lines];
    let mut place = |part: FootPart, w: f32| -> (f32, f32) {
        let k = laid.iter().find(|p| p.0 == part).map_or(0, |p| p.1);
        let x = x_on[k];
        x_on[k] = x + w + 14.0;
        (x, line_cy(k))
    };
    let (sx, scy) = place(FootPart::Summary, summary_w);
    let cw = ui.text(
        id("FooterCount"),
        Face::Semibold,
        13.0,
        sx,
        scy,
        &foot.count,
        pal.text,
        room,
    );
    if !foot.detail.is_empty() {
        ui.text(
            id("FooterDetail"),
            Face::Ui,
            12.0,
            sx + cw + 14.0,
            scy,
            &foot.detail,
            pal.muted,
            (room - cw - 14.0).max(40.0),
        );
    }
    let (bx, bcy) = place(FootPart::DeleteAfter, box_w);
    let target = Rect::new(bx, bcy - 12.0, box_w, 24.0);
    ui.labelled_tick(
        id("DeleteAfterBox"),
        target,
        bcy,
        foot.delete_after,
        foot.delete_after_enabled,
        foot.delete_after_text,
    );
    ui.describe(foot.delete_after_help);
    let label_ink = if foot.delete_after_enabled {
        pal.text
    } else {
        pal.faint
    };
    ui.p.text(
        Face::Ui,
        13.0,
        bx + 26.0,
        bcy,
        foot.delete_after_text,
        label_ink,
        box_w,
    );
    let (hx, hcy) = place(FootPart::Hint, hint_w);
    // The hint sits at the right of its line, before the actions when they share it.
    let hint_line = laid
        .iter()
        .find(|p| p.0 == FootPart::Hint)
        .map_or(0, |p| p.1);
    let actions_line = laid
        .iter()
        .find(|p| p.0 == FootPart::Actions)
        .map_or(0, |p| p.1);
    let hint_right = if hint_line == actions_line {
        right - actions_w - 14.0
    } else {
        right
    };
    let hint_x = (hint_right - hint_w).max(hx);
    ui.text(
        id("FooterHint"),
        Face::Ui,
        12.0,
        hint_x,
        hcy,
        foot.hint,
        pal.muted,
        hint_w + 2.0,
    );
    let acy = line_cy(actions_line);
    let move_r = Rect::new(right - move_w, acy - BUTTON_H / 2.0, move_w, BUTTON_H);
    let skip_r = Rect::new(move_r.x - 8.0 - skip_w, move_r.y, skip_w, BUTTON_H);
    ui.button(
        id("SkipReviewButton"),
        skip_r,
        text::SKIP,
        Style::Standard,
        None,
        !l.is_changing(),
    );
    let enabled = selected > 0 && foot.move_enabled && !m.assist.refreshing;
    ui.button(
        id("MoveButton"),
        move_r,
        &move_label,
        Style::Accent,
        move_icon,
        enabled,
    );
    if !enabled {
        let why = if selected == 0 {
            "Tick at least one item to move it."
        } else {
            foot.move_tip.unwrap_or("")
        };
        if !why.is_empty() {
            ui.describe(why);
        }
    }
    // The WinUI button's text block, which the VM rig reads for the count.
    ui.reg(id("MoveText"), move_r, Role::Text, &move_label, false);
    fy
}

/// One row of the list: a group's header, an item, or the line under a group that hides weak
/// matches.
#[derive(Clone, Copy)]
enum ListRow {
    Model(LeftoversRow),
    Weak { hidden: usize },
}

/// Hover and press state for a Leftovers row or group header paired with its checkbox, so the
/// row fill stays steady while the pointer moves over the checkbox (same pattern as
/// `screens::programs` removed rows). The pressed fill shows only while the pointer remains over
/// the exact control that was pressed (a release on the other half activates neither).
fn row_fill_state(
    hover: Option<Id>,
    pressed: Option<Id>,
    row: Id,
    tick: Option<Id>,
) -> (bool, bool) {
    let hot = hover == Some(row) || tick.is_some_and(|t| hover == Some(t));
    let down = hot && pressed == hover;
    (hot, down)
}

/// The groups and their items, scrolled as one list (mockup `groups`).
fn items(ui: &mut Ui, m: &Model, v: &mut View, r: Rect) {
    let pal = ui.pal;
    let l = &m.flow.leftovers;
    ui.card(r);
    let view = Rect::new(r.x + 6.0, r.y + 6.0, r.w - 12.0, r.h - 12.0);
    let row_w = view.w - 10.0;
    let text_inset = 8.0 + COL + CELL_GAP + COL + CELL_GAP + KIND_W + CELL_GAP;
    // Keep the Assistant badge's room free even while it appears or disappears.
    let reason_w = (row_w - text_inset - 104.0).max(1.0);
    let mut rows: Vec<ListRow> = Vec::new();
    let model_rows = l.rows();
    for (k, row) in model_rows.iter().enumerate() {
        rows.push(ListRow::Model(*row));
        // After a group's last visible row, the line that says how many weak matches it hides.
        let next_is_group = matches!(
            model_rows.get(k + 1),
            None | Some(LeftoversRow::Group { .. })
        );
        if next_is_group {
            let group = model_rows[..=k].iter().rev().find_map(|r| match r {
                LeftoversRow::Group { group, hidden } => Some((*group, *hidden)),
                _ => None,
            });
            if let Some((g, hidden)) = group
                && hidden > 0
                && l.groups().get(g).is_some_and(|g| g.expanded)
            {
                rows.push(ListRow::Weak { hidden });
            }
        }
    }
    let mut reason_heights = std::collections::HashMap::new();
    let layout: Vec<_> = rows
        .iter()
        .map(|row| match *row {
            ListRow::Model(LeftoversRow::Group { .. }) => (HEAD_H, None),
            ListRow::Model(LeftoversRow::Item(index)) => {
                let reason = l
                    .items()
                    .get(index)
                    .and_then(|item| l.unticked_reasons(item).into_iter().next());
                let h = reason.map_or(0.0, |text| {
                    *reason_heights.entry(text).or_insert_with(|| {
                        ui.p.paragraph_height_wrapped(
                            Face::Ui,
                            11.5,
                            reason_w,
                            text,
                            Wrap::Anywhere,
                        )
                    })
                });
                (ROW_H.max(26.0 + h + 5.0), reason)
            }
            ListRow::Weak { .. } => (WEAK_H, None),
        })
        .collect();
    let content: f32 = layout.iter().map(|(height, _)| height).sum();
    v.left_area = view;
    v.left_content = content;
    if let Some(id) = v.reveal_leftover.take() {
        let mut y = 0.0;
        for (row, (height, _)) in rows.iter().zip(&layout) {
            if let ListRow::Model(LeftoversRow::Item(index)) = *row
                && l.items()
                    .get(index)
                    .is_some_and(|item| item.candidate_id == id)
            {
                v.left_scroll.jump_to(y, content, view.h);
                break;
            }
            y += height;
        }
    }
    let off = v
        .left_scroll
        .offset(ui.cx.anim(), "leftovers-scroll", content, view.h);

    let first = ui.ctls.len();
    let saved = ui.hit_clip.replace(view);
    let old = ui.clip(view);
    let selected = l.selected().copied();
    let whole = l.scan_bands().bytes;
    let mut y = view.y - off;
    let mut weak_n = 0;
    for (row, (h, reason)) in rows.iter().zip(layout) {
        let rr = Rect::new(view.x, y, row_w, h);
        y += h;
        let visible = ui.visible(rr);
        match *row {
            ListRow::Weak { hidden } => {
                weak_n += 1;
                let said = if hidden == 1 {
                    "1 weak match hidden".to_owned()
                } else {
                    format!("{hidden} weak matches hidden")
                };
                let tx = rr.x + 8.0 + COL + CELL_GAP + COL + CELL_GAP + KIND_W + CELL_GAP;
                let tw = ui.text(
                    Id("WeakHiddenText", weak_n),
                    Face::Ui,
                    12.0,
                    tx,
                    rr.cy(),
                    &format!("{said} \u{b7} "),
                    pal.muted,
                    rr.w,
                );
                let lr = ui.link(Id("WeakShowLink", weak_n), tx + tw, rr.cy() - 9.0, "Show");
                let _ = lr;
            }
            ListRow::Model(LeftoversRow::Group { group, hidden }) => {
                let Some(head) = l.group_header(group, hidden) else {
                    continue;
                };
                let key = Key::Group {
                    name: head.name.clone(),
                    list: l.list_version(),
                };
                // The disclosure: the chevron and the name (a separate target from the box).
                let hid = Id("Group", group as u32 + 1);
                let tid = head
                    .tick_visible
                    .then_some(Id("GroupTick", group as u32 + 1));
                let tick_x = rr.x + 8.0 + COL + CELL_GAP;
                let name_x = tick_x + COL + CELL_GAP;
                let meter_x = rr.right() - 8.0 - SIZE_W - CELL_GAP - METER_W;
                let hit_area = Rect::new(rr.x + 2.0, rr.y + 2.0, meter_x - rr.x - 4.0, rr.h - 4.0);
                let hit = within(hit_area, view);
                let name = format!(
                    "{} {}",
                    if head.expanded { "Collapse" } else { "Expand" },
                    head.name
                );
                ui.reg(hid, hit_area, Role::Expander(head.expanded), &name, true);
                ui.key(hid, key.clone());
                ui.describe(&format!("{}, {}", head.name, head.count_text));
                if visible {
                    let (hot, down) = row_fill_state(ui.hover, ui.pressed, hid, tid);
                    if hot {
                        draw_row_fill(ui.p, &pal, hit, true, down, false);
                    }
                    if ui.ringed(hid) {
                        mdshared_ui::focus::draw_ring(ui.p, &pal, hit.inset(1.0), 4.0);
                    }
                    let chevron = if head.expanded {
                        glyph::DOWN
                    } else {
                        glyph::RIGHT
                    };
                    ui.p.icon(chevron, 14.0, rr.x + 8.0 + COL / 2.0, rr.cy(), pal.muted);
                    let count_room = ui.p.measure(Face::Ui, 12.0, &head.count_text) + 14.0;
                    let shown = ui.p.elide(
                        Face::Semibold,
                        13.0,
                        &head.name,
                        meter_x - name_x - count_room,
                    );
                    let drawn = ui.p.text(
                        Face::Semibold,
                        13.0,
                        name_x,
                        rr.cy(),
                        &shown,
                        pal.text,
                        meter_x - name_x - count_room,
                    );
                    let count_w = ui.p.measure(Face::Ui, 12.0, &head.count_text) + 2.0;
                    ui.p.text(
                        Face::Ui,
                        12.0,
                        name_x + drawn + 6.0,
                        rr.cy(),
                        &head.count_text,
                        pal.muted,
                        count_w.min(meter_x - 8.0 - (name_x + drawn + 6.0)).max(0.0),
                    );
                    // The cell meter (TK-8): the group's share of the scan's measured bytes.
                    let meter = Rect::new(meter_x, rr.cy() - 1.5, METER_W, 3.0);
                    let fraction = if whole > 0 {
                        head.size_fraction as f32
                    } else {
                        0.0
                    };
                    // TK-8: 3 high, radius 2, the `hover` track, the accent at 0.75 (mockup `.gbar`).
                    let mut look = mdshared_ui::slider::ProgressLook::default();
                    look.height = Some(3.0);
                    look.radius = Some(1.5);
                    look.min_fill = Some(if fraction > 0.0 { 2.0 } else { 0.0 });
                    look.track = Some(if ui.hc { pal.page } else { pal.hover });
                    look.fill = Some(mdshared_ui::gfx::mix(ui.card_fill(), pal.accent, 0.75));
                    look.high_contrast = ui.hc;
                    // The contrast form rings even a thin bar (TK-8 `thin_outline`, toolkit PR #262).
                    look.thin_outline = true;
                    mdshared_ui::slider::draw_progress_with(ui.p, &pal, meter, fraction, look);
                    ui.p.text_right(
                        Face::Ui,
                        12.0,
                        rr.right() - 8.0,
                        rr.cy(),
                        &head.size_text,
                        pal.muted,
                    );
                }
                if let Some(tid) = tid {
                    let label = format!("Tick all eligible items in {}", head.name);
                    ui.tick(
                        tid,
                        tick_x + (COL - 16.0) / 2.0,
                        rr.cy(),
                        head.checked,
                        head.tick_enabled,
                        &label,
                    );
                    ui.key(tid, key);
                    if let Some(why) = head.tick_tip {
                        ui.describe(why);
                    }
                }
            }
            ListRow::Model(LeftoversRow::Item(index)) => {
                let model_item = &l.items()[index];
                let n = index as u32 + 1;
                let rid = Id("Item", n);
                let tid = Id("ItemTick", n);
                let is_sel = selected == Some(model_item.candidate_id);
                ui.reg(
                    rid,
                    rr,
                    Role::Item(is_sel),
                    &l.row_name(LeftoversRow::Item(index)),
                    true,
                );
                let key = Key::Candidate(model_item.candidate_id);
                ui.key(rid, key.clone());
                ui.describe(reason.unwrap_or_else(|| model_item.title()));
                if visible {
                    let fill = Rect::new(rr.x, rr.y + 1.0, rr.w, rr.h - 2.0);
                    if is_sel {
                        let sel = super::programs::rowsel(ui);
                        ui.p.rbox(fill, 5.0, sel);
                        // The 3 DIP accent rule (mockup `.lrow.on::before`; HC: a Highlight outline).
                        if ui.hc {
                            crate::paint::frame(ui.p, fill, 5.0, sel, pal.accent);
                        } else {
                            ui.p.rbox(
                                Rect::new(fill.x, fill.y + 10.0, 3.0, fill.h - 20.0),
                                1.5,
                                pal.accent,
                            );
                        }
                    } else {
                        let (hot, down) = row_fill_state(ui.hover, ui.pressed, rid, Some(tid));
                        draw_row_fill(ui.p, &pal, fill, hot, down, false);
                    }
                    if ui.ringed(rid) {
                        mdshared_ui::focus::draw_ring(ui.p, &pal, fill.inset(2.0), 4.0);
                    }
                }
                let cy = rr.y + ROW_H / 2.0;
                let tick_x = rr.x + 8.0 + COL + CELL_GAP;
                let enabled = model_item.selectable();
                ui.tick(
                    tid,
                    tick_x + (COL - 16.0) / 2.0,
                    cy,
                    Some(enabled && model_item.checked),
                    enabled,
                    &format!("Move {}", model_item.title()),
                );
                if enabled {
                    ui.key(tid, key);
                } else if let Some(why) = model_item.untickable_reason() {
                    ui.describe(&why);
                }
                // The offscreen item's name, selection, checkbox and reason remain available.
                if !visible {
                    continue;
                }
                let Some(item) = l.item_row(index) else {
                    continue;
                };
                let kind = model_item.kind;
                let ix = tick_x + COL + CELL_GAP;
                let icon = if item.protected || item.other_user {
                    glyph::LOCK
                } else {
                    kind_glyph(kind)
                };
                ui.p.icon(icon, 14.0, ix + KIND_W / 2.0, cy, pal.muted);
                let badge = m.assist.pane.toggle_visible(&m.assist.settings)
                    && l.assist_badge(&item.candidate_id, m.assist.pane.marks());
                // With the assistant's badge under it, the size goes up to the title's line, the
                // badge on the reason's: the two never overlap (user findings 2026-12-04).
                let size = if item.size_text.is_empty() {
                    kind_size_text(kind)
                } else {
                    item.size_text.clone()
                };
                let title_y = cy - 8.0;
                ui.p.text_right(
                    Face::Ui,
                    12.0,
                    rr.right() - 8.0,
                    if badge || reason.is_some() {
                        title_y
                    } else {
                        cy
                    },
                    &size,
                    pal.muted,
                );
                let (chip, tone) = if item.kept {
                    (text::CHIP_KEPT, Tone::Outline)
                } else if item.protected {
                    ("Protected", Tone::Outline)
                } else {
                    (item.look.word(), look_tone(item.look))
                };
                let cw = ui.chip_w(chip);
                let chip_x = rr.right() - 8.0 - SIZE_W - CELL_GAP - cw;
                ui.chip(
                    chip_x,
                    if reason.is_some() { title_y } else { cy },
                    chip,
                    tone,
                );
                let tx = ix + KIND_W + CELL_GAP;
                let tw = chip_x - 8.0 - tx;
                // The path in mono 600 12/17, elided, whole in the tip and the name.
                let title = ui.p.elide(Face::Mono, 12.0, &item.title, tw);
                let ink = if item.protected || item.kept {
                    pal.muted
                } else {
                    pal.text
                };
                ui.p.text(Face::Mono, 12.0, tx, title_y, &title, ink, tw);
                let mut why = if item.refused {
                    item.refusal_text.clone()
                } else if item.user_data {
                    format!("{} \u{b7} User data", item.why)
                } else {
                    item.why.clone()
                };
                if badge {
                    let suggested = m
                        .assist
                        .pane
                        .mark(&item.candidate_id)
                        .is_some_and(|mark| mark.suggested);
                    let label = if suggested {
                        "Suggested"
                    } else {
                        purge_ui_model::assist::text::AI_BADGE
                    };
                    let bw = ui.chip_w(label);
                    ui.chip(rr.right() - bw - 8.0, cy + 10.0, label, Tone::Outline);
                    ui.reg(
                        Id("AssistBadge", n),
                        Rect::new(rr.right() - bw - 8.0, cy, bw, 20.0),
                        Role::Text,
                        label,
                        false,
                    );
                    if suggested && reason.is_none() {
                        why.push_str(" · suggested");
                    }
                }
                if let Some(reason) = reason {
                    let top = rr.y + 26.0;
                    let height = ui.p.paragraph_wrapped(
                        Face::Ui,
                        11.5,
                        tx,
                        top,
                        reason_w,
                        reason,
                        pal.text,
                        Wrap::Anywhere,
                    );
                    ui.reg(
                        Id("ItemTickReason", n),
                        within(Rect::new(tx, top, reason_w, height), view),
                        Role::Text,
                        reason,
                        false,
                    );
                } else {
                    let why = ui.p.elide(Face::Ui, 11.5, &why, tw);
                    ui.p.text(Face::Ui, 11.5, tx, cy + 10.0, &why, pal.muted, tw);
                }
            }
        }
    }
    ui.p.restore(old);
    ui.hit_clip = saved;
    ui.scroll_targets(
        first,
        crate::ui::ScrollTarget {
            pane: Pane::Left,
            view,
            offset: off,
            content,
        },
    );

    ui.scrollbar(
        Pane::Left,
        "leftovers-bar",
        Rect::new(view.x, view.y + 2.0, r.right() - 3.0 - view.x, view.h - 4.0),
        content,
        view.h,
        off,
        false,
    );
}

/// A row's right figure when it has no size (mockup: "1 key", "1 task").
fn kind_size_text(kind: ItemKind) -> String {
    match kind {
        ItemKind::RegistryKey => "1 key".to_owned(),
        ItemKind::RegistryValue | ItemKind::RegistryData => "1 value".to_owned(),
        ItemKind::Task => "1 task".to_owned(),
        ItemKind::Service => "1 service".to_owned(),
        ItemKind::FirewallRule => "1 rule".to_owned(),
        ItemKind::Package => "1 package".to_owned(),
        ItemKind::File | ItemKind::Folder | ItemKind::Unknown => String::new(),
    }
}

/// A program's name that does not break inside (UI_TODO 2026-12-04 step 4 item 2): its spaces
/// and hyphens become their no-break forms.
fn unbroken(name: &str) -> String {
    name.replace(' ', "\u{a0}").replace('-', "\u{2011}")
}

/// The evidence pane (mockup `evidence`): the selected item's whole path, its band (with its
/// glyph), user data and preselection, the evidence, Contents and If removed, Open folder and
/// Always keep, and the assistant's entry. It scrolls on its own (audit P1 12).
fn evidence(ui: &mut Ui, m: &Model, v: &mut View, r: Rect) {
    let l = &m.flow.leftovers;
    let pal = ui.pal;
    ui.card(r);
    let x = r.x + 16.0;
    let w = r.w - 32.0;
    let Some(d) = l.detail() else {
        let t = "Select an item to see why Purge thinks it is a leftover.";
        let h =
            ui.p.paragraph(Face::Ui, 13.0, x, r.y + 16.0, w, t, pal.muted);
        ui.reg(
            id("DNone"),
            Rect::new(x, r.y + 16.0, w, h),
            Role::Text,
            t,
            false,
        );
        return;
    };
    let view = r.inset(1.0);
    v.ev_area = view;
    const SCROLL: &str = "leftovers-evidence-scroll";
    let content = ui.measure_scrolled_body(v.ev_scroll, SCROLL, |ui| {
        evidence_body(ui, m, v, &d, r, view, 0.0)
    });
    let off = v.ev_scroll.offset(ui.cx.anim(), SCROLL, content, view.h);
    let old = ui.clip(view);
    let first = ui.ctls.len();
    v.ev_content = evidence_body(ui, m, v, &d, r, view, off);
    ui.hit_clip = None;
    ui.p.restore(old);
    ui.scroll_targets(
        first,
        crate::ui::ScrollTarget {
            pane: Pane::Evidence,
            view,
            offset: off,
            content: v.ev_content,
        },
    );
    ui.scrollbar(
        Pane::Evidence,
        "leftovers-evidence-bar",
        Rect::new(view.x, view.y + 2.0, view.w - 3.0, view.h - 4.0),
        v.ev_content,
        view.h,
        off,
        false,
    );
}

fn evidence_body(
    ui: &mut Ui,
    m: &Model,
    v: &mut View,
    d: &purge_ui_model::leftovers::DetailPane,
    r: Rect,
    view: Rect,
    off: f32,
) -> f32 {
    let l = &m.flow.leftovers;
    let pal = ui.pal;
    let x = r.x + 16.0;
    let w = r.w - 32.0;
    let kind = l
        .selected()
        .and_then(|c| l.item(c))
        .map_or(ItemKind::Unknown, |i| i.kind);
    let top0 = r.y + 14.0;
    let mut y = top0 - off;
    ui.p.text(
        Face::Semibold,
        11.0,
        x,
        y + 8.0,
        "SELECTED ITEM",
        pal.muted,
        w,
    );
    y += 20.0;
    if let Some(title) = &d.title {
        let h =
            ui.p.paragraph(Face::Semibold, 14.0, x, y, w, title, pal.text);
        ui.reg(
            id("DTitle"),
            Rect::new(x, y, w, h),
            Role::Text,
            title,
            false,
        );
        y += h + 4.0;
    }
    let h =
        ui.p.paragraph_wrapped(Face::Mono, 12.0, x, y, w, &d.path, pal.text, Wrap::Anywhere);
    ui.reg(
        id("DPath"),
        Rect::new(x, y, w, h),
        Role::Text,
        &d.path,
        false,
    );
    y += h + 10.0;

    let (band, tone, g) = if d.kept {
        (text::CHIP_KEPT, StatusTone::Outline, glyph::SHIELD)
    } else if d.protected {
        ("Protected", StatusTone::Outline, glyph::LOCK)
    } else {
        (d.look.word(), look_tone(d.look).into(), look_glyph(d.look))
    };
    let mut cx = x;
    let badge = StatusBadge::new(band, tone).glyph(g);
    let cw = status_badge_width(ui.p, badge);
    let band_rect = Rect::new(cx, y, cw, STATUS_BADGE_H);
    draw_status_badge(ui.p, &pal, band_rect, badge, ui.hc);
    ui.reg(id("DBand"), band_rect, Role::Text, band, false);
    cx += cw + 6.0;
    if d.user_data {
        let cw = ui.chip(cx, y + 10.0, "User data", Tone::Bad);
        ui.reg(
            id("DUserData"),
            Rect::new(cx, y, cw, 20.0),
            Role::Text,
            "User data",
            false,
        );
        cx += cw + 6.0;
    }
    let pw = ui.p.measure(Face::Ui, 12.0, d.preselect);
    if cx + pw <= x + w {
        ui.text(
            id("DPreselect"),
            Face::Ui,
            12.0,
            cx,
            y + 10.0,
            d.preselect,
            pal.muted,
            pw + 2.0,
        );
        y += 20.0 + 10.0;
    } else {
        y += 20.0 + 6.0;
        ui.text(
            id("DPreselect"),
            Face::Ui,
            12.0,
            x,
            y + 8.0,
            d.preselect,
            pal.muted,
            w,
        );
        y += 16.0 + 10.0;
    }
    if let Some(refused) = &d.refused {
        let h = ui.p.paragraph(Face::Ui, 12.5, x, y, w, refused, pal.text);
        ui.reg(
            id("DRefused"),
            Rect::new(x, y, w, h),
            Role::Text,
            refused,
            false,
        );
        y += h + 10.0;
    }
    for (index, reason) in d.unticked_reasons.iter().enumerate() {
        let height =
            ui.p.paragraph_wrapped(Face::Ui, 12.5, x, y, w, reason, pal.text, Wrap::Anywhere);
        ui.reg(
            Id("DUntickedReason", index as u32 + 1),
            Rect::new(x, y, w, height),
            Role::Text,
            reason,
            false,
        );
        y += height + 6.0;
    }
    // M4: why Purge does not tick it, and what can be done elsewhere about a report-only row,
    // beside the preselection it explains (above the evidence, so its link is in reach).
    for (k, note) in d.notes.iter().enumerate() {
        let h = ui.p.paragraph(Face::Ui, 12.5, x, y, w, note, pal.text);
        ui.reg(
            Id("DNote", k as u32 + 1),
            Rect::new(x, y, w, h),
            Role::Text,
            note,
            false,
        );
        y += h + 6.0;
    }
    if let Some(hint) = d.hint {
        let h = ui.p.paragraph(Face::Ui, 12.5, x, y, w, hint, pal.text);
        ui.reg(
            id("DHintText"),
            Rect::new(x, y, w, h),
            Role::Text,
            hint,
            false,
        );
        y += h + 4.0;
        if d.hint_uri.is_some() {
            let r = ui.link(id("DHintSettingsLink"), x, y + 4.0, text::OPEN_SETTINGS);
            y = r.bottom() + 6.0;
        }
    }
    // Evidence: one line each, a 7 DIP dot in its colour (mockup `.evi`).
    if !d.evidence.is_empty() {
        ui.p.text(Face::Semibold, 14.0, x, y + 10.0, "Evidence", pal.text, w);
        y += 22.0 + 6.0;
        let top = y;
        let mut all = Vec::new();
        for (k, line) in d.evidence.iter().enumerate() {
            let dot = match line.glyph {
                purge_ui_model::leftovers::EvidenceGlyph::Explicit => ok_ink(&pal),
                purge_ui_model::leftovers::EvidenceGlyph::Note => pal.accent,
                purge_ui_model::leftovers::EvidenceGlyph::Warning => pal.warn,
            };
            let dot = if ui.hc { pal.text } else { dot };
            ui.p.rbox(Rect::new(x + 3.5, y + 5.0, 7.0, 7.0), 3.5, dot);
            let h =
                ui.p.paragraph(Face::Ui, 12.5, x + 18.0, y, w - 18.0, &line.text, pal.text);
            ui.reg(
                Id("DEvidenceLine", k as u32 + 1),
                Rect::new(x, y, w, h),
                Role::Entry("EvidenceList"),
                &line.text,
                false,
            );
            y += h + 7.0;
            all.push(line.text.as_str());
        }
        ui.reg(
            id("DEvidence"),
            Rect::new(x, top, w, (y - top).max(1.0)),
            Role::Text,
            &all.join(" "),
            false,
        );
    }
    y += 4.0;
    ui.divider(x, y, w);
    y += 12.0;
    y = ui.fact(id("DContents"), x, y, 86.0, w, "Contents", &d.contents);
    y = ui.fact(id("DIfRemoved"), x, y, 86.0, w, "If removed", &d.if_removed);
    y = ui.fact(id("DFoundBy"), x, y, 86.0, w, "Found by", &d.found_by);
    if let Some(owner) = &d.owner {
        // "Shared with Mozilla Firefox (x64 en-US)." never breaks inside the name.
        let shown = match owner.strip_prefix(text::SHARED_WITH) {
            Some(name) => format!("{}{}", text::SHARED_WITH, unbroken(name)),
            None => owner.clone(),
        };
        y = ui.fact(id("DOwner"), x, y, 86.0, w, "Shared", &shown);
        if let Some(c) = ui.ctls.last_mut() {
            c.label = owner.clone();
        }
    }
    // Actions wrap within the evidence pane at compact widths.
    let mut ax = x;
    if is_file(kind) {
        let bw = ui.small_button_w("Open folder", Some(glyph::FOLDER_OPEN));
        ui.button(
            id("OpenFolderButton"),
            Rect::new(ax, y, bw, 26.0),
            "Open folder",
            Style::Standard,
            Some(glyph::FOLDER_OPEN),
            true,
        );
        ax += bw + 8.0;
    }
    for (control, label, icon, style) in [
        (
            id("CopyPathButton"),
            "Copy path",
            glyph::COPY,
            Style::Standard,
        ),
        (
            id("KeepAlwaysButton"),
            text::KEEP_ALWAYS,
            glyph::SHIELD,
            Style::Subtle,
        ),
    ] {
        if control == id("KeepAlwaysButton") && !d.can_keep {
            continue;
        }
        let bw = ui.small_button_w(label, Some(icon));
        if ax + bw > x + w {
            ax = x;
            y += 26.0 + 8.0;
        }
        ui.button(
            control,
            Rect::new(ax, y, bw, 26.0),
            label,
            style,
            Some(icon),
            true,
        );
        if control == id("CopyPathButton")
            && let Some((scan, candidate)) = l.scan_identity().zip(l.selected().copied())
        {
            ui.key(control, Key::CopyPath(scan, candidate));
        }
        ax += bw + 8.0;
    }
    y += 26.0 + 12.0;
    if let Some(error) = v.keep_error() {
        y += super::keep_error(ui, x, y, w, error);
    }
    // Keep the question beside its evidence and outside the selection controls.
    if m.assist.pane.toggle_visible(&m.assist.settings)
        && let Some(candidate) = l.selected()
    {
        if let Some(note) = l.assist_note(candidate, m.assist.pane.marks()) {
            let h = ui.p.paragraph(Face::Ui, 12.5, x, y, w, note, pal.text);
            ui.reg(
                id("DAssistNote"),
                Rect::new(x, y, w, h),
                Role::Text,
                note,
                false,
            );
            y += h + 6.0;
            let label = "Read assistant result";
            let bw = ui.button_w(label, Some(glyph::SPARK));
            ui.button(
                id("AssistReadResult"),
                Rect::new(x, y, bw, BUTTON_H),
                label,
                Style::Subtle,
                Some(glyph::SPARK),
                true,
            );
            y += BUTTON_H + 8.0;
        }
        y += super::assist::ask_item(ui, m, v, Rect::new(x, y, w, 0.0), view);
    }
    y + off - top0 + 14.0
}

#[cfg(test)]
mod tests {
    use super::row_fill_state;
    use crate::ui::Id;

    #[test]
    fn row_fill_stays_hot_and_pressed_over_item_tick() {
        let row = Id("Item", 3);
        let tick = Id("ItemTick", 3);
        let other = Id("ItemTick", 4);
        assert_eq!(
            row_fill_state(Some(row), None, row, Some(tick)),
            (true, false)
        );
        assert_eq!(
            row_fill_state(Some(tick), None, row, Some(tick)),
            (true, false)
        );
        assert_eq!(
            row_fill_state(Some(tick), Some(tick), row, Some(tick)),
            (true, true)
        );
        assert_eq!(
            row_fill_state(Some(row), Some(row), row, Some(tick)),
            (true, true)
        );
        // Dragging between row and tick keeps hover fill without showing a misleading pressed
        // fill (releasing over the other control activates neither).
        assert_eq!(
            row_fill_state(Some(tick), Some(row), row, Some(tick)),
            (true, false)
        );
        assert_eq!(
            row_fill_state(Some(row), Some(tick), row, Some(tick)),
            (true, false)
        );
        assert_eq!(
            row_fill_state(Some(other), Some(row), row, Some(tick)),
            (false, false)
        );
        assert_eq!(
            row_fill_state(Some(other), Some(other), row, Some(tick)),
            (false, false)
        );
        assert_eq!(row_fill_state(None, None, row, Some(tick)), (false, false));
    }

    #[test]
    fn group_header_fill_stays_hot_over_group_tick_and_handles_no_tick() {
        let group = Id("Group", 1);
        let tick = Id("GroupTick", 1);
        assert_eq!(
            row_fill_state(Some(group), None, group, Some(tick)),
            (true, false)
        );
        assert_eq!(
            row_fill_state(Some(tick), None, group, Some(tick)),
            (true, false)
        );
        assert_eq!(
            row_fill_state(Some(tick), Some(tick), group, Some(tick)),
            (true, true)
        );
        assert_eq!(
            row_fill_state(Some(group), Some(group), group, Some(tick)),
            (true, true)
        );
        // Cross-press between header and its checkbox stays hot without pressed fill.
        assert_eq!(
            row_fill_state(Some(tick), Some(group), group, Some(tick)),
            (true, false)
        );
        assert_eq!(
            row_fill_state(Some(group), Some(tick), group, Some(tick)),
            (true, false)
        );
        // Tidy-up group has no checkbox.
        assert_eq!(
            row_fill_state(Some(group), None, group, None),
            (true, false)
        );
        assert_eq!(
            row_fill_state(Some(tick), Some(tick), group, None),
            (false, false)
        );
    }
}
