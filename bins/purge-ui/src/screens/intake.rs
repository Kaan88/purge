//! What opens over the Programs page (docs/DESIGN_1_0.md, "Programs and scan intake"; mockup rev 4):
//! the whole-window drop overlay while a file is dragged over the window (TK-13), the
//! dropped-target sheet over the dimmed page body (TK-14 seam), the "Selected programs" dialog,
//! a dialog listing programs to inspect (the Footprint's smaller programs and unknown sizes), and
//! the page's menus (TK-15 glyph rows).

use mdshared_ui::check::TICK;
use mdshared_ui::flyout;
use mdshared_ui::gfx::{Face, Rect};
use mdshared_ui::glyph;
use mdshared_ui::overlay::draw_backdrop_presence;

use purge_ui_model::programs::intake::{self, IntakeMatch};
use purge_ui_model::programs::overview::dialog as sel;

use crate::model::Model;
use crate::ui::{BUTTON_H, Id, Key, Role, Style, Ui, id, within};
use crate::view::{ProgramsModal, View};
use mdshared_ui::controls::display::{
    StatusBadge, StatusTone, draw_status_badge, status_badge_width, status_colors,
};
use mdshared_ui::infobar::{InfoFill, Severity, SeverityColors, severity_colors_with};
use mdshared_ui::overlay::{Sheet, draw_scrim, sheet_card};

/// The drop overlay: over the whole window, title row included, while files are dragged over it
/// and nothing modal is open.
pub fn veil(ui: &mut Ui, v: &View) {
    let pal = ui.pal;
    let (w, h) = ui.size;
    let window = Rect::new(0.0, 0.0, w, h);
    let t = ui.cx.anim().toggle(
        "drop-veil",
        v.file_hover.is_hovering(),
        mdshared_ui::anim::fluent::FADE,
    );
    if t <= 0.0 {
        return;
    }
    ui.p.rbox_a(window, 0.0, pal.page, 0.55 * t);
    let frame = window.inset(10.0);
    let ink = if ui.hc { pal.text } else { pal.accent };
    ui.p.frame_dashed(frame, 10.0, 2.0, 6.0, 4.0, ink);

    let (name, target) = v.drag_target.clone().unwrap_or_default();
    let cw = (w - 80.0).min(560.0);
    let iw = cw - 68.0;
    let title = "Drop to scan for leftovers";
    let text = "A program, a folder or a shortcut, anywhere on the window. Nothing is run and nothing changes until you approve.";
    let th = ui.p.paragraph_height(Face::Ui, 13.0, iw, text);
    let ch = 26.0 + 64.0 + 8.0 + 22.0 + 8.0 + th + 8.0 + 22.0 + 8.0 + 18.0 + 26.0;
    let card = Rect::new((w - cw) / 2.0, (h - ch) / 2.0, cw, ch);
    ui.p.shadow(card, 12.0, pal.dark);
    ui.p.frame(card, 12.0, pal.popup, pal.popup_line);
    let mut y = card.y + 26.0;
    let e = Rect::new(card.cx() - 32.0, y, 64.0, 64.0);
    ui.p.rbox(e, 14.0, if ui.hc { pal.page } else { pal.on });
    ui.p.icon(glyph::DOWNLOAD, 30.0, e.cx(), e.cy(), ink);
    y = e.bottom() + 8.0;
    ui.p.text_center(
        Face::Semibold,
        16.0,
        Rect::new(card.x, y, cw, 22.0),
        title,
        pal.text,
    );
    y += 22.0 + 8.0;
    // Centred like everything else on the card (mockup `.dropveil section{text-align:center}`).
    ui.para_center(Face::Ui, 13.0, card.x + 34.0, y, iw, text, pal.muted);
    y += th + 8.0;
    // The dragged item, and what it resolves to.
    if !name.is_empty() {
        let chip = StatusBadge::new(&name, StatusTone::Outline).glyph(glyph::LINK);
        let chw = status_badge_width(ui.p, chip).min(iw * 0.45);
        let tgt = target.unwrap_or_default();
        let tgw = ui.p.measure(Face::Mono, 12.0, &tgt).min(iw - chw - 26.0);
        let total = chw + if tgt.is_empty() { 0.0 } else { 26.0 + tgw };
        let mut x = card.cx() - total / 2.0;
        draw_status_badge(ui.p, &pal, Rect::new(x, y + 1.0, chw, 20.0), chip, ui.hc);
        x += chw;
        if !tgt.is_empty() {
            ui.p.icon(glyph::FORWARD, 14.0, x + 13.0, y + 11.0, pal.text);
            let shown = ui.p.elide(Face::Mono, 12.0, &tgt, tgw);
            ui.p.text(
                Face::Mono,
                12.0,
                x + 26.0,
                y + 11.0,
                &shown,
                pal.text,
                tgw + 2.0,
            );
        }
    }
    y += 22.0 + 8.0;
    // "Esc cancels", with the key's cap.
    let cap = "Esc";
    let kw = crate::search_bar::keycap_w(ui, cap);
    let rest = " cancels";
    let rw = ui.p.measure(Face::Ui, 12.0, rest);
    let x = (card.cx() - (kw + rw) / 2.0).round();
    // The mockup's `kbd`, as the title bar's search field draws it.
    crate::search_bar::keycap(ui, x, y, cap);
    ui.p.text(Face::Ui, 12.0, x + kw, y + 9.0, rest, pal.muted, rw + 2.0);
    let _ = t;
}

/// What is open over the page, drawn and declared modal.
pub fn modal(ui: &mut Ui, m: &Model, v: &mut View, content: Rect) {
    match v.pmodal.take() {
        Some(ProgramsModal::Selected) => {
            selected(ui, m, v);
            v.pmodal = Some(ProgramsModal::Selected);
        }
        Some(ProgramsModal::Drop(plan)) => {
            sheet(ui, &plan, v.sheet.as_mut(), content);
            v.pmodal = Some(ProgramsModal::Drop(plan));
        }
        Some(ProgramsModal::Programs { title, ids }) => {
            programs(ui, m, v, &title, &ids);
            v.pmodal = Some(ProgramsModal::Programs { title, ids });
        }
        None => {}
    }
}

/// "Selected programs": every ticked program by name, hidden ones marked, each untickable. The
/// list scrolls past 320 (DESIGN_1_0 "Dialogs"): the wheel, the bar, and the keyboard
/// (`PurgeApp::dialog_list_key`) reach every row.
fn selected(ui: &mut Ui, m: &Model, v: &mut View) {
    let pal = ui.pal;
    let targets = m.programs.page.targets();
    let cw = 460.0;
    let th = ui.p.paragraph_height(Face::Ui, 13.0, cw, sel::TEXT);
    let row_h = DIALOG_ROW_H;
    let content = row_h * targets.len() as f32;
    let list_h = content.clamp(row_h, 320.0);
    let ch = super::DIALOG_PAD
        + 24.0
        + 12.0
        + th
        + 12.0
        + list_h
        + super::DIALOG_PAD
        + super::DIALOG_FOOTER;
    let o = super::open_dialog(ui, "programs-selected", cw, ch);
    let x = o.card.x + super::DIALOG_PAD;
    let mut y = o.card.y + super::DIALOG_PAD;
    ui.p.text(Face::Semibold, 20.0, x, y + 12.0, sel::TITLE, pal.text, cw);
    ui.reg(
        id("DialogTitle"),
        Rect::new(x, y, cw, 24.0),
        Role::Text,
        sel::TITLE,
        false,
    );
    y += 24.0 + 12.0;
    ui.p.paragraph(Face::Ui, 13.0, x, y, cw, sel::TEXT, pal.muted);
    ui.reg(
        id("DialogText"),
        Rect::new(x, y, cw, th),
        Role::Text,
        sel::TEXT,
        false,
    );
    y += th + 12.0;
    let list = Rect::new(x - 4.0, y, cw + 8.0, list_h);
    let s = Scrolled::begin(ui, v, "programs-selected-scroll", list, content);
    for (k, t) in targets.iter().enumerate() {
        let ry = s.top + row_h * k as f32;
        let tid = Id("SelectedTick", k as u32);
        let cy = ry + row_h / 2.0;
        ui.tick(tid, x, cy, Some(true), true, &format!("Select {}", t.name));
        ui.key(tid, Key::Program(t.id.clone()));
        let nx = x + TICK + 10.0 + 22.0 + 10.0;
        let chip = t
            .hidden
            .then(|| StatusBadge::new(sel::HIDDEN, StatusTone::Warning));
        let chw = chip.as_ref().map_or(0.0, |c| status_badge_width(ui.p, *c));
        let nw = (x + cw - nx - chw - 8.0).max(40.0);
        let shown = ry + row_h > list.y && ry < list.bottom();
        if shown {
            super::programs::name_tile(
                ui,
                Rect::new(x + TICK + 10.0, cy - 11.0, 22.0, 22.0),
                &t.name,
                &t.publisher,
            );
        }
        let name = ui.p.elide(Face::Ui, 13.0, &t.name, nw);
        ui.text(
            Id("SelectedName", k as u32),
            Face::Ui,
            13.0,
            nx,
            cy,
            &name,
            pal.text,
            nw,
        );
        ui.say_whole(&t.name);
        if let Some(c) = &chip {
            if shown {
                draw_status_badge(
                    ui.p,
                    &pal,
                    Rect::new(x + cw - chw, cy - 10.0, chw, 20.0),
                    *c,
                    ui.hc,
                );
            }
            ui.reg(
                Id("SelectedHidden", k as u32),
                Rect::new(x + cw - chw, cy - 10.0, chw, 20.0),
                Role::Text,
                sel::HIDDEN,
                false,
            );
        }
        // The tick and the whole row are one target.
        if let Some(c) = ui.ctls.iter_mut().rev().find(|c| c.id == tid) {
            c.rect = Rect::new(x - 4.0, ry + 1.0, nx + nw - x + 4.0, row_h - 2.0);
        }
    }
    s.end(ui, v, "programs-selected-bar");
    let can = !targets.is_empty() && (m.sample() || m.programs.view.commands.uninstall_enabled);
    let list = [
        (id("SelectedBack"), sel::BACK, Style::Standard, None, true),
        (
            id("SelectedReview"),
            sel::REVIEW,
            Style::Accent,
            Some(glyph::DELETE),
            can,
        ),
    ];
    let by = o.footer.y + (super::DIALOG_FOOTER - BUTTON_H) / 2.0;
    ui.buttons_right(o.footer.right() - super::DIALOG_PAD, by, &list);
    super::close_dialog(ui, o);
}

/// A row of a dialog's list over Programs.
pub const DIALOG_ROW_H: f32 = 34.0;

/// The scrolled list of a dialog over Programs (`View::pdialog_scroll`), between
/// [`Scrolled::begin`] and [`Scrolled::end`]: every row is drawn and declared at `top` plus its
/// place, the list clips them, and the end brings the ringed row into view, lets the rows take
/// the pointer only where they show, and draws the bar.
struct Scrolled {
    /// Where the first row starts this frame: the list's top less the offset.
    top: f32,
    list: Rect,
    content: f32,
    off: f32,
    clip: (i32, i32, i32, i32),
    first: usize,
}

impl Scrolled {
    fn begin(ui: &mut Ui, v: &mut View, key: &'static str, list: Rect, content: f32) -> Scrolled {
        v.pdialog_area = list;
        v.pdialog_content = content;
        let off = v.pdialog_scroll.offset(ui.cx.anim(), key, content, list.h);
        let clip = ui.clip(list);
        Scrolled {
            top: list.y - off,
            list,
            content,
            off,
            clip,
            first: ui.ctls.len(),
        }
    }

    fn end(self, ui: &mut Ui, v: &mut View, bar: &'static str) {
        let Scrolled {
            list,
            content,
            off,
            clip,
            first,
            ..
        } = self;
        ui.p.restore(clip);
        super::reveal_ringed(ui, first, list, off, &mut v.pdialog_scroll, content);
        for c in &mut ui.ctls[first..] {
            c.rect = within(c.rect, list);
        }
        ui.scrollbar(
            crate::bars::Pane::ProgramsDialog,
            bar,
            Rect::new(list.right() - 4.0, list.y + 4.0, 3.0, list.h - 8.0),
            content,
            list.h,
            off,
            false,
        );
    }
}

/// The dropped-target sheet: the scrim over the page body, the card with the facts, the notice
/// and Cancel / Review scan target… (or Show the program). `model` (TK-14's `Sheet`, opened with
/// the dialog's focus scope) is placed here each frame, so its press rules know the card.
fn sheet(ui: &mut Ui, p: &intake::DropPlan, model: Option<&mut Sheet<Id>>, content: Rect) {
    let pal = ui.pal;
    let area = super::page_rect(content);
    // The scrim and the card's pop on Purge's one 120 ms ease-out (TOOLKIT_ANSWERS TK-14 Final),
    // not the toolkit's 167 ms `fluent::ENTER`.
    let t = ui.cx.anim().value_from(
        "drop-sheet",
        0.0_f32,
        1.0,
        crate::transition::ENTRANCE_MOTION,
    );
    draw_scrim(ui.p, &pal, area, ui.look.radius.min(10.0), t);
    let cw = (area.w - 40.0).min(560.0);
    let iw = cw - 40.0;
    // The mockup's `.fact`: an 86 label column, 10 to the value, 5 between rows; paths in 12
    // mono (`code`).
    let label_w = 86.0 + 10.0;
    let vw = iw - label_w;
    // A shortcut's " · shortcut" is in the UI face after its `code` path (mockup line 454).
    let suffix = p
        .dropped_fact
        .strip_prefix(p.dropped.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("");
    let dropped_mono = if suffix.is_empty() {
        p.dropped_fact.as_str()
    } else {
        p.dropped.as_str()
    };
    let one_line = ui.p.measure(Face::Mono, 12.0, dropped_mono)
        + ui.p.measure(Face::Ui, 12.5, suffix)
        <= vw - 4.0;
    let facts: Vec<(&str, String, bool)> = vec![
        ("Dropped", dropped_mono.to_string(), true),
        ("Resolves to", p.resolves_fact.clone(), p.target.is_some()),
        ("Match", p.match_fact.clone(), false),
        (
            "Folder to scan",
            p.folder.clone().unwrap_or_else(|| "Not chosen".to_string()),
            p.folder.is_some(),
        ),
    ];
    let value_width = |k| if k == 3 { vw - 70.0 } else { vw };
    let fh: Vec<f32> = facts
        .iter()
        .enumerate()
        .map(|(k, (_, v, mono))| {
            let (face, size) = if *mono {
                (Face::Mono, 12.0)
            } else {
                (Face::Ui, 12.5)
            };
            // Measured at the width the row is drawn at, so the next row starts below it.
            let h =
                ui.p.paragraph_height(face, size, value_width(k), v)
                    .max(18.0);
            if k == 0 && !suffix.is_empty() && !one_line {
                h + 18.0
            } else {
                h
            }
        })
        .collect();
    let notice = intake::text::NOTICE;
    let nh =
        ui.p.paragraph_height(Face::Ui, 13.0, iw - 34.0, notice)
            .max(18.0)
            + 18.0;
    let problem_h = p.problem.as_ref().map_or(0.0, |e| {
        ui.p.paragraph_height(Face::Ui, 13.0, iw - 34.0, e)
            .max(18.0)
            + 18.0
            + 12.0
    });
    let choices = match &p.matched {
        IntakeMatch::Several(list) => list.len(),
        _ => 0,
    };
    let ch = 18.0
        + 24.0
        + 12.0
        + fh.iter().map(|h| h + 5.0).sum::<f32>()
        + 12.0
        + problem_h
        + choices as f32 * 34.0
        + nh
        + 12.0
        + BUTTON_H
        + 18.0;
    let card = match model {
        Some(s) => {
            s.place(area, cw, ch);
            s.card()
        }
        None => sheet_card(area, cw, ch),
    };
    let dy = 8.0 * (1.0 - t);
    let card = Rect::new(card.x, card.y + dy, card.w, card.h);
    ui.modal = true;
    flyout::draw_card(ui.p, &pal, card);
    let x = card.x + 20.0;
    let mut y = card.y + 18.0;
    ui.p.icon(glyph::DOWNLOAD, 18.0, x + 9.0, y + 12.0, pal.text);
    ui.p.text(
        Face::Semibold,
        16.0,
        x + 26.0,
        y + 12.0,
        p.heading,
        pal.text,
        iw - 26.0,
    );
    ui.reg(
        id("DialogTitle"),
        Rect::new(x, y, iw, 24.0),
        Role::Text,
        p.heading,
        false,
    );
    y += 24.0 + 12.0;
    for (k, (label, value, mono)) in facts.iter().enumerate() {
        ui.p.text(Face::Ui, 12.5, x, y + 9.0, label, pal.muted, 86.0);
        let (face, size) = if *mono {
            (Face::Mono, 12.0)
        } else {
            (Face::Ui, 12.5)
        };
        let vx = x + label_w;
        let room = value_width(k);
        let h = if k == 0 && !suffix.is_empty() {
            if one_line {
                let pw = ui.p.text(face, size, vx, y + 9.0, value, pal.text, room);
                ui.p.text(
                    Face::Ui,
                    12.5,
                    vx + pw,
                    y + 9.0,
                    suffix,
                    pal.text,
                    room - pw,
                );
                18.0
            } else {
                let h =
                    ui.p.paragraph(face, size, vx, y, room, value, pal.text)
                        .max(18.0);
                ui.p.text(
                    Face::Ui,
                    12.5,
                    vx,
                    y + h + 9.0,
                    suffix.trim_start(),
                    pal.text,
                    room,
                );
                h + 18.0
            }
        } else {
            ui.p.paragraph(face, size, vx, y, room, value, pal.text)
                .max(18.0)
        };
        let said = if k == 0 {
            p.dropped_fact.as_str()
        } else {
            value.as_str()
        };
        let fid = Id("SheetFact", k as u32);
        ui.reg(
            fid,
            Rect::new(vx, y, room, h),
            Role::Text,
            &format!("{label}: {said}"),
            false,
        );
        if k == 3 {
            // Change…: pick the folder (a broad one is refused in place).
            let lx = vx + room.min(ui.p.measure(face, size, value) + 8.0);
            ui.link(id("SheetChange"), lx, y - 2.0, "Change\u{2026}");
        }
        y += fh[k] + 5.0;
    }
    y += 12.0;
    if let Some(e) = &p.problem {
        y = notice_box(ui, id("SheetProblem"), x, y, iw, e, true) + 12.0;
    }
    if let IntakeMatch::Several(list) = &p.matched {
        for (k, (pid, name)) in list.iter().enumerate() {
            let cid = Id("SheetChoice", k as u32);
            let r = Rect::new(x, y, iw, 30.0);
            ui.reg(cid, r, Role::Item(false), name, true);
            ui.key(cid, Key::Program(pid.clone()));
            if ui.hot(cid) {
                ui.p.rbox(r, 5.0, pal.hover);
            }
            ui.p.text(Face::Ui, 13.0, x + 10.0, r.cy(), name, pal.text, iw - 20.0);
            ui.ring(cid, r, 5.0);
            y += 34.0;
        }
    }
    y = notice_box(ui, id("SheetNotice"), x, y, iw, notice, false) + 12.0;
    let can = p.can_continue();
    let list = [
        (id("SheetCancel"), "Cancel", Style::Standard, None, true),
        (
            id("SheetPrimary"),
            p.primary(),
            Style::Accent,
            Some(glyph::SEARCH),
            can,
        ),
    ];
    ui.buttons_right(card.right() - 20.0, y, &list);
    ui.modal = false;
}

/// The mockup's `.notice`: the information fill with its glyph (warn for a problem).
fn notice_box(ui: &mut Ui, nid: Id, x: f32, y: f32, w: f32, text: &str, warn: bool) -> f32 {
    let pal = ui.pal;
    let h =
        ui.p.paragraph_height(Face::Ui, 13.0, w - 34.0, text)
            .max(18.0)
            + 18.0;
    let r = Rect::new(x, y, w, h);
    let tone = if warn {
        StatusTone::Warning
    } else {
        StatusTone::Info
    };
    // TK-25: an Information notice takes the mockup's fixed fill; `status_colors` has no choice.
    let SeverityColors { fill, line, ink } = if warn {
        status_colors(&pal, tone, ui.hc)
    } else {
        severity_colors_with(Severity::Info, &pal, ui.hc, InfoFill::Fixed)
    };
    ui.p.frame(r, 5.0, fill, line);
    ui.p.icon(
        if warn { glyph::WARN } else { glyph::INFO },
        15.0,
        x + 12.0 + 7.5,
        y + 9.0 + 9.0,
        ink,
    );
    ui.p.paragraph(Face::Ui, 13.0, x + 34.0, y + 9.0, w - 46.0, text, pal.text);
    ui.reg(nid, r, Role::Text, text, false);
    y + h
}

/// A dialog listing programs to inspect: the Footprint's "N smaller programs" or the programs
/// whose size is not measured. A row inspects its program and closes the dialog. The list
/// scrolls past 360, as "Selected programs"' does.
fn programs(ui: &mut Ui, m: &Model, v: &mut View, title: &str, ids: &[purge_model::ProgramId]) {
    let pal = ui.pal;
    let pr = &m.programs;
    let cw = 420.0;
    let row_h = DIALOG_ROW_H;
    let rows: Vec<(&purge_model::ProgramId, usize)> = ids
        .iter()
        .filter_map(|pid| pr.index_of(pid).map(|i| (pid, i)))
        .collect();
    let content = row_h * rows.len() as f32;
    let list_h = content.clamp(row_h, 360.0);
    let ch = super::DIALOG_PAD + 24.0 + 12.0 + list_h + super::DIALOG_PAD + super::DIALOG_FOOTER;
    let o = super::open_dialog(ui, "programs-list", cw, ch);
    let x = o.card.x + super::DIALOG_PAD;
    let mut y = o.card.y + super::DIALOG_PAD;
    ui.p.text(Face::Semibold, 20.0, x, y + 12.0, title, pal.text, cw);
    ui.reg(
        id("DialogTitle"),
        Rect::new(x, y, cw, 24.0),
        Role::Text,
        title,
        false,
    );
    y += 24.0 + 12.0;
    let list = Rect::new(x - 4.0, y, cw + 8.0, list_h);
    let s = Scrolled::begin(ui, v, "programs-list-scroll", list, content);
    for (k, (pid, i)) in rows.iter().enumerate() {
        let g = &pr.all[*i];
        let r = Rect::new(x - 4.0, s.top + row_h * k as f32, cw + 8.0, row_h - 2.0);
        let lid = Id("ListItem", k as u32);
        let said = if g.size.is_empty() {
            g.name.clone()
        } else {
            format!("{}, {}", g.name, g.size)
        };
        ui.reg(lid, r, Role::Item(false), &said, true);
        ui.key(lid, Key::Program((*pid).clone()));
        if r.bottom() < list.y || r.y > list.bottom() {
            continue;
        }
        if ui.hot(lid) {
            ui.p.rbox(r, 5.0, pal.hover);
        }
        super::programs::icon_tile(
            ui,
            Rect::new(r.x + 6.0, r.cy() - 11.0, 22.0, 22.0),
            g,
            false,
        );
        let sw = ui.p.measure(Face::Ui, 12.5, &g.size);
        ui.p.text(
            Face::Ui,
            13.0,
            r.x + 38.0,
            r.cy(),
            &g.name,
            pal.text,
            r.w - 60.0 - sw,
        );
        ui.p.text(
            Face::Ui,
            12.5,
            r.right() - 8.0 - sw,
            r.cy(),
            &g.size,
            pal.muted,
            sw + 2.0,
        );
        ui.ring(lid, r, 5.0);
    }
    s.end(ui, v, "programs-list-bar");
    let list = [(id("ListClose"), "Close", Style::Standard, None, true)];
    let by = o.footer.y + (super::DIALOG_FOOTER - BUTTON_H) / 2.0;
    ui.buttons_right(o.footer.right() - super::DIALOG_PAD, by, &list);
    super::close_dialog(ui, o);
}

/// The open menu, over everything (`app::open_menu` made it).
pub fn menu(ui: &mut Ui, v: &mut View) {
    let pal = ui.pal;
    let (w, h) = ui.size;
    if let Some(pm) = &mut v.menu {
        pm.menu.set_high_contrast(ui.hc);
        let window = Rect::new(0.0, 0.0, w, h);
        pm.menu.place_in(ui.p, window);
        pm.menu.draw_in(ui.p, &pal, window);
    }
    let _ = draw_backdrop_presence;
}
