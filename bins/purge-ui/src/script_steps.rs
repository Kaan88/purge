//! The steps of `--script`: what is done and what is checked, in order.

use std::collections::HashSet;

use mdshared_ui::a11y::{self, accesskit};
use mdshared_ui::controls::display::{STATUS_BADGE_H, draw_status_badge, status_badge_width};
use mdshared_ui::gfx::{Face, Painter, Rect, Rgb, rgb};
use mdshared_ui::host::{App, Button, Cx, Event, WHEEL_LINE};
use mdshared_ui::keys::KeyName;
use mdshared_ui::timeline;

use std::time::Duration;

use crate::app::PurgeApp;
use crate::look::{Choice, Preset, ThemeChoice};
use purge_ui_model::leftovers::{GroupKind, LeftoverItem, LeftoversPhase, text as ltext};

use crate::model::{Dest, Page, SortKey, Tab};
use crate::script::{CTRL, NONE, SHIFT, Step};
use crate::ui::{BUTTON_H, Id, Role, id};

mod context_copy;
mod field_input;
pub(crate) mod layout;
mod program_identity;
mod scroll_review;
mod scroll_state;
pub(crate) use field_input::field_selection_frame;

const LIST: Id = Id("ProgramList", 0);

/// B1's long command: the interactive one, and with " /SILENT" the quiet one.
const LONG_COMMAND: &str = r#""C:\Program Files (x86)\Some Vendor\Some Application\unins000.exe""#;

/// The confirmation's command as the last frame declared it: its whole text, and its height.
fn shown_command(app: &PurgeApp) -> (String, f32) {
    app.ctl(id("CommandText"))
        .map(|c| (c.label.clone(), c.rect.h))
        .unwrap_or_default()
}

fn nothing(_: &mut PurgeApp, _: &mut Cx<'_, ()>) {}

fn ok(_: &PurgeApp) -> Result<String, String> {
    Ok("drawn".to_string())
}

fn want(cond: bool, what: impl Into<String>) -> Result<(), String> {
    if cond { Ok(()) } else { Err(what.into()) }
}

fn ime_focus_is(app: &PurgeApp, control: Id, enabled: bool) -> Result<(), String> {
    want(
        app.focus.is_focused(control) && app.script_ime_focus.is_some() == enabled,
        format!(
            "expected IME permission {enabled} at {}, got focus {:?} and IME {:?}",
            control.author(),
            app.focus.focused(),
            app.script_ime_focus,
        ),
    )
}

fn has_id(app: &PurgeApp, i: Id) -> Result<(), String> {
    want(app.ctl(i).is_some(), format!("no control {}", i.author()))
}

fn has(app: &PurgeApp, name: &'static str) -> Result<(), String> {
    want(app.ctl(id(name)).is_some(), format!("no control {name}"))
}

/// The name of the control `i` the last frame declared, or "".
fn label_of_id(app: &PurgeApp, i: Id) -> String {
    app.ctl(i).map(|c| c.label.clone()).unwrap_or_default()
}

/// The middle of row `row` of the programs list, as the last frame drew it.
fn row_middle(app: &PurgeApp, row: usize) -> (f32, f32) {
    let l = &app.view.list;
    let r = l.rows().rect(l.area, row);
    (r.x + 220.0, r.cy())
}

/// The scrollbar `pane` the last frame drew on the page shown, its track and thumb.
fn page_bar(
    app: &PurgeApp,
    pane: crate::bars::Pane,
) -> Option<(
    crate::bars::Drawn,
    (mdshared_ui::gfx::Rect, mdshared_ui::gfx::Rect),
)> {
    let d = app.bars_drawn.iter().rev().find(|d| d.pane == pane)?;
    Some((*d, d.bars.0?))
}

/// A press of `button` at `x, y` after a move there, as the host sends it.
fn press_at(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, x: f32, y: f32, button: Button) {
    app.event(cx, Event::PointerMove { x, y });
    app.event(
        cx,
        Event::Press {
            x,
            y,
            button,
            clicks: 1,
        },
    );
}

fn release_at(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, x: f32, y: f32) {
    app.event(
        cx,
        Event::Release {
            x,
            y,
            button: Button::Left,
        },
    );
}

/// The window loses the focus and gets it back: what was held is let go, and a run of clicks
/// ends, so the next press is a single click whatever the step before pressed.
fn refocus(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
    app.event(cx, Event::Focus(false));
    app.event(cx, Event::Focus(true));
}

/// Replaces the search field's text by typing, with the keyboard in it.
fn retype_search(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, text: &str) {
    app.focus_filter();
    app.press_key(cx, KeyName::Char('a'), CTRL);
    app.type_text(cx, text);
}

/// The search field's text and its selection.
fn search_said(app: &PurgeApp) -> (String, String) {
    (
        app.view.search.text().to_string(),
        app.view.search.selected_text().to_string(),
    )
}

/// A query far too long for the search field, for its edge scroll.
const LONG_QUERY: &str = "a query far too long for the search field so that its start scrolls out of \
                          sight on the left and a drag past the left end has to bring it back again";

/// Selects `row` alone: the selection is emptied, then the row is clicked. A click adds to the
/// selection (2026-12-02), and most steps want one program picked, as a first click picks it.
fn click_row(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, row: usize) {
    app.model.programs.sel_mut().clear();
    click_row_adding(app, cx, row);
}

/// A plain click on `row`, as the user makes it: the row joins the selection, or leaves it when
/// it was in. The row is brought wholly into view first, as the user scrolls to a row before
/// clicking it (at 1080 x 700 "Needs attention" pushes row 6 below the list's bottom). A jump,
/// not the list's glide, so the click lands where the row is.
fn click_row_adding(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, row: usize) {
    app.view.list.jump_reveal(row);
    let (x, y) = row_middle(app, row);
    app.click_at(cx, x, y);
}

/// Opens a menu of the Programs page from its button (a click) and chooses the row that says
/// `label` with the keyboard, as a user does: the arrows to it, then Enter. False when there is
/// no such row or it is disabled.
fn menu_pick(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, button: Id, label: &str) -> bool {
    app.click(cx, button);
    let Some(at) = app
        .view
        .menu
        .as_ref()
        .and_then(|m| m.menu.items.iter().position(|i| i.label == label))
    else {
        return false;
    };
    for _ in 0..12 {
        let on = app.view.menu.as_ref().and_then(|m| m.menu.hover);
        if on == Some(at) {
            break;
        }
        app.press_key(cx, KeyName::Down, NONE);
    }
    if app.view.menu.as_ref().and_then(|m| m.menu.hover) != Some(at) {
        app.press_key(cx, KeyName::Escape, NONE);
        return false;
    }
    app.press_key(cx, KeyName::Enter, NONE);
    true
}

/// Presses Tab until the focus comes round again, and returns the controls it stopped on.
fn tab_round(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, shift: bool) -> Vec<Id> {
    let mut seen = Vec::new();
    for _ in 0..200 {
        let mods = if shift { SHIFT } else { NONE };
        app.press_key(cx, KeyName::Tab, mods);
        match app.focus.focused() {
            Some(f) if seen.contains(&f) => break,
            Some(f) => seen.push(f),
            None => break,
        }
    }
    seen
}

fn focusable(app: &PurgeApp, modal: bool) -> HashSet<Id> {
    app.ctls
        .iter()
        .filter(|c| c.focusable && c.modal == modal)
        .map(|c| c.id)
        .collect()
}

/// The cleanup named `name` as the History strip's point.
fn session_point(app: &PurgeApp, name: &str) -> Option<usize> {
    app.view
        .hist
        .tl
        .points()
        .iter()
        .position(|p| p.title == name)
}

/// The middle of the visible part of point `i`'s column, as the last frame drew it.
fn point_middle(app: &PurgeApp, i: usize) -> Option<(f32, f32)> {
    let l = app.view.hist.layout?;
    let r = a11y::clip(l.parts(i).column, l.strip)?;
    let r = a11y::clip(r, app.view.page_area)?;
    (r.w > 8.0).then(|| (r.cx(), r.cy()))
}

fn history_whole_columns(app: &PurgeApp) -> Result<(), String> {
    let l = app.view.hist.layout.ok_or("no strip")?;
    for (name, width) in [
        ("offset", l.offset),
        ("drawn offset", l.shown),
        ("strip", l.strip.w),
    ] {
        let columns = width / l.column_w;
        want(
            (columns - columns.round()).abs() < 0.001,
            format!("{name} is {width} DIP ({columns} columns)"),
        )?;
    }
    Ok(())
}

fn history_pan_partway(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) -> Option<(f32, f32)> {
    let l = app.view.hist.layout?;
    let (x, y) = (l.strip.cx(), l.strip.cy());
    let dx = l.column_w * if l.can_earlier { 0.75 } else { -0.75 };
    let selected = app.view.hist.tl.selected();
    app.event(cx, Event::PointerMove { x, y });
    app.event(
        cx,
        Event::Press {
            x,
            y,
            button: Button::Left,
            clicks: 1,
        },
    );
    app.event(cx, Event::PointerMove { x: x + dx, y });
    let offset = app.view.hist.tl.scroll_area().offset().0 as f32;
    let columns = offset / l.column_w;
    app.note = format!(
        "{}|{}|{}",
        l.offset,
        offset,
        (columns - columns.round()).abs() > 0.01 && selected == app.view.hist.tl.selected(),
    );
    Some((x + dx, y))
}

fn history_pan_snapped(app: &PurgeApp) -> Result<String, String> {
    let (offsets, partial) = app.note.rsplit_once('|').unwrap_or_default();
    want(
        partial == "true",
        "the held drag panned partway into a column",
    )?;
    let (before, during) = offsets.split_once('|').unwrap_or_default();
    let l = app.view.hist.layout.ok_or("no strip")?;
    want(
        before
            .parse::<f32>()
            .is_ok_and(|offset| ((l.offset - offset).abs() - l.column_w).abs() < 0.01),
        format!(
            "the drag moved from {before} to {during} and settled at {}",
            l.offset
        ),
    )?;
    want(
        app.view.hist.tl.pressed() == timeline::Hit::Nothing,
        "the timeline let go of the press",
    )?;
    history_whole_columns(app)?;
    for i in l.visible() {
        let title = l.parts(i).title;
        want(
            title.x >= l.strip.x - 0.01 && title.right() <= l.strip.right() + 0.01,
            format!("the viewport cuts the title in column {i}"),
        )?;
    }
    Ok(format!(
        "offset {before} to {during}, settled at {}",
        l.offset
    ))
}

pub(crate) fn history_contrast_frame(app: &PurgeApp, p: &mut Painter) -> Result<String, String> {
    let l = app.view.hist.layout.ok_or("no strip")?;
    let i = app.view.hist.tl.selected().ok_or("no selected point")?;
    let point = l.parts(i);
    let bar = app.ctl(Id("StorageBar", 1)).ok_or("no storage bar")?.rect;
    let viewport = app.view.page_area;
    let session = app.model.history.page.selected().ok_or("no cleanup")?;
    let badge = crate::screens::history::history_badge(session, true);
    want(
        badge.label() == "Available",
        "the sample cleanup is available",
    )?;
    let chip_w = status_badge_width(p, badge);
    let pixel = |x: f32, y: f32| -> Option<Rgb> {
        if !viewport.contains(x, y) {
            return None;
        }
        let (x, y) = (
            (x * p.scale).floor() as usize,
            (y * p.scale).floor() as usize,
        );
        let stride = p.bmp.width as usize;
        if x >= stride || y >= p.bmp.height as usize {
            return None;
        }
        let at = (y * stride + x) * 4;
        Some([p.bmp.pixels[at + 2], p.bmp.pixels[at + 1], p.bmp.pixels[at]])
    };
    // Sample inside the solid part of each outline, away from the rounded corners.
    let top_pixel = |y: f32| ((y * p.scale).round() + 0.5) / p.scale;
    let pal = app.pal;
    want(
        pixel(point.column.cx(), point.column.y + 1.0) == Some(pal.accent),
        "the selected column has an accent outline",
    )?;
    want(
        pixel(bar.cx(), top_pixel(bar.y)) == Some(pal.text)
            && pixel(bar.cx(), bar.cy()) == Some(pal.page),
        "the stackbar outlines the bare track in the text colour",
    )?;
    want(
        pixel(point.chip.cx(), top_pixel(point.chip.y)) == Some(pal.text),
        "the status chip has a text-colour outline",
    )?;
    let glyph_x = point.chip.cx() - chip_w / 2.0 + 14.0;
    // The selected sample's undo glyph sits in the chip before its text.
    let has_glyph = (-4..=4).any(|dy| {
        (-4..=4).any(|dx| {
            pixel(glyph_x + dx as f32, point.chip.cy() + dy as f32)
                .is_some_and(|ink| ink != pal.page)
        })
    });
    want(has_glyph, "the Available chip keeps its undo glyph")?;

    // Exercise the normal-contrast painter off screen with a non-default accent.
    let mut bmp = p.bmp.clone();
    bmp.width = 160;
    bmp.height = 24;
    bmp.pixels = vec![0; 160 * 24 * 4];
    let mut probe = Painter::new(&mut bmp, p.gfx, 1.0);
    let rect = Rect::new(
        2.0,
        2.0,
        status_badge_width(&mut probe, badge),
        STATUS_BADGE_H,
    );
    // Inside the fill, in the padding after the label.
    let at = (rect.cy() as usize * 160 + rect.right() as usize - 5) * 4;
    for (mut pal, expected) in [
        (mdshared_ui::theme::LIGHT, 0xeef5fc),
        (mdshared_ui::theme::DARK, 0x1b2a33),
    ] {
        pal.accent = rgb(0x8764b8);
        draw_status_badge(&mut probe, &pal, rect, badge, false);
        let pixel = &probe.bmp.pixels[at..at + 3];
        want(
            [pixel[2], pixel[1], pixel[0]] == rgb(expected),
            format!("the Available chip keeps the fixed Information fill #{expected:06X}"),
        )?;
    }
    Ok("high-contrast chip, storage bar and selected column outlined, fixed Information fills verified".into())
}

/// The History page scrolled to its top, or to its end, as a user scrolls to what the next
/// step clicks: a control in the pane under the fold is not under the pointer until then.
fn history_scroll(app: &mut PurgeApp, end: bool) {
    let v = &mut app.view;
    let to = if end {
        (v.page_content - v.page_area.h).max(0.0)
    } else {
        0.0
    };
    v.page_scroll.jump_to(to, v.page_content, v.page_area.h);
}

fn history_top(app: &mut PurgeApp, _: &mut Cx<'_, ()>) {
    history_scroll(app, false);
}

fn history_end(app: &mut PurgeApp, _: &mut Cx<'_, ()>) {
    history_scroll(app, true);
}

fn delete_choice_fits(app: &PurgeApp) -> Result<String, String> {
    let raw = app
        .view
        .delete_choice_rect
        .ok_or("no uncut choice bounds")?;
    let viewport = app.view.page_area;
    want(
        raw.y >= viewport.y - 0.1 && raw.bottom() <= viewport.bottom() + 0.1,
        format!("whole choice {raw:?} fits inside {viewport:?}"),
    )?;
    let choice = app
        .ctl(id("DeleteNowFlyout"))
        .ok_or("no delete choice")?
        .rect;
    let widget = |name| app.ctl(id(name)).ok_or_else(|| format!("missing {name}"));
    let go = widget("FlyoutContinue")?;
    let cancel = widget("FlyoutCancel")?;
    let check = widget("AlsoBackups")?;
    let show = |r: mdshared_ui::gfx::Rect| a11y::clip(r, choice) == Some(r);
    want(
        go.label == purge_ui_model::vault::text::CONTINUE_TO_PROMPT
            && cancel.label == "Cancel"
            && go.rect.h >= crate::ui::BUTTON_H - 0.1
            && (cancel.rect.h - crate::ui::BUTTON_H).abs() < 0.1
            && show(go.rect)
            && show(cancel.rect)
            && a11y::clip(go.rect, cancel.rect).is_none(),
        format!(
            "both buttons fit in {choice:?}: {:?} and {:?}",
            go.rect, cancel.rect
        ),
    )?;
    want(
        check.rect.w > 160.0
            && check.rect.h >= 20.0
            && check.focusable
            && check.label == purge_ui_model::vault::text::ALSO_BACKUPS_TEXT
            && show(check.rect)
            && a11y::clip(check.rect, go.rect).is_none(),
        format!("full label target in {choice:?}: {:?}", check.rect),
    )?;
    let sidebar = if look(app).rail_icons {
        "collapsed"
    } else {
        "expanded"
    };
    Ok(format!(
        "both buttons and the warning fit with the sidebar {sidebar}"
    ))
}

fn toggle_delete_choice_sidebar(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
    app.click(cx, crate::screens::NAV_COLLAPSE);
}

fn delete_choice_other_sidebar(app: &PurgeApp) -> Result<String, String> {
    want(
        look(app).rail_icons != starts_collapsed(app),
        "the sidebar is in the opposite state from the walk's default",
    )?;
    delete_choice_fits(app)
}

fn restore_delete_choice_sidebar(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
    toggle_delete_choice_sidebar(app, cx);
    // The later shell walk starts with no saved sidebar choice.
    app.model.prefs.sidebar_icons = None;
}

fn click_backup_label(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
    if let Some(check) = app.ctl(id("AlsoBackups")) {
        let x = check.rect.x + 65.0;
        let y = check.rect.y + 10.0;
        app.click_at(cx, x, y);
    }
}

pub(crate) fn delete_outline_frame(app: &PurgeApp, p: &Painter) -> Option<Result<String, String>> {
    let id = app.focus.focused()?;
    if !matches!(id.0, "AlsoBackups" | "DeleteAfterBox") || !app.focus.ring_visible(id) {
        return None;
    }
    let r = app.ctl(id)?.rect;
    let ink = app.pal.accent;
    let near = |x: f32, y: f32| {
        let x = (x * p.scale).floor() as i32;
        let y = (y * p.scale).floor() as i32;
        (-1..=1).any(|dy| {
            (-1..=1).any(|dx| {
                let (x, y) = (x + dx, y + dy);
                if x < 0 || y < 0 || x >= p.bmp.width as i32 || y >= p.bmp.height as i32 {
                    return false;
                }
                let at = (y as usize * p.bmp.width as usize + x as usize) * 4;
                p.bmp.pixels[at..at + 3] == [ink[2], ink[1], ink[0]]
            })
        })
    };
    // The toolkit ring is centred 2 DIP outside the target. Sample the label end and both
    // horizontal edges, away from the box, text and rounded corners.
    Some(
        want(
            near(r.right() + 2.0, r.cy())
                && near(r.right() - 16.0, r.y - 2.0)
                && near(r.right() - 16.0, r.bottom() + 2.0),
            format!("the painted focus outline encloses the label in {r:?}"),
        )
        .map(|()| "the painted focus outline encloses the whole checkbox label".into()),
    )
}

/// Samples the painted row or group-header background while the pointer rests on its checkbox
/// (`ItemTick` / `GroupTick`), verifying the row fill stays lit (`pal.hover`) with no hover
/// flicker between the row and its tick.
pub(crate) fn leftovers_hover_frame(app: &PurgeApp, p: &Painter) -> Option<Result<String, String>> {
    let hover = app.hover?;
    let (row_id, sample_dx) = match hover.0 {
        // Item row has a 34 DIP empty left margin before the checkbox (`8 + COL + CELL_GAP`).
        "ItemTick" => (Id("Item", hover.1), 15.0),
        // Group header has an 11 DIP blank gap between the chevron (`x+24`) and tick (`x+35`).
        "GroupTick" => (Id("Group", hover.1), 29.5),
        _ => return None,
    };
    let row = app.ctl(row_id)?;
    if row.role == Role::Item(true) || row.rect.w < 40.0 || row.rect.h < 24.0 {
        return None;
    }
    let sx = ((row.rect.x + sample_dx) * p.scale).floor() as i32;
    let sy = (row.rect.cy() * p.scale).floor() as i32;
    if sx < 0 || sy < 0 || sx >= p.bmp.width as i32 || sy >= p.bmp.height as i32 {
        return Some(Err(format!(
            "hover sample ({sx}, {sy}) out of bounds for {hover:?}"
        )));
    }
    let at = (sy as usize * p.bmp.width as usize + sx as usize) * 4;
    let got = [p.bmp.pixels[at + 2], p.bmp.pixels[at + 1], p.bmp.pixels[at]];
    let want_rgb = app.pal.hover;
    Some(
        want(
            got == want_rgb,
            format!(
                "hovering {hover:?} painted row {row_id:?} pixel {got:?}, expected pal.hover {want_rgb:?}"
            ),
        )
        .map(|()| format!("hovering {hover:?} kept row {row_id:?} fill at pal.hover")),
    )
}

fn delete_outline_step(name: &'static str, checkbox: Id) -> Step {
    // Each of these ids has one focus stop. Key use shows the ring without toggling the option.
    let act: fn(&mut PurgeApp, &mut Cx<'_, ()>) = if checkbox == id("AlsoBackups") {
        |app: &mut PurgeApp, _: &mut Cx<'_, ()>| {
            app.focus.focus(id("AlsoBackups"));
            app.focus.key_used();
        }
    } else {
        |app: &mut PurgeApp, _: &mut Cx<'_, ()>| {
            app.focus.focus(id("DeleteAfterBox"));
            app.focus.key_used();
        }
    };
    Step {
        name,
        act,
        check: |app| {
            app.delete_outline_check
                .clone()
                .ok_or("no painted checkbox focus outline")?
        },
        settle: 250,
        early: false,
    }
}

fn quarantine_review_inert(app: &PurgeApp) -> bool {
    app.ctl(id("BarReview")).is_some_and(|c| c.disabled)
        && app.model.page == Page::Quarantine
        && app.model.history.page.busy()
        && !app.model.quarantine.page.busy()
        && !app.model.flow.dialog_open()
}

pub(crate) fn quarantine_review_bounds(
    app: &PurgeApp,
    p: &mut Painter,
) -> Option<Result<(), String>> {
    use mdshared_ui::infobar::{InfoBar, OVERFLOW_ID, Severity};
    use purge_ui_model::vault::VaultBarAction;

    let review = app.ctl(id("BarReview")).filter(|ctl| ctl.disabled)?;
    let (i, model) = app
        .model
        .quarantine
        .page
        .bars()
        .into_iter()
        .enumerate()
        .find(|(_, bar)| bar.action == Some(VaultBarAction::Review))?;
    let rect = app.ctl(Id("InfoBarHost", i as u32))?.rect;
    let mut bar = InfoBar::new(Severity::Warning, &model.title, &model.message)
        .action(0, VaultBarAction::Review.text());
    bar.set_action_enabled(0, false);
    let review_rect = bar
        .action_rect(p, rect, 0)
        .map(|r| crate::ui::within(r, rect));
    if review_rect != Some(review.rect) || bar.action_rect(p, rect, OVERFLOW_ID).is_some() {
        return Some(Err(
            "the single disabled Review action has unexpected bounds".into(),
        ));
    }

    // Add an overflowed copy of Review to exercise the disabled overflow button's bounds.
    let mut overflow = bar
        .action(1, VaultBarAction::Review.text())
        .overflow_after(1);
    overflow.set_action_enabled(1, false);
    let overflow_rect = overflow
        .action_rect(p, rect, OVERFLOW_ID)
        .map(|r| crate::ui::within(r, rect));
    Some(want(
        overflow_rect.is_some_and(|r| r.w > 0.0 && r.h > 0.0)
            && overflow.action_rect(p, rect, 1).is_none()
            && !overflow.action_enabled(OVERFLOW_ID),
        "a disabled overflow button has visible bounds and its hidden action has none",
    ))
}

/// Finds a point in the header button and the raw timeline layout, where the page clips it away.
fn history_header_overlap(app: &PurgeApp) -> Result<(f32, f32), String> {
    let button = app.ctl(id("CheckInterrupted")).ok_or("no header button")?;
    let l = app.view.hist.layout.ok_or("no strip")?;
    let x = button.rect.cx();
    let y = button
        .rect
        .cy()
        .clamp(l.strip.y + 1.0, l.strip.bottom() - 1.0);
    want(
        button.rect.contains(x, y)
            && !app.view.page_area.contains(x, y)
            && l.hit(x, y) != timeline::Hit::Nothing,
        format!(
            "the header button must overlap the clipped strip {:?}",
            l.strip
        ),
    )?;
    Ok((x, y))
}

/// A step that only scrolls: a frame later the controls are where the next step clicks.
fn scroll_step(name: &'static str, act: fn(&mut PurgeApp, &mut Cx<'_, ()>)) -> Step {
    Step {
        name,
        act,
        check: ok,
        settle: 200,
        early: false,
    }
}

fn page_step(name: &'static str, act: fn(&mut PurgeApp, &mut Cx<'_, ()>)) -> Step {
    Step {
        name,
        act,
        check: ok,
        settle: 700,
        early: false,
    }
}

pub fn steps() -> Vec<Step> {
    let mut s = vec![
        Step {
            name: "defaults",
            act: nothing,
            check: |app| {
                let p = app.model.prefs;
                want(
                    (p.theme, p.preset, p.backdrop, p.sidebar_icons)
                        == (ThemeChoice::Bold, Preset::Violet, false, None),
                    format!(
                        "the walk opens on the defaults, not {:?} {:?} {:?} {:?}",
                        p.theme, p.preset, p.backdrop, p.sidebar_icons
                    ),
                )?;
                // No choice saved: labels at 1360 wide, icons only at 1080 (below 1200).
                want(
                    look(app).rail_w == default_rail(app),
                    format!("the sidebar is {} wide", look(app).rail_w),
                )?;
                on(app, Page::Programs, ThemeChoice::Bold)
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "programs",
            // The walk's first half is in the Windows setting's theme and the blue it was written
            // in; the theme steps come later and choose their own.
            act: |app, cx| {
                app.set_theme(cx, ThemeChoice::System);
                app.set_preset(cx, Preset::Blue);
            },
            check: |app| {
                for name in [
                    "NavPrograms",
                    "NavQueue",
                    "NavHistory",
                    "NavSettings",
                    "NavCollapse",
                    "CommandField",
                    "UninstallButton",
                    "SearchBox",
                    "TabApps",
                    "TabComponents",
                    "TabUnnamed",
                    "TabRecent",
                    "FilterButton",
                    "ScanFolderButton",
                    "Commands",
                    "TickAll",
                    "AllAppsLabel",
                    "SortName",
                    "SortSize",
                    "SortJunk",
                    "SortDate",
                    "ProgramList",
                    "DetailsCard",
                    "StatusLeft",
                    "StatusRight",
                    "Summary",
                ] {
                    has(app, name)?;
                }
                let pr = &app.model.programs;
                want(
                    pr.loaded && pr.rows.len() == pr.count(Tab::Apps) && pr.rows.len() > 12,
                    format!("the sample's apps are listed ({})", pr.rows.len()),
                )?;
                want(app.view.list.area.h > 200.0, "the list has a viewport")?;
                Ok(format!("{} controls declared", app.ctls.len()))
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "tab-reaches-everything",
            act: |app, cx| {
                let forward = tab_round(app, cx, false);
                let back = tab_round(app, cx, true);
                app.note = format!("{}|{}", forward.len(), back.len());
                app.visited = forward;
            },
            check: |app| {
                let all = focusable(app, false);
                let seen: HashSet<Id> = app.visited.iter().copied().collect();
                let missed: Vec<&Id> = all.difference(&seen).collect();
                want(missed.is_empty(), format!("Tab never reached {missed:?}"))?;
                Ok(format!(
                    "Tab stops forward|back {} of {} focusable",
                    app.note,
                    all.len()
                ))
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "click-selects-details-follow",
            act: |app, cx| click_row(app, cx, 3),
            check: |app| {
                let pr = &app.model.programs;
                want(
                    pr.sel().len() == 1 && pr.sel().contains(3),
                    "row 3 alone is selected",
                )?;
                let name = &pr.all[pr.rows[3]].name;
                let shown = app
                    .ctl(id("DName"))
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                want(
                    name.starts_with(shown.trim_end_matches('\u{2026}')),
                    format!("details show {shown:?}, want {name:?}"),
                )?;
                want(
                    app.ctl(id("UninstallButton")).is_some_and(|c| !c.disabled),
                    "Uninstall is enabled",
                )?;
                Ok(format!("details pane shows {shown}"))
            },
            settle: 300,
            early: false,
        },
        Step {
            // The user's choice (2026-12-02): plain clicks pick several programs one after
            // another, and a second click on a picked one takes it out again.
            name: "clicks-add-and-remove",
            act: |app, cx| {
                click_row_adding(app, cx, 5);
                click_row_adding(app, cx, 8);
                app.note = format!("{:?}", app.model.programs.sel().iter().collect::<Vec<_>>());
                click_row_adding(app, cx, 3);
            },
            check: |app| {
                want(
                    app.note == "[3, 5, 8]",
                    format!("clicks on 5 and 8 after 3 gave {}", app.note),
                )?;
                let got: Vec<usize> = app.model.programs.sel().iter().collect();
                want(
                    got == vec![5, 8],
                    format!("a second click on 3 gave {got:?}"),
                )?;
                Ok(format!("{} then {got:?}", app.note))
            },
            settle: 300,
            early: false,
        },
        Step {
            // Shift+click adds the run from the last click and keeps the rest; Ctrl+click is
            // the same as a plain click.
            name: "ctrl-and-shift-click",
            act: |app, cx| {
                click_row(app, cx, 1);
                app.fake_mods = Some(CTRL);
                click_row_adding(app, cx, 5);
                app.fake_mods = Some(SHIFT);
                click_row_adding(app, cx, 8);
                app.fake_mods = None;
                app.note = format!("{:?}", app.model.programs.sel().iter().collect::<Vec<_>>());
                click_row_adding(app, cx, 1);
            },
            check: |app| {
                want(
                    app.note == "[1, 5, 6, 7, 8]",
                    format!("1, Ctrl 5, Shift 8 gave {}", app.note),
                )?;
                let got: Vec<usize> = app.model.programs.sel().iter().collect();
                want(
                    got == vec![5, 6, 7, 8],
                    format!("then a click on 1 gave {got:?}"),
                )?;
                Ok(format!("selection {got:?}"))
            },
            settle: 300,
            early: false,
        },
        Step {
            // The toolkit's check column: a press anywhere in the box's cell adds or removes
            // that row, as Ctrl+click does.
            name: "check-column-toggles",
            act: |app, cx| {
                for row in [2, 6] {
                    app.view.list.jump_reveal(row);
                    let l = &app.view.list;
                    let cell = app.view.table.cell(l.rows().rect(l.area, row), 0);
                    // Off the box itself, near the cell's edge: the whole cell is the target.
                    app.click_at(cx, cell.x + 3.0, cell.y + 3.0);
                }
            },
            check: |app| {
                let got: Vec<usize> = app.model.programs.sel().iter().collect();
                want(
                    got == vec![2, 5, 7, 8],
                    format!("the boxes of rows 2 and 6 gave {got:?}"),
                )?;
                Ok(format!("selection {got:?}"))
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "arrows-space-ctrl-a",
            act: |app, cx| {
                // The arrows inspect the row they reach and change no tick (DESIGN_1_0
                // "Programs and scan intake"); Space ticks the row the keyboard is on.
                click_row(app, cx, 1);
                app.press_key(cx, KeyName::Down, NONE);
                app.press_key(cx, KeyName::Down, NONE);
                let pr = &app.model.programs;
                let shown = pr.current().map(|i| pr.all[i].name.clone());
                let want_name = pr.rows.get(3).map(|i| pr.all[*i].name.clone());
                app.note = format!(
                    "{:?} {:?} {}",
                    pr.sel().iter().collect::<Vec<_>>(),
                    pr.sel().cursor(),
                    shown == want_name
                );
                app.press_key(cx, KeyName::Space, NONE);
                // Ctrl with an arrow moves as the arrow does; Space then adds that row.
                app.press_key(cx, KeyName::Down, CTRL);
                app.press_key(cx, KeyName::Down, CTRL);
                app.press_key(cx, KeyName::Space, NONE);
            },
            check: |app| {
                want(
                    app.note == "[1] Some(3) true",
                    format!(
                        "two Downs from 1 (ticks, cursor, pane on row 3): {}",
                        app.note
                    ),
                )?;
                let got: Vec<usize> = app.model.programs.sel().iter().collect();
                want(
                    got == vec![1, 3, 5],
                    format!("arrows and Space gave {got:?}"),
                )?;
                want(
                    app.focus.focused() == Some(LIST),
                    "the list has the keyboard",
                )?;
                Ok(format!(
                    "selection {got:?}, cursor {:?}",
                    app.model.programs.sel().cursor()
                ))
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "end-key-scrolls",
            act: |app, cx| {
                app.press_key(cx, KeyName::Char('a'), CTRL);
                app.note = app.model.programs.sel().len().to_string();
                app.press_key(cx, KeyName::End, NONE);
            },
            check: |app| {
                let pr = &app.model.programs;
                want(
                    app.note == pr.rows.len().to_string(),
                    format!("Ctrl+A selected {}", app.note),
                )?;
                want(
                    pr.sel().cursor() == Some(pr.rows.len() - 1),
                    "End put the cursor on the last row",
                )?;
                want(
                    app.view.list.offset > 240.0,
                    format!("the list scrolled to {}", app.view.list.offset),
                )?;
                Ok(format!("offset {:.0}", app.view.list.offset))
            },
            settle: 900,
            early: false,
        },
        Step {
            name: "wheel-scrolls",
            act: |app, cx| {
                let (x, y) = (app.view.list.area.cx(), app.view.list.area.cy());
                app.event(cx, Event::PointerMove { x, y });
                app.note = format!("{}", app.view.list.offset);
                for _ in 0..5 {
                    app.event(
                        cx,
                        Event::Wheel {
                            dx: 0.0,
                            dy: 48.0,
                            precise: false,
                        },
                    );
                }
            },
            check: |app| {
                let before: f32 = app.note.parse().unwrap_or(0.0);
                let now = app.view.list.offset;
                want(
                    (before - now - 240.0).abs() < 1.0,
                    format!("wheel moved {before} to {now}"),
                )?;
                Ok(format!("offset {before:.0} to {now:.0}"))
            },
            settle: 900,
            early: false,
        },
        Step {
            name: "sort-by-size",
            act: |app, cx| {
                app.press_key(cx, KeyName::Home, NONE);
                app.click(cx, id("SortSize"));
            },
            check: |app| {
                let pr = &app.model.programs;
                want(
                    pr.sort == SortKey::Size && pr.descending,
                    "sorted by size, largest first",
                )?;
                let sizes: Vec<f32> = pr.rows.iter().map(|i| pr.all[*i].size_mb).collect();
                want(
                    sizes.windows(2).all(|w| w[0] >= w[1]),
                    "rows are in size order",
                )?;
                let label = app
                    .ctl(id("SortSize"))
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                Ok(format!("largest {} MB; header says {label:?}", sizes[0]))
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "search-filter-field",
            act: |app, cx| {
                app.click(cx, id("SortName"));
                app.focus_filter();
                app.type_text(cx, "fire");
            },
            check: |app| {
                let pr = &app.model.programs;
                want(
                    app.focus.focused() == Some(id("SearchBox")),
                    "the filter field has the keyboard",
                )?;
                ime_focus_is(app, id("SearchBox"), true)?;
                want(pr.query == "fire", format!("query is {:?}", pr.query))?;
                want(
                    !pr.rows.is_empty()
                        && pr
                            .rows
                            .iter()
                            .all(|i| pr.all[*i].name.to_lowercase().contains("fire")),
                    "only matching rows",
                )?;
                Ok(format!("{} row(s) for 'fire'", pr.rows.len()))
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "ime-focus-programs-list",
            act: |app, cx| {
                let selection = app.model.programs.sel().clone();
                app.press_key(cx, KeyName::Down, NONE);
                *app.model.programs.sel_mut() = selection;
            },
            check: |app| {
                ime_focus_is(app, LIST, false)?;
                Ok("Down from the filter focuses the Programs list and clears IME".into())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "search-no-match",
            act: |app, cx| {
                app.focus.focus(id("SearchBox"));
                app.type_text(cx, "zzz");
            },
            check: |app| {
                want(app.model.programs.rows.is_empty(), "no rows")?;
                has(app, "NoMatchText")?;
                Ok("the empty state is shown".to_string())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "search-drag-selects",
            act: |app, cx| {
                // A press at the start of the text, a move past its end with the button down,
                // the release.
                let area = app.view.search_area;
                let (x, y) = (area.x + 1.0, area.cy());
                app.event(cx, Event::PointerMove { x, y });
                app.event(
                    cx,
                    Event::Press {
                        x,
                        y,
                        button: Button::Left,
                        clicks: 1,
                    },
                );
                let x = area.right() + 40.0;
                app.event(cx, Event::PointerMove { x, y });
                app.event(
                    cx,
                    Event::Release {
                        x,
                        y,
                        button: Button::Left,
                    },
                );
            },
            check: |app| {
                let s = app.view.search.selected_text();
                want(s == "firezzz", format!("the drag selected {s:?}"))?;
                Ok("the drag selected the whole query".to_string())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "search-drag-ends-with-the-focus",
            act: |app, cx| {
                // The window loses the focus with the button down (winit sends no release then):
                // the move after it selects nothing.
                let area = app.view.search_area;
                let (x, y) = (area.x + 1.0, area.cy());
                app.event(cx, Event::PointerMove { x, y });
                app.event(
                    cx,
                    Event::Press {
                        x,
                        y,
                        button: Button::Left,
                        clicks: 1,
                    },
                );
                app.event(cx, Event::Focus(false));
                app.event(cx, Event::Focus(true));
                let x = area.right() + 40.0;
                app.event(cx, Event::PointerMove { x, y });
            },
            check: |app| {
                let s = app.view.search.selected_text();
                want(s.is_empty(), format!("the move selected {s:?}"))?;
                want(app.pressed.is_none(), "nothing is pressed")?;
                Ok("the drag ended with the focus".to_string())
            },
            settle: 300,
            early: false,
        },
        // The search field's whole input (`textfield::FieldInput`).
        Step {
            name: "programs-filter-undo-and-ime",
            act: field_input::programs,
            check: field_input::programs_checked,
            settle: 250,
            early: false,
        },
        Step {
            name: "programs-filter-high-contrast-selection",
            act: field_input::select_in_contrast,
            check: field_input::selection_checked,
            settle: 250,
            early: false,
        },
        Step {
            name: "search-double-click-word",
            act: |app, cx| {
                app.view.script_search_window_focused = false;
                app.hc_forced = None;
                app.event(cx, Event::Contrast(false));
                refocus(app, cx);
                retype_search(app, cx, "alpha beta");
                let area = app.view.search_area;
                let (x, y) = (area.x + 3.0, area.cy());
                for _ in 0..2 {
                    press_at(app, cx, x, y, Button::Left);
                    release_at(app, cx, x, y);
                }
            },
            check: |app| {
                let (t, s) = search_said(app);
                want(t == "alpha beta", format!("the field holds {t:?}"))?;
                want(s == "alpha", format!("the double click selected {s:?}"))?;
                Ok("a double click selected a word".to_string())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "search-triple-click-all",
            act: |app, cx| {
                refocus(app, cx);
                let area = app.view.search_area;
                let (x, y) = (area.x + 3.0, area.cy());
                for _ in 0..3 {
                    press_at(app, cx, x, y, Button::Left);
                    release_at(app, cx, x, y);
                }
            },
            check: |app| {
                let (_, s) = search_said(app);
                want(
                    s == "alpha beta",
                    format!("the triple click selected {s:?}"),
                )?;
                Ok("a triple click selected everything".to_string())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "search-right-click-menu",
            act: |app, cx| {
                refocus(app, cx);
                let area = app.view.search_area;
                press_at(app, cx, area.x + 3.0, area.cy(), Button::Right);
            },
            check: |app| {
                want(
                    app.view.search_input.menu_open(),
                    "a right click opened no edit menu",
                )?;
                want(
                    app.focus.focused() == Some(id("SearchBox")),
                    "the keyboard is in the field",
                )?;
                Ok("the edit menu is open".to_string())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "search-menu-takes-escape",
            act: |app, cx| app.press_key(cx, KeyName::Escape, NONE),
            check: |app| {
                let (t, _) = search_said(app);
                want(!app.view.search_input.menu_open(), "the menu is still open")?;
                want(
                    t == "alpha beta" && app.model.programs.query == "alpha beta",
                    format!("Escape reached the field: it holds {t:?}"),
                )?;
                Ok("Escape closed the menu and nothing else".to_string())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "search-shift-f10-menu",
            act: |app, cx| app.press_key(cx, KeyName::F(10), SHIFT),
            check: |app| {
                want(
                    app.view.search_input.menu_open(),
                    "Shift+F10 opened no edit menu",
                )?;
                Ok("Shift+F10 opened the edit menu".to_string())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "search-menu-closes-on-focus-loss",
            act: refocus,
            check: |app| {
                want(!app.view.search_input.menu_open(), "the menu is still open")?;
                Ok("the menu closed with the focus".to_string())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "search-menu-closes-on-an-action",
            act: |app, cx| {
                // Review S2, and TK-5: the edit menu open (Shift+F10), then a UIA or Narrator
                // invoke of a rail item. While the menu is open nothing behind it is acted on
                // (the menu hides the rest of the tree): the invoke is refused and the menu
                // stays. Esc closes it, and the same invoke then goes to History.
                app.press_key(cx, KeyName::F(10), SHIFT);
                let opened = app.view.search_input.menu_open();
                let history = app
                    .view
                    .rail
                    .a11y_node(crate::rail::LIST_AUTHOR, 2)
                    .unwrap_or(a11y::id("NavHistory"));
                let invoke = |app: &mut PurgeApp, cx: &mut Cx<'_, ()>| {
                    app.event(
                        cx,
                        Event::Action(accesskit::ActionRequest {
                            action: accesskit::Action::Click,
                            target_tree: accesskit::TreeId::ROOT,
                            target_node: history,
                            data: None,
                        }),
                    );
                };
                invoke(app, cx);
                let refused = app.model.page == Page::Programs && app.view.search_input.menu_open();
                app.press_key(cx, KeyName::Escape, NONE);
                let closed = !app.view.search_input.menu_open();
                invoke(app, cx);
                app.note = format!("{opened} {refused} {closed}");
            },
            check: |app| {
                want(
                    app.note == "true true true",
                    format!(
                        "opened, refused behind the menu, closed by Esc: {}",
                        app.note
                    ),
                )?;
                want(
                    app.model.page == Page::History,
                    format!("the invoke went to {:?}", app.model.page),
                )?;
                want(!app.view.search_input.menu_open(), "the menu is still open")?;
                Ok("refused behind the menu, then went to History".to_string())
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "search-program-actions",
            act: |app, cx| {
                app.press_key(cx, KeyName::Char('k'), CTRL);
                app.type_text(cx, "firefox");
                let search = &app.view.title_search.widget;
                let first = search.current_index();
                let last = search.results().len().checked_sub(1);
                app.press_key(cx, KeyName::Up, NONE);
                let wrapped = app.view.title_search.widget.current_index() == last;
                app.press_key(cx, KeyName::Down, NONE);
                let returned = app.view.title_search.widget.current_index() == first;
                app.press_key(cx, KeyName::Tab, NONE);
                app.note = format!("{wrapped} {returned}");
            },
            check: |app| {
                let search = &app.view.title_search.widget;
                want(app.note == "true true", "arrow navigation did not wrap")?;
                let (id, action) = search.current().ok_or("no current search result")?;
                let row = search
                    .results()
                    .iter()
                    .find(|r| r.id == id)
                    .ok_or("no Firefox row")?;
                want(
                    row.title.contains("Firefox") && row.group == 0,
                    format!("wrong row: {}", row.title),
                )?;
                want(
                    action == 1 && app.focus.is_focused(crate::search_bar::FIELD),
                    "Tab did not reach the second action from the field",
                )?;
                Ok("arrows wrap and Tab reaches Scan leftovers".into())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "search-open-for-automation",
            act: |app, cx| {
                app.press_key(cx, KeyName::Escape, NONE);
                app.press_key(cx, KeyName::Escape, NONE);
                app.press_key(cx, KeyName::Char('k'), CTRL);
                app.type_text(cx, "programs");
            },
            check: |app| {
                let search = &app.view.title_search.widget;
                want(search.is_open(), "the search did not open")?;
                ime_focus_is(app, id("CommandField"), true)?;
                want(
                    search
                        .results()
                        .first()
                        .is_some_and(|r| r.title == "Programs"),
                    "no Programs result",
                )?;
                let mut tree = a11y::Tree::new(a11y::id("PurgeWindow"));
                tree.begin();
                let focus = app.build_tree(&mut tree, "Purge", 1.0);
                let tree = tree.end(focus);
                let node = |id| {
                    tree.nodes
                        .iter()
                        .find(|(i, _)| *i == a11y::id(id))
                        .map(|(_, n)| n)
                };
                want(
                    focus == a11y::id("CommandField"),
                    "the field lost UIA focus",
                )?;
                want(
                    node("CommandField").is_some_and(|f| {
                        f.role() == accesskit::Role::EditableComboBox
                            && f.active_descendant()
                                == search.current().map(|(id, _)| {
                                    a11y::search_option_id(crate::search_bar::AUTHOR, id)
                                })
                    }),
                    "the combo box is missing its active descendant",
                )?;
                want(
                    node("CommandSearchResults")
                        .is_some_and(|r| r.role() == accesskit::Role::ListBox),
                    "no search list box",
                )?;
                want(
                    node(crate::rail::LIST_AUTHOR).is_some_and(|n| !n.is_hidden()),
                    "search hid the sidebar",
                )?;
                Ok("Programs is the first search result over History".into())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "search-row-by-automation",
            act: |app, cx| {
                if let Some(row) = app.view.title_search.widget.results().first() {
                    let node = a11y::search_option_id(crate::search_bar::AUTHOR, row.id);
                    app.event(
                        cx,
                        Event::Action(accesskit::ActionRequest {
                            action: accesskit::Action::Click,
                            target_tree: accesskit::TreeId::ROOT,
                            target_node: node,
                            data: None,
                        }),
                    );
                }
            },
            check: |app| {
                want(
                    !app.view.title_search.widget.is_open(),
                    "the search is still open",
                )?;
                want(
                    app.model.page == Page::Programs,
                    format!("the row went to {:?}", app.model.page),
                )?;
                Ok("invoking the search option opened Programs".into())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "sort-option-by-automation",
            act: |app, cx| {
                // The page's More menu (TK-15 glyph rows) holds the five sorts as radio rows, the
                // Publisher sort among them (it has no column): a row invoked through UIA sorts by
                // it and closes the menu, as a click on it does; then the first sort is chosen back
                // the same way. The sort rows follow the menu's three commands.
                let was = app.model.programs.sort;
                let pick = |app: &mut PurgeApp, cx: &mut Cx<'_, ()>, k: usize| {
                    app.click(cx, crate::screens::MORE);
                    let Some(menu) = &app.view.menu else { return };
                    let target_node = a11y::item_id(a11y::id(&menu.author), 3 + k);
                    app.event(
                        cx,
                        Event::Action(accesskit::ActionRequest {
                            action: accesskit::Action::Click,
                            target_tree: accesskit::TreeId::ROOT,
                            target_node,
                            data: None,
                        }),
                    );
                };
                let other = if was == SortKey::Publisher { 2 } else { 1 };
                pick(app, cx, other);
                let sorted = app.model.programs.sort == SortKey::ALL[other];
                let closed = app.view.menu.is_none();
                pick(app, cx, was.index());
                app.note = format!(
                    "{sorted} {closed} {}",
                    app.model.programs.sort == was && app.view.menu.is_none()
                );
            },
            check: |app| {
                want(
                    app.note == "true true true",
                    format!("sorted, closed, sorted back: {}", app.note),
                )?;
                Ok("the menu row chose the sort".to_string())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "popup-nodes-in-the-tree",
            act: |app, cx| {
                // TK-5: an open menu is a menu node its button controls, with its lit row the
                // focus.
                let build = |app: &PurgeApp| {
                    let mut tree = a11y::Tree::new(a11y::id("PurgeWindow"));
                    tree.begin();
                    let focus = app.build_tree(&mut tree, "Purge", 1.0);
                    tree.end(focus)
                };
                app.click(cx, crate::screens::MORE);
                let Some(menu) = &app.view.menu else { return };
                let menu_node = a11y::id(&menu.author);
                let u = build(app);
                let node = |u: &accesskit::TreeUpdate, n: accesskit::NodeId| {
                    u.nodes
                        .iter()
                        .find(|(i, _)| *i == n)
                        .map(|(_, x)| x.clone())
                };
                let list = node(&u, menu_node);
                let owner = node(&u, a11y::id("Commands"));
                let options = list.as_ref().map_or(0, |l| l.children().len());
                let controlled = owner
                    .as_ref()
                    .is_some_and(|o| o.controls().contains(&menu_node));
                let active = list
                    .as_ref()
                    .is_some_and(|l| l.children().contains(&u.focus));
                app.press_key(cx, KeyName::Escape, NONE);
                let closed =
                    app.view.menu.is_none() && app.focus.focused() == Some(crate::screens::MORE);
                app.note = format!(
                    "{} {options} {controlled} {active} {closed}",
                    list.is_some_and(|l| l.role() == accesskit::Role::Menu),
                );
            },
            check: |app| {
                // Three commands and the five sorts.
                let want_note = format!("true {} true true true", 3 + SortKey::ALL.len());
                want(
                    app.note == want_note,
                    format!("menu, rows, controls, focus, Esc: {}", app.note),
                )?;
                Ok("the popups are in the tree".to_string())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "search-long-query",
            act: |app, cx| retype_search(app, cx, LONG_QUERY),
            check: |app| {
                let (t, _) = search_said(app);
                want(t == LONG_QUERY, format!("the field holds {t:?}"))?;
                Ok(format!("{} chars typed", t.chars().count()))
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "search-edge-scroll",
            act: |app, cx| {
                // The caret is at the end of the long query, its start scrolled out on the
                // left. A press on the first character in sight, the pointer held past the
                // field's left end: the field scrolls back, and the selection reaches the start.
                refocus(app, cx);
                let area = app.view.search_area;
                let y = area.cy();
                press_at(app, cx, area.x + 2.0, y, Button::Left);
                app.event(
                    cx,
                    Event::PointerMove {
                        x: area.x - 60.0,
                        y,
                    },
                );
            },
            check: |app| {
                let (t, s) = search_said(app);
                want(t == LONG_QUERY, format!("the field holds {t:?}"))?;
                want(
                    !s.is_empty() && t.starts_with(&s),
                    format!("the held drag selected {s:?}, not the start"),
                )?;
                want(app.view.search_input.is_dragging(), "the drag is not held")?;
                Ok(format!(
                    "the field scrolled back: {} chars",
                    s.chars().count()
                ))
            },
            settle: 1500,
            early: false,
        },
        Step {
            name: "search-press-lost",
            act: |app, cx| {
                // The drag above ends with the host's PressLost alone (no focus event).
                app.event(
                    cx,
                    Event::PressLost {
                        button: Button::Left,
                    },
                );
                let area = app.view.search_area;
                app.event(
                    cx,
                    Event::PointerMove {
                        x: area.right() + 40.0,
                        y: area.cy(),
                    },
                );
            },
            check: |app| {
                want(!app.view.search_input.is_dragging(), "the drag is held")?;
                let (t, s) = search_said(app);
                want(
                    t.starts_with(&s),
                    format!("the move after the lost press selected {s:?}"),
                )?;
                Ok("PressLost ended the drag".to_string())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "esc-clears-search",
            act: |app, cx| {
                app.press_key(cx, KeyName::Escape, NONE);
            },
            check: |app| {
                want(app.model.programs.query.is_empty(), "query cleared")?;
                let pr = &app.model.programs;
                want(pr.rows.len() == pr.count(Tab::Apps), "all rows back")?;
                Ok(format!("{} rows", pr.rows.len()))
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "list-thumb-press-lost",
            act: |app, cx| {
                // The list's scroll thumb in hand, the press lost (PressLost alone): the move
                // after it scrolls nothing.
                let Some((_, thumb)) = app.view.list.bar else {
                    app.note = "no bar".to_string();
                    return;
                };
                press_at(app, cx, thumb.cx(), thumb.cy(), Button::Left);
                let l = &app.view.list;
                app.note = format!(
                    "{} {}",
                    app.bar_ptrs
                        .get(crate::bars::Pane::Programs)
                        .dragging()
                        .is_some(),
                    l.scroll.target()
                );
                app.event(
                    cx,
                    Event::PressLost {
                        button: Button::Left,
                    },
                );
                app.event(
                    cx,
                    Event::PointerMove {
                        x: thumb.cx(),
                        y: thumb.cy() + 200.0,
                    },
                );
            },
            check: |app| {
                let l = &app.view.list;
                let (held, before) = app.note.split_once(' ').unwrap_or_default();
                want(
                    held == "true",
                    format!("the thumb was not held: {}", app.note),
                )?;
                want(
                    app.bar_ptrs
                        .get(crate::bars::Pane::Programs)
                        .held()
                        .is_none(),
                    "the thumb is still held",
                )?;
                let after = l.scroll.target().to_string();
                want(
                    after == before,
                    format!("the move scrolled from {before} to {after}"),
                )?;
                Ok("the thumb let go".to_string())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "list-thumb-held-across-ctrl-2",
            act: |app, cx| {
                // Review S2: the list's scroll thumb in hand, Ctrl+2 goes to the Uninstall
                // page. The thumb lets go with the page: a move after it scrolls nothing.
                let Some((_, thumb)) = app.view.list.bar else {
                    app.note = "no bar".to_string();
                    return;
                };
                press_at(app, cx, thumb.cx(), thumb.cy(), Button::Left);
                let l = &app.view.list;
                app.note = format!(
                    "{} {}",
                    app.bar_ptrs
                        .get(crate::bars::Pane::Programs)
                        .dragging()
                        .is_some(),
                    l.scroll.target()
                );
                app.press_key(cx, KeyName::Char('2'), CTRL);
                app.event(
                    cx,
                    Event::PointerMove {
                        x: thumb.cx(),
                        y: thumb.cy() + 200.0,
                    },
                );
                release_at(app, cx, thumb.cx(), thumb.cy() + 200.0);
            },
            check: |app| {
                let l = &app.view.list;
                let (held, before) = app.note.split_once(' ').unwrap_or_default();
                want(
                    held == "true",
                    format!("the thumb was not held: {}", app.note),
                )?;
                want(
                    app.model.page == Page::Pipeline,
                    format!("Ctrl+2 went to {:?}", app.model.page),
                )?;
                want(
                    app.bar_ptrs
                        .get(crate::bars::Pane::Programs)
                        .held()
                        .is_none(),
                    "the thumb is still held",
                )?;
                let after = l.scroll.target().to_string();
                want(
                    after == before,
                    format!("the move scrolled from {before} to {after}"),
                )?;
                // Nothing started yet: 1.0's idle Uninstall page (DESIGN_1_0, "Where everything
                // lives"): the title and "Nothing is running", the card that says what an
                // uninstall does, and Go to Programs; no stages, no route chip, no footer line.
                want(
                    label_of(app, "SubtitleText") == "Nothing is running",
                    format!("the summary says {:?}", label_of(app, "SubtitleText")),
                )?;
                want(
                    label_of(app, "EmptyCard") == "No uninstall in progress",
                    "no idle card",
                )?;
                want(
                    label_of(app, "EmptyText") == crate::screens::IDLE_TEXT,
                    "the idle card's words",
                )?;
                has(app, "GoPrograms")?;
                for gone in ["StepperHost", "RouteText", "FooterText"] {
                    want(
                        app.ctl(id(gone)).is_none(),
                        format!("{gone} on the idle page"),
                    )?;
                }
                Ok("the thumb let go with the page; Uninstall is idle".to_string())
            },
            settle: 700,
            early: false,
        },
        page_step("programs-again", |app, cx| {
            app.press_key(cx, KeyName::Char('1'), CTRL)
        }),
        Step {
            name: "filter-tabs",
            act: |app, cx| {
                app.click(cx, id("TabComponents"));
            },
            check: |app| {
                let pr = &app.model.programs;
                want(
                    pr.tab == Tab::Components
                        && !pr.rows.is_empty()
                        && pr.rows.len() == pr.count(Tab::Components),
                    "the components are listed",
                )?;
                Ok(format!("Components: {}", pr.rows.len()))
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "tabs-by-arrow-keys",
            act: |app, cx| {
                app.press_key(cx, KeyName::Right, NONE);
                app.note = format!("{:?}", app.model.programs.tab);
                app.press_key(cx, KeyName::Home, NONE);
            },
            check: |app| {
                want(app.note == "Unnamed", format!("Right went to {}", app.note))?;
                want(
                    app.model.programs.tab == Tab::Apps,
                    "Home went back to Apps",
                )?;
                want(
                    app.focus.focused() == Some(id("TabApps")),
                    "the keyboard is on the Apps tab",
                )?;
                Ok("Right then Home".to_string())
            },
            settle: 500,
            early: false,
        },
        // Its own step: a click goes by the controls of the last frame, and Uninstall is drawn
        // enabled only in the frame after the selection.
        Step {
            name: "search-then-down-selects",
            act: |app, cx| {
                // Rows ticked earlier stay ticked while a search hides them ("1 selected (3 not
                // shown)", the WinUI rule) and Uninstall would take them too: Esc on the whole
                // list unticks them first.
                app.focus.focus(LIST);
                app.press_key(cx, KeyName::Escape, NONE);
                app.focus_filter();
                app.type_text(cx, "firefox");
                app.press_key(cx, KeyName::Down, NONE);
            },
            check: |app| {
                let pr = &app.model.programs;
                want(
                    pr.rows.len() == 1 && pr.sel().len() == 1 && pr.page.ticked().len() == 1,
                    format!(
                        "{} row(s), {} selected, {} ticked",
                        pr.rows.len(),
                        pr.sel().len(),
                        pr.page.ticked().len()
                    ),
                )?;
                Ok("Firefox selected from the search field".to_string())
            },
            settle: 500,
            early: false,
        },
        // The first launch of the broker in a run is explained first (`ElevationPrompts.cs`); with
        // sample data the broker is the made-up one, which answers from the protocol fixtures.
        Step {
            name: "explain-opens",
            act: |app, cx| {
                app.click(cx, id("UninstallButton"));
            },
            check: |app| {
                want(
                    app.model.flow.elevation.showing().is_some(),
                    "the first-elevation explanation is open",
                )?;
                want(
                    app.model.flow.confirm.is_none(),
                    "no confirmation before it",
                )?;
                has(app, "DialogPrimaryButton")?;
                has(app, "DialogCloseButton")?;
                want(
                    app.focus.focused() == Some(id("DialogCloseButton")),
                    format!(
                        "the keyboard starts on Not now, is on {:?}",
                        app.focus.focused()
                    ),
                )?;
                Ok("Continue / Not now, keyboard on Not now".to_string())
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "explain-not-now",
            act: |app, cx| {
                app.press_key(cx, KeyName::Enter, NONE);
                app.event(
                    cx,
                    Event::Key(mdshared_ui::host::KeyPress {
                        name: Some(KeyName::Enter),
                        mods: NONE,
                        text: None,
                        repeat: true,
                    }),
                );
            },
            check: |app| {
                want(!app.model.flow.dialog_open(), "Not now closed it")?;
                want(!app.model.flow.page.is_busy(), "nothing runs")?;
                want(app.model.page == Page::Pipeline, "on the Uninstall page")?;
                let said = app
                    .ctl(Id("InfoBarHost", 0))
                    .map(|c| c.label.clone())
                    .ok_or("no bar says what happened")?;
                Ok(format!("bar: {said}"))
            },
            settle: 700,
            early: false,
        },
        page_step("explain-back-to-programs", |app, cx| {
            app.press_key(cx, KeyName::Char('1'), CTRL);
        }),
        Step {
            name: "explain-again",
            act: |app, cx| {
                app.click(cx, id("UninstallButton"));
            },
            check: |app| {
                want(
                    app.model.flow.elevation.showing().is_some(),
                    "asked again: it was not answered with Continue",
                )?;
                Ok("open again".to_string())
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "confirm-opens",
            act: |app, cx| {
                app.click(cx, id("DialogPrimaryButton"));
            },
            check: |app| {
                want(app.model.flow.elevation.explained, "Continue is remembered")?;
                let c = app
                    .model
                    .flow
                    .confirm
                    .as_ref()
                    .ok_or("the confirmation is not open")?;
                want(
                    c.dialog.check_again,
                    "firefox.exe runs: Check again is offered",
                )?;
                for name in [
                    "ConfirmUninstallButton",
                    "ConfirmCheckAgainButton",
                    "ConfirmNotNowButton",
                    "QuietSwitch",
                    "RestorePointBox",
                    "DialogTitle",
                    "CommandText",
                    "SignerText",
                    "RunningText",
                ] {
                    has(app, name)?;
                }
                for k in 1..=5 {
                    has_id(app, Id("ConfirmStep", k))?;
                }
                let last = app
                    .ctl(id("ConfirmLeftoversText"))
                    .ok_or("no confirmation helper")?;
                want(
                    last.rect.bottom() + 4.0 <= app.view.confirm_area.bottom(),
                    "confirmation helper clears the footer",
                )?;
                want(
                    app.focus.focused() == Some(id("ConfirmNotNowButton")),
                    format!(
                        "the keyboard starts on Not now, is on {:?}",
                        app.focus.focused()
                    ),
                )?;
                Ok(format!("'{}', keyboard on Not now", c.dialog.title))
            },
            settle: 1800,
            early: false,
        },
        Step {
            name: "confirm-restore-uia-expand",
            act: |app, cx| {
                app.event(
                    cx,
                    Event::Action(accesskit::ActionRequest {
                        action: accesskit::Action::Expand,
                        target_tree: accesskit::TreeId::ROOT,
                        target_node: a11y::id(&crate::view::DD_RESTORE.author()),
                        data: None,
                    }),
                );
            },
            check: |app| {
                want(
                    app.view.dds.restore.is_open(),
                    "UIA Expand opens the modal restore dropdown",
                )?;
                Ok("modal restore dropdown opened".into())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "confirm-restore-uia-collapse",
            act: |app, cx| {
                app.event(
                    cx,
                    Event::Action(accesskit::ActionRequest {
                        action: accesskit::Action::Collapse,
                        target_tree: accesskit::TreeId::ROOT,
                        target_node: a11y::id(&crate::view::DD_RESTORE.author()),
                        data: None,
                    }),
                );
            },
            check: |app| {
                want(
                    !app.view.dds.restore.is_open(),
                    "UIA Collapse closes the modal restore dropdown",
                )?;
                Ok("modal restore dropdown closed".into())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "tab-stays-in-dialog",
            act: |app, cx| {
                app.visited = tab_round(app, cx, false);
            },
            check: |app| {
                let inside = focusable(app, true);
                let seen: HashSet<Id> = app.visited.iter().copied().collect();
                want(
                    seen == inside,
                    format!("Tab visited {seen:?}, the dialog has {inside:?}"),
                )?;
                Ok(format!("{} stops, all in the dialog", seen.len()))
            },
            settle: 300,
            early: false,
        },
        // The WinUI bug: the dialog kept showing the quiet command with quiet mode off.
        Step {
            name: "quiet-switch-changes-the-command",
            act: |app, cx| {
                let before = app.ctl(id("CommandText")).map(|c| c.label.clone());
                app.note = before.unwrap_or_default();
                app.click(cx, id("QuietSwitch"));
            },
            check: |app| {
                let c = app.model.flow.confirm.as_ref().ok_or("closed")?;
                let now = app
                    .ctl(id("CommandText"))
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                want(now == c.command(), "the command shown is the dialog's")?;
                if c.dialog.quiet_enabled {
                    want(now != app.note, format!("the command stayed {now}"))?;
                }
                Ok(format!("quiet {}: {now}", c.quiet_on))
            },
            settle: 400,
            early: false,
        },
        // B1: a long command is drawn whole, wrapped, and follows the switch.
        Step {
            name: "long-command-wraps",
            act: |app, _| {
                if let Some(c) = &mut app.model.flow.confirm {
                    let mut k = c.dialog.confirmation.clone();
                    let quiet = format!("{LONG_COMMAND} /SILENT");
                    k.interactive_command = LONG_COMMAND.into();
                    k.command = quiet.clone();
                    k.quiet_command = Some(quiet);
                    k.quiet_available = true;
                    k.quiet = true;
                    *c = crate::flow::Confirm::new(k);
                }
            },
            check: |app| {
                let c = app.model.flow.confirm.as_ref().ok_or("closed")?;
                want(c.quiet_on, "quiet is on")?;
                let (said, h) = shown_command(app);
                let quiet = format!("{LONG_COMMAND} /SILENT");
                want(said == quiet, format!("the command says {said:?}"))?;
                // One line of 12 px mono with the box's padding is about 32 px.
                want(h > 40.0, format!("the command is one line ({h} px)"))?;
                Ok(format!("{h:.0} px: {said}"))
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "long-command-quiet-off",
            act: |app, cx| {
                app.click(cx, id("QuietSwitch"));
            },
            check: |app| {
                let c = app.model.flow.confirm.as_ref().ok_or("closed")?;
                want(!c.quiet_on, "quiet is off")?;
                let (said, h) = shown_command(app);
                want(
                    said == LONG_COMMAND,
                    format!("the interactive command is shown, not {said:?}"),
                )?;
                Ok(format!("{h:.0} px: {said}"))
            },
            settle: 500,
            early: false,
        },
        // B1: a command taller than the window scrolls the dialog; the buttons stay.
        Step {
            name: "huge-command-scrolls",
            act: |app, _| {
                if let Some(c) = &mut app.model.flow.confirm {
                    let mut k = c.dialog.confirmation.clone();
                    let huge = vec![LONG_COMMAND; 80].join(" ");
                    k.command = huge.clone();
                    k.quiet_command = Some(huge);
                    k.quiet_available = true;
                    k.quiet = true;
                    *c = crate::flow::Confirm::new(k);
                }
            },
            check: |app| {
                let v = &app.view;
                want(
                    v.confirm_content > v.confirm_area.h + 100.0,
                    format!(
                        "the body is {} px in {} px",
                        v.confirm_content, v.confirm_area.h
                    ),
                )?;
                let (said, _) = shown_command(app);
                want(said.len() > 2000, "the whole command is its name")?;
                let b = app
                    .ctl(id("ConfirmUninstallButton"))
                    .ok_or("no Uninstall")?
                    .rect;
                want(
                    b.bottom() <= app.view.confirm_area.bottom() + 80.0 && b.h > 0.0,
                    "the buttons stay in the window",
                )?;
                Ok(format!(
                    "{:.0} px of body in {:.0} px",
                    v.confirm_content, v.confirm_area.h
                ))
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "confirm-long-command-keys",
            act: |app, cx| {
                app.hc_forced = Some(true);
                app.event(cx, Event::Contrast(true));
                app.focus.focus(id("ConfirmNotNowButton"));
                app.press_key(cx, KeyName::Home, NONE);
                app.press_key(cx, KeyName::PageDown, NONE);
                app.note = app.view.confirm_scroll.target().to_string();
                app.press_key(cx, KeyName::End, NONE);
            },
            check: |app| {
                let middle = app.note.parse::<f32>().map_err(|e| e.to_string())?;
                let max = app.view.confirm_content - app.view.confirm_area.h;
                want(
                    app.hc && middle > 0.0 && middle < max,
                    "Page Down reaches the middle",
                )?;
                want(
                    (app.view.confirm_scroll.target() - max).abs() < 1.0,
                    "End reveals the last line",
                )?;
                want(
                    app.focus.is_focused(id("ConfirmNotNowButton")),
                    "the safe footer action retains focus",
                )?;
                Ok("keyboard reaches the middle and end in high contrast".into())
            },
            settle: 350,
            early: false,
        },
        Step {
            name: "confirm-wheel-scrolls",
            act: |app, cx| {
                app.hc_forced = None;
                app.event(cx, Event::Contrast(false));
                app.press_key(cx, KeyName::Home, NONE);
                let a = app.view.confirm_area;
                app.event(
                    cx,
                    Event::PointerMove {
                        x: a.cx(),
                        y: a.cy(),
                    },
                );
                for _ in 0..40 {
                    app.event(
                        cx,
                        Event::Wheel {
                            dx: 0.0,
                            dy: -120.0,
                            precise: false,
                        },
                    );
                }
            },
            check: |app| {
                let t = app.view.confirm_scroll.target();
                want(t > 0.0, "the wheel scrolled the dialog")?;
                let q = app.ctl(id("QuietSwitch")).ok_or("no quiet switch")?.rect;
                want(
                    q.h > 0.0,
                    "at the end the quiet switch is in view and takes the pointer",
                )?;
                Ok(format!("scrolled {t:.0} px"))
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "check-again-rereads",
            act: |app, cx| {
                app.click(cx, id("ConfirmCheckAgainButton"));
            },
            check: |app| {
                let c = app
                    .model
                    .flow
                    .confirm
                    .as_ref()
                    .ok_or("it did not open again")?;
                want(
                    c.dialog.still_running.is_none(),
                    "firefox.exe is closed now",
                )?;
                want(
                    app.ctl(id("ConfirmCheckAgainButton")).is_none(),
                    "no Check again",
                )?;
                Ok("read again: nothing running".to_string())
            },
            settle: 1800,
            early: false,
        },
        Step {
            name: "esc-closes",
            act: |app, cx| app.press_key(cx, KeyName::Escape, NONE),
            check: |app| {
                want(app.model.flow.confirm.is_none(), "closed")?;
                want(!app.model.flow.page.is_busy(), "nothing runs")?;
                want(
                    app.model.programs.all.iter().all(|p| !p.removed),
                    "nothing was uninstalled",
                )?;
                Ok("closed by Esc; nothing ran".to_string())
            },
            settle: 600,
            early: false,
        },
        page_step("confirm-back-to-programs", |app, cx| {
            app.press_key(cx, KeyName::Char('1'), CTRL);
        }),
        Step {
            name: "confirm-again",
            act: |app, cx| {
                app.click(cx, id("UninstallButton"));
            },
            check: |app| {
                want(
                    app.model.flow.elevation.showing().is_none(),
                    "explained once: no explanation the second time",
                )?;
                want(app.model.flow.confirm.is_some(), "the confirmation is open")?;
                Ok("straight to the confirmation".to_string())
            },
            settle: 1800,
            early: false,
        },
        Step {
            name: "uninstall-runs",
            act: |app, cx| {
                app.click(cx, id("ConfirmUninstallButton"));
            },
            check: |app| {
                want(app.model.page == Page::Pipeline, "on the Uninstall page")?;
                want(app.model.flow.page.is_busy(), "running")?;
                for name in ["StepperHost", "ProgramNameText", "CommandText", "RouteText"] {
                    has(app, name)?;
                }
                for k in 1..=5 {
                    has_id(app, Id("Step", k))?;
                }
                Ok("running".to_string())
            },
            settle: 1200,
            early: false,
        },
        Step {
            name: "pipeline-midway",
            act: nothing,
            check: |app| {
                let c = app.model.flow.page.controller();
                want(
                    c.state_of(purge_ui_model::pipeline::UninstallStep::Record)
                        == purge_ui_model::pipeline::StepState::Done,
                    "the record step is done",
                )?;
                let said = app
                    .ctl(Id("Step", 2))
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                Ok(said)
            },
            settle: 3000,
            early: true,
        },
        Step {
            name: "pipeline-reaches-review",
            act: nothing,
            check: |app| {
                want(!app.model.flow.page.is_busy(), "the run ended")?;
                want(
                    app.model.flow.leftovers.phase() == LeftoversPhase::Review,
                    format!(
                        "leftovers wait for review, are {:?}",
                        app.model.flow.leftovers.phase()
                    ),
                )?;
                // The run's page said the exit code in its stepper and log; the review page has
                // neither (mockup rev 4 `review`), so the run's own step says it here.
                let said: Vec<String> = app
                    .model
                    .flow
                    .page
                    .view(app.model.flow_env())
                    .steps
                    .iter()
                    .filter_map(|s| s.detail.clone())
                    .collect();
                want(
                    said.iter().any(|s| s.contains("exit code")),
                    format!("a step says the exit code: {said:?}"),
                )?;
                want(
                    app.model
                        .flow
                        .page
                        .controller()
                        .log()
                        .iter()
                        .any(|l| l.text.contains("exit code")),
                    "the run's log says the exit code",
                )?;
                want(
                    app.ctl(id("StepperHost")).is_none(),
                    "the review page has no stepper (mockup rev 4)",
                )?;
                let pr = &app.model.programs;
                want(
                    pr.all
                        .iter()
                        .any(|p| p.removed && p.name.contains("Firefox"))
                        && pr.rows.iter().all(|i| !pr.all[*i].removed),
                    "the program left the list",
                )?;
                Ok(format!(
                    "{} leftovers to review",
                    app.model.flow.leftovers.items().len()
                ))
            },
            settle: 8000,
            early: true,
        },
        Step {
            name: "leftovers-review",
            act: |app, cx| {
                app.press_key(cx, KeyName::Char('2'), CTRL);
            },
            check: |app| {
                // The review is the Uninstall page's last step (`ui::Look::flow`).
                want(app.model.page == Page::Pipeline, "on the Uninstall page")?;
                let l = &app.model.flow.leftovers;
                for i in l.items() {
                    want(
                        i.checked == i.preselected,
                        format!("{} starts {}", i.display_name, i.checked),
                    )?;
                }
                // The Uninstall page's heading (its summary line) stands for the old page's
                // title.
                for name in [
                    "SubtitleText",
                    "MoveButton",
                    "MoveText",
                    "FooterCount",
                    "ExpandButton",
                    "WeakButton",
                    "VerdictText",
                    "ScanBarImage",
                ] {
                    has(app, name)?;
                }
                // The whole scan by evidence band (TK-21's seam): an image named by its legend.
                let bar = label_of(app, "ScanBarImage");
                want(
                    bar.starts_with("Whole scan by evidence band. Whole scan · "),
                    format!("the bar is named {bar:?}"),
                )?;
                // What the page shows must be what the model holds.
                for c in &app.ctls {
                    if c.id.0 == "ItemTick" {
                        let item = l
                            .items()
                            .get(c.id.1 as usize - 1)
                            .ok_or("a box for no item")?;
                        want(
                            c.role == Role::Check(Some(item.checked)),
                            format!("{} is drawn {:?}", item.display_name, c.role),
                        )?;
                    }
                }
                Ok(format!(
                    "{} ticked of {}",
                    l.selected_count(),
                    l.selectable_count()
                ))
            },
            settle: 900,
            early: false,
        },
        Step {
            name: "leftovers-down-reveals-offscreen-row",
            act: |app, cx| {
                app.hc_forced = Some(true);
                app.event(cx, Event::Contrast(true));
                let rows: Vec<_> = app.ctls.iter().filter(|c| c.id.0 == "Item").collect();
                if let Some(pair) = rows
                    .windows(2)
                    .find(|p| p[0].rect.h > 0.0 && p[1].rect.h == 0.0)
                {
                    let (from, to) = (pair[0].id, pair[1].id);
                    app.note = to.1.to_string();
                    app.focus.focus(from);
                    app.press_key(cx, KeyName::Down, NONE);
                } else {
                    app.note.clear();
                }
            },
            check: |app| {
                let target = Id(
                    "Item",
                    app.note.parse().map_err(|_| "no offscreen next row")?,
                );
                want(
                    app.hc && app.focus.is_focused(target),
                    "Down reached the next row",
                )?;
                want(
                    app.ctl(target).is_some_and(|c| c.rect.h > 0.0),
                    "the focused row is visible",
                )?;
                Ok("Down revealed the next leftover in high contrast".into())
            },
            settle: 400,
            early: false,
        },
        page_step("leftovers-scroll-reset-after-keyboard", |app, cx| {
            app.hc_forced = None;
            app.event(cx, Event::Contrast(false));
            app.view.left_scroll = mdshared_ui::scroll::SmoothScroll::new();
        }),
        Step {
            name: "leftovers-unticked-reason",
            act: |app, _| {
                let l = &mut app.model.flow.leftovers;
                if let Some(item) = l
                    .items()
                    .iter()
                    .find(|item| item.is_user_data() && !item.checked)
                {
                    let id = item.candidate_id;
                    let calls = l.select(id);
                    app.model.flow.ltake(calls);
                    app.view.reveal_leftover = Some(id);
                }
            },
            check: check_unticked_reason,
            settle: 650,
            early: false,
        },
        Step {
            name: "leftovers-unticked-reason-contrast",
            act: |app, cx| {
                app.hc_forced = Some(true);
                app.event(cx, Event::Contrast(true));
            },
            check: |app| {
                want(app.hc, "the review uses the high-contrast palette")?;
                check_unticked_reason(app)
            },
            settle: 650,
            early: false,
        },
        Step {
            name: "leftovers-copy-registry-path-reveal",
            act: context_copy::select_registry,
            check: context_copy::registry_selected,
            settle: 300,
            early: false,
        },
        page_step("leftovers-copy-registry-path-focus", |app, cx| {
            context_copy::reveal(app, cx, id("CopyPathButton"));
        }),
        Step {
            name: "leftovers-copy-registry-path",
            act: |app, cx| {
                app.script_copied_body = None;
                app.click(cx, id("CopyPathButton"));
            },
            check: context_copy::registry_copied,
            settle: 250,
            early: false,
        },
        Step {
            name: "leftovers-copy-path-failure",
            act: |app, cx| {
                app.note = context_copy::path_press(app, cx).err().unwrap_or_default();
            },
            check: |app| {
                want(app.note.is_empty(), &app.note)?;
                Ok("clipboard failure was reported".into())
            },
            settle: 250,
            early: false,
        },
        Step {
            name: "leftovers-copy-path-stale-release",
            act: |app, cx| {
                if app.note.is_empty() {
                    app.note = context_copy::release_path_press(app, cx)
                        .err()
                        .unwrap_or_default();
                }
            },
            check: |app| {
                want(app.note.is_empty(), &app.note)?;
                Ok("the stale press copied nothing".into())
            },
            settle: 250,
            early: false,
        },
        page_step("leftovers-restore-contrast", |app, cx| {
            app.hc_forced = None;
            app.event(cx, Event::Contrast(false));
            leftovers_scroll(app, false);
        }),
        Step {
            name: "leftovers-hover-item-tick",
            act: |app, cx| {
                app.leftovers_hover_check = None;
                let selected = app.model.flow.leftovers.selected().copied();
                let found = app.ctls.iter().find_map(|c| {
                    if c.id.0 != "ItemTick" || c.disabled || c.rect.w <= 0.0 || c.rect.h <= 0.0 {
                        return None;
                    }
                    let idx = c.id.1.checked_sub(1)? as usize;
                    let item = app.model.flow.leftovers.items().get(idx)?;
                    if selected == Some(item.candidate_id) {
                        return None;
                    }
                    let row = app.ctl(Id("Item", c.id.1))?;
                    (row.rect.h >= 40.0 && row.rect.w >= 60.0).then_some((c.id.1, c.rect))
                });
                if let Some((n, rect)) = found {
                    app.note = n.to_string();
                    app.event(
                        cx,
                        Event::PointerMove {
                            x: rect.cx(),
                            y: rect.cy(),
                        },
                    );
                } else {
                    app.note.clear();
                }
            },
            check: |app| {
                let n: u32 = app
                    .note
                    .parse()
                    .map_err(|_| "no visible unselected ItemTick to hover")?;
                want(
                    app.hover == Some(Id("ItemTick", n)),
                    format!("expected hover on ItemTick({n}), got {:?}", app.hover),
                )?;
                app.leftovers_hover_check
                    .clone()
                    .ok_or("no painted row hover check for ItemTick")?
            },
            settle: 250,
            early: false,
        },
        Step {
            name: "leftovers-hover-group-tick",
            act: |app, cx| {
                app.leftovers_hover_check = None;
                if let Some(tick) = app.ctl(Id("GroupTick", 1)).filter(|c| !c.disabled) {
                    let (x, y) = (tick.rect.cx(), tick.rect.cy());
                    app.event(cx, Event::PointerMove { x, y });
                }
            },
            check: |app| {
                want(
                    app.hover == Some(Id("GroupTick", 1)),
                    format!("expected hover on GroupTick(1), got {:?}", app.hover),
                )?;
                app.leftovers_hover_check
                    .clone()
                    .ok_or("no painted header hover check for GroupTick")?
            },
            settle: 250,
            early: false,
        },
        Step {
            name: "leftovers-tick-and-evidence",
            act: |app, cx| {
                let l = &app.model.flow.leftovers;
                let n = l
                    .items()
                    .iter()
                    .position(|i| i.checked)
                    .map_or(0, |i| i + 1);
                app.note = n.to_string();
                app.click(cx, Id("ItemTick", n as u32));
            },
            check: |app| {
                let n: usize = app.note.parse().unwrap_or(0);
                let l = &app.model.flow.leftovers;
                let item = l
                    .items()
                    .get(n.wrapping_sub(1))
                    .ok_or("no ticked item to start")?;
                want(!item.checked, "the box unticked it")?;
                want(
                    l.selected() == Some(&item.candidate_id),
                    "the evidence pane follows the box",
                )?;
                let shown = app
                    .ctl(id("DPath"))
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                want(
                    shown == item.display_name,
                    format!("evidence shows {shown}"),
                )?;
                has(app, "DEvidence")?;
                Ok(format!("unticked {}", item.display_name))
            },
            settle: 1400,
            early: false,
        },
        Step {
            name: "leftovers-group-box",
            act: |app, cx| {
                app.click(cx, Id("GroupTick", 1));
            },
            check: |app| {
                let l = &app.model.flow.leftovers;
                let h = l.group_header(0, 0).ok_or("no first group")?;
                let c = app.ctl(Id("GroupTick", 1)).ok_or("no group box")?;
                want(
                    c.role == Role::Check(h.checked),
                    format!("the group box is drawn {:?}, is {:?}", c.role, h.checked),
                )?;
                Ok(format!("{}: {:?}", h.name, h.checked))
            },
            settle: 600,
            early: false,
        },
    ];
    s.extend(leftovers_m4_steps());
    s.extend(vec![
        Step {
            name: "leftovers-expanders",
            act: |app, cx| {
                app.note = format!(
                    "{:?}",
                    app.model
                        .flow
                        .leftovers
                        .groups()
                        .first()
                        .map(|g| g.expanded)
                );
                app.click(cx, Id("Group", 1));
            },
            check: |app| {
                let g = app
                    .model
                    .flow
                    .leftovers
                    .groups()
                    .first()
                    .ok_or("no group")?;
                want(
                    format!("{:?}", Some(!g.expanded)) == app.note,
                    "the group opened or closed",
                )?;
                Ok(format!("first group expanded: {}", g.expanded))
            },
            settle: 600,
            early: false,
        },
        // UI step 6: an item of the open review is a search result; Show in review selects it
        // and scrolls to it, and changes no tick.
        Step {
            name: "search-shows-a-leftover",
            act: |app, cx| {
                use crate::search_bar::Target;
                let l = &app.model.flow.leftovers;
                let Some(item) = l.items().last() else { return };
                let (candidate, name) = (item.candidate_id, item.display_name.clone());
                let query: String = name
                    .chars()
                    .rev()
                    .take(14)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect();
                let ticks = format!("{:?}", ticked_leftovers(app));
                app.search_frame_check = None;
                app.press_key(cx, KeyName::Char('k'), CTRL);
                app.type_text(cx, &query);
                // To its row (the Programs group may come first), then Enter.
                for _ in 0..app.view.title_search.widget.results().len() {
                    let title = &app.view.title_search;
                    let here = title.widget.current().and_then(|(id, _)| title.target(id));
                    if here == Some(&Target::Leftover(candidate)) {
                        break;
                    }
                    app.press_key(cx, KeyName::Down, NONE);
                }
                app.note = format!("{name}|{ticks}");
                app.press_key(cx, KeyName::Enter, NONE);
            },
            check: |app| {
                let (name, ticks) = app.note.split_once('|').ok_or("no leftover to find")?;
                want(
                    !app.view.title_search.widget.is_open(),
                    "Show in review left the search open",
                )?;
                want(
                    app.model.page == Page::Pipeline,
                    format!("Show in review went to {:?}", app.model.page),
                )?;
                let n = app.model.flow.leftovers.items().len();
                in_pane(app, n)?;
                let row = app
                    .ctl(Id("Item", n as u32))
                    .ok_or("the item's row is not drawn")?
                    .rect;
                want(
                    app.view.left_area.contains(row.cx(), row.cy()),
                    format!("{name}'s row {row:?} is out of view"),
                )?;
                want(
                    format!("{:?}", ticked_leftovers(app)) == ticks,
                    "Show in review changed a tick",
                )?;
                Ok(format!("{name} is selected and in view, no tick changed"))
            },
            settle: 900,
            early: false,
        },
        // S1: another page's launch asks before it ends the review the session holds, and
        // "Not now" leaves it, the asking page saying why.
        page_step("takeover-to-history", |app, cx| {
            app.click(cx, id("NavHistory"));
        }),
        scroll_step("takeover-pane-into-view", history_end),
        Step {
            name: "takeover-asks",
            act: |app, cx| {
                app.click(cx, id("ShowItems"));
            },
            check: |app| {
                let t = app
                    .model
                    .flow
                    .takeover
                    .as_ref()
                    .ok_or("no question was asked")?;
                has(app, "TakeoverEndButton")?;
                has(app, "TakeoverNotNowButton")?;
                let title = app
                    .ctl(id("DialogTitle"))
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                want(
                    title.starts_with("End the leftovers review of"),
                    format!("the question is {title:?}"),
                )?;
                want(
                    app.focus.focused() == Some(id("TakeoverNotNowButton")),
                    "the keyboard starts on Not now",
                )?;
                Ok(format!("{title} ({:?} for {:?})", t.holder, t.asking))
            },
            settle: 900,
            early: false,
        },
        Step {
            name: "takeover-not-now",
            act: |app, cx| {
                app.click(cx, id("TakeoverNotNowButton"));
            },
            check: |app| {
                want(app.model.flow.takeover.is_none(), "the question closed")?;
                want(
                    app.model.flow.leftovers.phase() == LeftoversPhase::Review,
                    "the review is kept",
                )?;
                let holder = app.link.as_ref().and_then(|l| l.broker.holder());
                want(
                    holder == Some(crate::link::Owner::Leftovers),
                    format!("the session is the review's, is {holder:?}'s"),
                )?;
                let bar = app
                    .ctl(id("InfoBarHost"))
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                want(
                    bar.contains("in use by the Leftovers page"),
                    format!("History's bar says {bar:?}"),
                )?;
                Ok(bar)
            },
            settle: 700,
            early: false,
        },
        // S3: History's bar closes on History, not on the Uninstall page.
        scroll_step("history-bar-into-view", history_top),
        Step {
            name: "history-bar-closes",
            act: |app, cx| {
                app.note = app.model.flow_bars().len().to_string();
                app.click(cx, Id("HBarClose", 1));
            },
            check: |app| {
                let bar = app
                    .ctl(id("InfoBarHost"))
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                want(
                    !bar.contains("in use by the Leftovers page"),
                    format!("the bar is still there: {bar:?}"),
                )?;
                want(
                    app.model.flow_bars().len().to_string() == app.note
                        && app.model.flow.hidden.is_empty(),
                    "the Uninstall page's bars are untouched",
                )?;
                Ok("closed on History".to_string())
            },
            settle: 500,
            early: false,
        },
        page_step("takeover-back-to-leftovers", |app, cx| {
            app.press_key(cx, KeyName::Char('2'), CTRL);
        }),
        Step {
            name: "leftovers-asks-about-holder",
            act: |app, cx| {
                app.click(cx, Id("Group", 1));
                let held = crate::sample_broker::HELD_SAMPLE_ITEM
                    .parse()
                    .expect("sample candidate id");
                app.model.flow.leftovers.set_checked(&held, true);
                app.click(cx, id("MoveButton"));
            },
            check: |app| {
                has(app, "LockerTitleText")?;
                has(app, "CloseLockersButton")?;
                has(app, "RebootLockersButton")?;
                let holder = app
                    .ctl(Id("LockerOfferText", 1))
                    .ok_or("missing holder name")?;
                want(
                    holder.label.contains(crate::sample_broker::SAMPLE_HOLDER),
                    &holder.label,
                )?;
                want(
                    !app.model.flow.leftovers.prompt_up(),
                    "the security prompt is waiting for a choice",
                )?;
                Ok(holder.label.clone())
            },
            settle: 1800,
            early: false,
        },
        // Step 4: the subtitle of the holder choice, then Escape back to the same ticks with no
        // broker request (DESIGN_1_0 step 8; audit 23), and the choice again.
        Step {
            name: "leftovers-holder-subtitle",
            act: |app, _| {
                app.note = app.model.flow.leftovers.selected_count().to_string();
            },
            check: |app| {
                let sub = label_of(app, "SubtitleText");
                want(
                    sub == ltext::LOCKER_SUBTITLE,
                    format!("the subtitle says {sub:?}"),
                )?;
                has(app, "BackToReview")?;
                Ok(sub)
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "leftovers-holder-escape",
            act: |app, cx| {
                app.press_key(cx, KeyName::Escape, NONE);
            },
            check: |app| {
                reviewing(app)?;
                let l = &app.model.flow.leftovers;
                want(l.locker_offers().is_none(), "the choice is gone")?;
                want(l.code().is_none(), "the plan is dropped")?;
                want(!l.prompt_up(), "no security prompt was asked for")?;
                want(
                    l.selected_count().to_string() == app.note,
                    format!(
                        "the ticks changed: {} then {}",
                        app.note,
                        l.selected_count()
                    ),
                )?;
                // Escape leaves the keyboard where the "Back to review" link does: on Move.
                want(
                    app.focus.focused() == Some(id("MoveButton")),
                    format!("the keyboard is on {:?}", app.focus.focused()),
                )?;
                Ok("back to the review, the same ticks".to_string())
            },
            settle: 800,
            early: false,
        },
        // Review F3: with eight holders, some that stay open with a long reason, the choice is
        // taller than a compact window: its facts scroll inside the card and the two choices and
        // the link stay pinned in view.
        Step {
            name: "leftovers-many-holders",
            act: |app, cx| {
                app.note = app.model.flow.leftovers.selected_count().to_string();
                crate::sample_broker::MANY_HOLDERS
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                app.click(cx, id("MoveButton"));
            },
            check: |app| {
                let n = app
                    .model
                    .flow
                    .leftovers
                    .locker_offers()
                    .map_or(0, <[_]>::len);
                want(n == 8, format!("{n} holders offered"))?;
                let (w, h) = app.view.drawn_size;
                for b in ["CloseLockersButton", "RebootLockersButton", "BackToReview"] {
                    let r = app.ctl(id(b)).ok_or(format!("no {b}"))?.rect;
                    want(
                        r.y >= 0.0 && r.bottom() <= h && r.x >= 0.0 && r.right() <= w,
                        format!("{b} at {r:?} is out of the {w} x {h} window"),
                    )?;
                }
                let v = &app.view;
                let scrolls = v.page_content > v.page_area.h + 0.5;
                if scrolls {
                    let close = app
                        .ctl(id("CloseLockersButton"))
                        .map(|c| c.rect.y)
                        .unwrap_or(0.0);
                    want(
                        v.page_area.bottom() <= close,
                        "the scrolling facts run under the buttons",
                    )?;
                }
                Ok(format!("8 holders, the facts scroll: {scrolls}"))
            },
            settle: 1800,
            early: false,
        },
        Step {
            name: "leftovers-many-holders-scrolled",
            act: |app, cx| {
                let r = app.view.page_area;
                app.event(
                    cx,
                    Event::PointerMove {
                        x: r.cx(),
                        y: r.cy(),
                    },
                );
                for _ in 0..24 {
                    app.event(
                        cx,
                        Event::Wheel {
                            dx: 0.0,
                            dy: -120.0,
                            precise: true,
                        },
                    );
                }
            },
            check: |app| {
                let v = &app.view;
                if v.page_content > v.page_area.h + 0.5 {
                    want(v.page_scroll.target() > 0.0, "the facts did not scroll")?;
                    let last = app.ctl(Id("LockerOfferText", 8)).map_or(0.0, |c| c.rect.h);
                    want(last > 0.0, "the last holder came into view")?;
                }
                has(app, "CloseLockersButton")?;
                Ok(format!("at {}", v.page_scroll.target()))
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "leftovers-many-holders-back",
            act: |app, cx| {
                crate::sample_broker::MANY_HOLDERS
                    .store(false, std::sync::atomic::Ordering::Relaxed);
                app.press_key(cx, KeyName::Escape, NONE);
            },
            check: |app| {
                reviewing(app)?;
                let l = &app.model.flow.leftovers;
                want(l.locker_offers().is_none(), "the choice is gone")?;
                want(
                    l.selected_count().to_string() == app.note,
                    "the ticks changed",
                )?;
                Ok("back, the same ticks".to_string())
            },
            settle: 800,
            early: false,
        },
        Step {
            name: "leftovers-asks-again",
            act: |app, cx| {
                app.click(cx, id("MoveButton"));
            },
            check: |app| {
                has(app, "LockerTitleText")?;
                has(app, "CloseLockersButton")?;
                Ok(label_of(app, "LockerTitleText"))
            },
            settle: 1800,
            early: false,
        },
        Step {
            name: "leftovers-move-waits",
            act: |app, cx| {
                crate::sample_broker::LONG_MOVE_RECEIPT
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                app.click(cx, id("CloseLockersButton"));
            },
            check: |app| {
                want(
                    app.model.flow.leftovers.phase() == LeftoversPhase::Waiting,
                    format!("waiting, is {:?}", app.model.flow.leftovers.phase()),
                )?;
                let t = app
                    .ctl(id("WaitingTitleText"))
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                want(
                    t.starts_with("Confirm") && t.contains("Purge security prompt"),
                    format!("the wait says {t}"),
                )?;
                has(app, "WaitingCodeText")?;
                // The plan's scope and who selected it, and the holder choice it was sent with
                // (DESIGN_1_0 step 9; mockup "Security prompt" facts).
                let fact = |k| {
                    app.ctl(Id("WaitingFactText", k))
                        .map(|c| c.label.clone())
                        .unwrap_or_default()
                };
                let (sel, lock) = (fact(1), fact(2));
                want(
                    sel.starts_with("Selection: ")
                        && sel.contains(" from the review")
                        && sel.contains(" by "),
                    format!("the selection fact is {sel:?}"),
                )?;
                want(
                    lock == "Locker choice: Close the listed holders",
                    format!("the holder choice fact is {lock:?}"),
                )?;
                Ok(format!("{t} | {sel} | {lock}"))
            },
            settle: 1800,
            early: false,
        },
        Step {
            name: "leftovers-moved",
            act: nothing,
            check: |app| {
                want(
                    app.model.flow.leftovers.phase() == LeftoversPhase::Result,
                    format!("moved, is {:?}", app.model.flow.leftovers.phase()),
                )?;
                for name in [
                    "ResultTitleText",
                    "ResultDetailText",
                    "UndoAllButton",
                    "DoneButton",
                ] {
                    has(app, name)?;
                }
                let lines = app.model.flow.leftovers.locker_outcomes();
                want(
                    lines.iter().any(|line| {
                        line.contains(crate::sample_broker::SAMPLE_HOLDER)
                            && line.contains("closed gracefully")
                    }),
                    format!("closure result: {lines:?}"),
                )?;
                Ok(app.model.flow.leftovers.result_title_text().to_string())
            },
            settle: 3500,
            early: true,
        },
        Step {
            name: "leftovers-undone",
            act: |app, cx| {
                app.click(cx, id("UndoAllButton"));
            },
            check: |app| {
                want(
                    app.model.flow.leftovers.phase() == LeftoversPhase::Undone,
                    format!("undone, is {:?}", app.model.flow.leftovers.phase()),
                )?;
                has(app, "UndoTitleText")?;
                has(app, "UndoDetailText")?;
                Ok(app.model.flow.leftovers.undo_title_text().to_string())
            },
            settle: 5000,
            early: true,
        },
        // Plan step 5: History on the toolkit's timeline (TK-22), the storage card, the list and
        // the pane "Restore from this point". Reads are answered from the sample; every change
        // is refused with "Sample data".
        Step {
            name: "history",
            act: |app, cx| {
                app.click(cx, id("NavHistory"));
            },
            check: |app| {
                want(app.model.page == Page::History, "on History")?;
                for name in [
                    "CheckInterrupted",
                    "StorageCard",
                    "HTimeline",
                    "DTitle",
                    "DNote",
                    "DFactCleanup",
                    "DFactFiles",
                    "DFactBackups",
                    "RestoreAll",
                    "ShowItems",
                    "HDeleteNow",
                    "ReviewButton",
                    "EmptyQuarantineButton",
                    "OpenStorage",
                ] {
                    has(app, name)?;
                }
                has_id(app, Id(crate::screens::history::VIEW, 1))?;
                has_id(app, Id(crate::screens::history::VIEW, 2))?;
                let h = &app.model.history.page;
                want(h.sessions().len() == 8, "the sample's eight cleanups")?;
                want(
                    h.selected().is_some_and(|s| s.name == "Zoom Workplace"),
                    "the newest is selected",
                )?;
                let tl = &app.view.hist.tl;
                want(
                    app.view.hist.layout.is_some_and(|l| l.count == 8),
                    "the strip has eight points",
                )?;
                let titles: Vec<&str> = tl.points().iter().map(|p| p.title.as_str()).collect();
                want(
                    titles.first() == Some(&"Adobe Reader XI")
                        && titles.last() == Some(&"Zoom Workplace"),
                    format!("oldest left, newest right: {titles:?}"),
                )?;
                want(
                    tl.selected_key() == h.selected().map(|s| &s.id),
                    "the strip's point is the page's cleanup",
                )?;
                Ok(format!("{} cleanups", h.sessions().len()))
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "history-storage",
            act: nothing,
            check: |app| {
                let said = label_of(app, "StorageCard");
                want(
                    said.starts_with("Quarantine storage: 71.9 MB held \u{b7} 6 cleanups"),
                    format!("the card says {said:?}"),
                )?;
                want(
                    said.contains("1.2 MB eligible for deletion"),
                    format!("what is eligible: {said:?}"),
                )?;
                let bar = label_of_id(app, Id("StorageBar", 1));
                want(
                    bar.starts_with("C:") && bar.contains("10.0 GB"),
                    format!("the first volume's bar: {bar:?}"),
                )?;
                // Retention reads as eligibility, never as a deadline for putting back.
                let bars = bar_texts(app);
                want(
                    bars.iter().any(|b| {
                        b.contains("eligible for deletion")
                            && b.contains("remain available for recovery")
                    }),
                    format!("the retention notice: {bars:?}"),
                )?;
                want(
                    app.ctl(id("ReviewButton")).is_some_and(|c| !c.disabled),
                    "something can be reviewed for deletion",
                )?;
                Ok(said)
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "history-labels",
            act: nothing,
            check: |app| {
                // No label is cut for good: each point's accessible name has its date, time,
                // whole name and state, and the pane's facts say whole dates.
                let tl = &app.view.hist.tl;
                for p in tl.points() {
                    let said = p.spoken_name();
                    want(
                        said.contains(&p.title) && !said.contains('\u{2026}'),
                        format!("{said:?} lacks {:?}", p.title),
                    )?;
                }
                let long = tl
                    .points()
                    .iter()
                    .find(|p| p.title == "Microsoft Visual Studio Code")
                    .ok_or("the long name is in the sample")?;
                want(
                    long.spoken_name().ends_with("Interrupted"),
                    format!("the long one says its state: {}", long.spoken_name()),
                )?;
                let h = &app.model.history.page;
                let s = h.selected().ok_or("none selected")?;
                let files = label_of(app, "DFactFiles");
                want(
                    files == format!("Eligible for deletion on {}", s.file_until()),
                    format!("Files eligibility says {files:?}"),
                )?;
                let l = app.view.hist.layout.ok_or("no strip")?;
                want(
                    l.column_w >= timeline::MIN_COLUMN,
                    format!("a column is {} wide", l.column_w),
                )?;
                history_whole_columns(app)?;
                Ok(long.spoken_name())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "history-long-title-tip",
            act: |app, cx| {
                if let Some(at) = session_point(app, "Microsoft Visual Studio Code")
                    && let Some((x, y)) = point_middle(app, at)
                {
                    app.event(cx, Event::PointerMove { x, y });
                }
            },
            check: |app| {
                let at = session_point(app, "Microsoft Visual Studio Code").ok_or("no point")?;
                want(
                    app.view.hist.tl.hovered() == timeline::Hit::Point(at),
                    format!("hovering {:?}", app.view.hist.tl.hovered()),
                )?;
                want(
                    app.view.page_tip_shown == Some(Id("HPointTip", at as u32 + 1)),
                    format!("the whole name is the tip: {:?}", app.view.page_tip_shown),
                )?;
                Ok("the cut name is whole under the pointer".to_string())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "history-short-title-no-tip",
            act: |app, cx| {
                if let Some(at) = session_point(app, "Zoom Workplace")
                    && let Some((x, y)) = point_middle(app, at)
                {
                    app.event(cx, Event::PointerMove { x, y });
                }
            },
            check: |app| {
                let at = session_point(app, "Zoom Workplace").ok_or("no point")?;
                want(
                    app.view.hist.tl.hovered() == timeline::Hit::Point(at),
                    format!("hovering {:?}", app.view.hist.tl.hovered()),
                )?;
                want(
                    app.view.page_tip_shown.is_none(),
                    "a name that fits has no tip",
                )?;
                Ok("no tip for a whole name".to_string())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "history-click-point",
            act: |app, cx| {
                if let Some(at) = session_point(app, "CCleaner")
                    && let Some((x, y)) = point_middle(app, at)
                {
                    app.click_at(cx, x, y);
                }
            },
            check: |app| {
                let h = &app.model.history.page;
                want(
                    h.selected().is_some_and(|s| s.name == "CCleaner"),
                    "CCleaner selected by the click",
                )?;
                want(
                    app.view.hist.tl.selected_key() == h.selected().map(|s| &s.id),
                    "the strip follows",
                )?;
                want(
                    app.focus.focused() == Some(crate::screens::history::TIMELINE),
                    "the keyboard is on the strip",
                )?;
                Ok("CCleaner".to_string())
            },
            settle: 500,
            early: false,
        },
        scroll_step("history-pane-into-view", history_end),
        Step {
            name: "history-items",
            act: |app, cx| {
                app.click(cx, id("ShowItems"));
            },
            check: |app| {
                let h = &app.model.history.page;
                want(h.items().is_some_and(|i| i.len() == 4), "its four items")?;
                has(app, "DItems")?;
                Ok("four items".to_string())
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "history-item-ticked",
            act: |app, cx| {
                app.click(cx, Id("DItemTick", 1));
            },
            check: |app| {
                let h = &app.model.history.page;
                want(h.checked_count() == 1, "one ticked")?;
                has_id(app, Id("DItemTick", 4))?;
                let label = label_of(app, "RestoreSelected");
                want(
                    label == "Put back 1 selected\u{2026}",
                    format!("the button says {label:?}"),
                )?;
                Ok(label)
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "history-restore-refused",
            act: |app, cx| {
                app.click(cx, id("RestoreSelected"));
            },
            check: |app| {
                let h = &app.model.history.page;
                let error = h.action_error().unwrap_or_default();
                want(
                    error.contains("Sample data"),
                    format!("the error says {error:?}"),
                )?;
                want(!h.busy(), "nothing waits")?;
                let bar = bar_texts(app).first().cloned().unwrap_or_default();
                want(
                    bar.starts_with("Couldn't finish that."),
                    format!("the bar says {bar:?}"),
                )?;
                Ok(bar)
            },
            settle: 700,
            early: false,
        },
        scroll_step("history-top", history_top),
        Step {
            name: "history-interrupted",
            act: |app, cx| {
                if let Some(at) = session_point(app, "Microsoft Visual Studio Code")
                    && let Some((x, y)) = point_middle(app, at)
                {
                    app.click_at(cx, x, y);
                }
            },
            check: |app| {
                let h = &app.model.history.page;
                want(
                    h.selected().is_some_and(|s| s.interrupted),
                    "the interrupted cleanup",
                )?;
                has(app, "RecoverResume")?;
                has(app, "RecoverRollBack")?;
                let bars = bar_texts(app);
                want(
                    !bars
                        .iter()
                        .any(|b| b.starts_with("An earlier cleanup was interrupted")),
                    format!("no notice of what is selected: {bars:?}"),
                )?;
                Ok("Resume and Roll back offered in its pane".to_string())
            },
            settle: 700,
            early: false,
        },
        // The waiting lines of Roll back and Resume, shown as they are while the administrator
        // part starts (the sample never starts one, so the launch is answered here: "Not now").
        Step {
            name: "history-rollback-waiting-line",
            act: |app, cx| {
                let _ = app.model.history.page.recover(true);
                app.view.page_dirty = true;
                cx.request_redraw_all();
            },
            check: |app| recovery_waiting_bar(app, purge_ui_model::history::text::CONFIRM_ROLLBACK),
            settle: 500,
            early: false,
        },
        Step {
            name: "history-resume-waiting-line",
            act: |app, cx| {
                end_recovery_wait(app);
                let _ = app.model.history.page.recover(false);
                app.view.page_dirty = true;
                cx.request_redraw_all();
            },
            check: |app| recovery_waiting_bar(app, purge_ui_model::history::text::CONFIRM_RESUME),
            settle: 500,
            early: false,
        },
        Step {
            name: "history-recovery-waiting-ended",
            act: |app, cx| {
                app.view.page_dirty = true;
                cx.request_redraw_all();
                end_recovery_wait(app);
                // Choosing another cleanup and back clears the "not started" answer.
                let h = &mut app.model.history.page;
                let ids: Vec<_> = h
                    .sessions()
                    .iter()
                    .map(|s| (s.id.clone(), s.interrupted))
                    .collect();
                if let (Some((other, _)), Some((interrupted, _))) =
                    (ids.iter().find(|(_, i)| !i), ids.iter().find(|(_, i)| *i))
                {
                    h.select(other);
                    h.select(interrupted);
                }
            },
            check: |app| {
                let h = &app.model.history.page;
                want(
                    !h.busy() && h.action_info().is_none() && h.action_error().is_none(),
                    "the recovery wait left a bar behind",
                )?;
                want(
                    h.selected().is_some_and(|s| s.interrupted),
                    "the interrupted cleanup",
                )?;
                has(app, "RecoverRollBack")?;
                Ok("back to the interrupted cleanup".to_string())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "history-list-view",
            act: |app, cx| {
                app.click(cx, Id(crate::screens::history::VIEW, 2));
            },
            check: |app| {
                want(app.view.hist.list, "the list is chosen")?;
                want(
                    app.ctl(crate::screens::history::TIMELINE).is_none(),
                    "no strip under the list",
                )?;
                for k in 1..=8u32 {
                    has_id(app, Id("Op", k))?;
                }
                want(
                    app.model
                        .history
                        .page
                        .selected()
                        .is_some_and(|s| s.interrupted),
                    "the point persists",
                )?;
                Ok("eight rows".to_string())
            },
            settle: 600,
            early: false,
        },
        scroll_step("history-scroll-past-first-cleanup", |app, _| {
            if let Some((bottom, target)) = app
                .ctl(Id("Op", 1))
                .and_then(|c| c.scroll_targets[0].map(|target| (c.layout_rect.bottom(), target)))
            {
                let offset = target.offset + bottom - target.view.y + 4.0;
                app.view
                    .page_scroll
                    .jump_to(offset, target.content, target.view.h);
            }
        }),
        Step {
            name: "history-up-reaches-previous-cleanup",
            act: |app, cx| {
                app.hc_forced = Some(true);
                app.event(cx, Event::Contrast(true));
                let rows: Vec<_> = app.ctls.iter().filter(|c| c.id.0 == "Op").collect();
                app.note.clear();
                if let Some(pair) = rows
                    .windows(2)
                    .find(|p| p[0].rect.h == 0.0 && p[1].rect.h > 0.0)
                    .or_else(|| {
                        rows.windows(2)
                            .find(|p| p[0].rect.h > 0.0 && p[1].rect.h > 0.0)
                    })
                {
                    let (from, to) = (pair[1].id, pair[0].id);
                    app.note = to.1.to_string();
                    app.focus.focus(from);
                    app.press_key(cx, KeyName::Up, NONE);
                }
            },
            check: |app| {
                let target = Id("Op", app.note.parse().map_err(|_| "no previous cleanup")?);
                want(
                    app.hc && app.focus.is_focused(target),
                    "Up reached the previous cleanup",
                )?;
                want(
                    app.ctl(target)
                        .is_some_and(|c| c.rect.h > 0.0 && c.role == Role::Item(true)),
                    "the cleanup is visible and selected",
                )?;
                Ok("Up reached the preceding cleanup in high contrast".into())
            },
            settle: 350,
            early: false,
        },
        page_step("history-list-return-from-keyboard", |app, cx| {
            app.hc_forced = None;
            app.event(cx, Event::Contrast(false));
            history_end(app, cx);
        }),
        Step {
            name: "history-list-select",
            act: |app, cx| {
                // The newest, as the list's first row of the page's order (`Op` 1).
                app.click(cx, Id("Op", 1));
            },
            check: |app| {
                let h = &app.model.history.page;
                want(
                    h.selected().is_some_and(|s| s.name == "Zoom Workplace"),
                    "Zoom Workplace selected from the list",
                )?;
                Ok("Zoom Workplace".to_string())
            },
            settle: 500,
            early: false,
        },
        scroll_step("history-toolbar-into-view", history_top),
        Step {
            name: "history-timeline-view",
            act: |app, cx| {
                app.click(cx, Id(crate::screens::history::VIEW, 1));
            },
            check: |app| {
                want(!app.view.hist.list, "the timeline is chosen")?;
                let h = &app.model.history.page;
                want(
                    app.view.hist.tl.selected_key() == h.selected().map(|s| &s.id),
                    "the focused point persists across the views",
                )?;
                want(
                    h.selected().is_some_and(|s| s.name == "Zoom Workplace"),
                    "still Zoom Workplace",
                )?;
                Ok("Zoom Workplace".to_string())
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "history-keys",
            act: |app, cx| {
                app.focus.focus(crate::screens::history::TIMELINE);
                app.press_key(cx, KeyName::Left, NONE);
                app.press_key(cx, KeyName::Left, NONE);
                app.press_key(cx, KeyName::Home, NONE);
            },
            check: |app| {
                let h = &app.model.history.page;
                want(
                    h.selected().is_some_and(|s| s.name == "Adobe Reader XI"),
                    format!(
                        "Home chose the oldest, got {:?}",
                        h.selected().map(|s| &s.name)
                    ),
                )?;
                history_whole_columns(app)?;
                Ok("Left, Left, Home".to_string())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "history-keys-end",
            act: |app, cx| {
                app.press_key(cx, KeyName::Right, NONE);
                app.press_key(cx, KeyName::End, NONE);
            },
            check: |app| {
                let h = &app.model.history.page;
                want(
                    h.selected().is_some_and(|s| s.name == "Zoom Workplace"),
                    format!(
                        "End chose the newest, got {:?}",
                        h.selected().map(|s| &s.name)
                    ),
                )?;
                history_whole_columns(app)?;
                Ok("Right, End".to_string())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "history-drag-pans",
            act: |app, cx| {
                let l = app.view.hist.layout;
                app.note = format!(
                    "{}|{}",
                    app.model
                        .history
                        .page
                        .selected()
                        .map(|s| s.name.clone())
                        .unwrap_or_default(),
                    app.view.hist.tl.scroll_area().offset().0.round()
                );
                if let Some(at) = session_point(app, "CCleaner")
                    && let Some((x, y)) = point_middle(app, at)
                    && l.is_some()
                {
                    app.event(cx, Event::PointerMove { x, y });
                    app.event(
                        cx,
                        Event::Press {
                            x,
                            y,
                            button: Button::Left,
                            clicks: 1,
                        },
                    );
                    // Towards the oldest when the strip is scrolled to the newest end, else the other
                    // way: the pan has somewhere to go.
                    let dx = if l.is_some_and(|l| l.offset > 1.0) {
                        90.0
                    } else {
                        -90.0
                    };
                    app.event(cx, Event::PointerMove { x: x + dx * 0.6, y });
                    app.event(cx, Event::PointerMove { x: x + dx, y });
                    app.event(
                        cx,
                        Event::Release {
                            x: x + dx,
                            y,
                            button: Button::Left,
                        },
                    );
                }
            },
            check: |app| {
                let (name, off) = app.note.split_once('|').unwrap_or_default();
                let h = &app.model.history.page;
                want(
                    h.selected().is_some_and(|s| s.name == name),
                    "a drag selects nothing",
                )?;
                let now = app.view.hist.tl.scroll_area().offset().0.round();
                let l = app.view.hist.layout.ok_or("no strip")?;
                // With every point in view there is nothing to pan; with more, the strip moved.
                if l.max_offset > 1.0 {
                    want(
                        format!("{now}") != off,
                        format!("the strip stayed at {off} of {}", l.max_offset),
                    )?;
                } else {
                    want(format!("{now}") == off, "nothing to pan")?;
                }
                want(
                    app.view.hist.tl.pressed() == timeline::Hit::Nothing,
                    "the press ended",
                )?;
                Ok(format!("offset {off} to {now}"))
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "history-press-lost",
            act: |app, cx| {
                app.note = app
                    .model
                    .history
                    .page
                    .selected()
                    .map(|s| s.name.clone())
                    .unwrap_or_default();
                if let Some(at) = session_point(app, "Skype")
                    && let Some((x, y)) = point_middle(app, at)
                {
                    app.event(cx, Event::PointerMove { x, y });
                    app.event(
                        cx,
                        Event::Press {
                            x,
                            y,
                            button: Button::Left,
                            clicks: 1,
                        },
                    );
                    // The window loses the mouse here: no release comes, the host says so.
                    app.event(
                        cx,
                        Event::PressLost {
                            button: Button::Left,
                        },
                    );
                    app.event(
                        cx,
                        Event::Release {
                            x,
                            y,
                            button: Button::Left,
                        },
                    );
                }
            },
            check: |app| {
                want(
                    app.view.hist.tl.pressed() == timeline::Hit::Nothing,
                    "the press was let go",
                )?;
                let h = &app.model.history.page;
                want(
                    h.selected().is_some_and(|s| s.name == app.note),
                    "a lost press selects nothing",
                )?;
                Ok("PressLost cancelled it".to_string())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "history-earlier-later",
            act: |app, cx| {
                let Some(l) = app.view.hist.layout else {
                    return;
                };
                app.note = format!(
                    "{}|{}|{}",
                    l.can_earlier,
                    l.can_later,
                    app.view.hist.tl.scroll_area().offset().0.round()
                );
                // Earlier when the strip can go that way, else Later: a disabled one is pressed
                // as well and does nothing.
                let r = if l.can_earlier { l.earlier } else { l.later };
                app.click_at(cx, r.cx(), r.cy());
            },
            check: |app| {
                let mut it = app.note.split('|');
                let (earlier, later, off) = (
                    it.next() == Some("true"),
                    it.next() == Some("true"),
                    it.next().unwrap_or_default().to_string(),
                );
                let now = app.view.hist.tl.scroll_area().offset().0.round();
                if earlier {
                    want(
                        format!("{now}") != off,
                        format!("Earlier left the strip at {off}"),
                    )?;
                } else if !later {
                    want(
                        format!("{now}") == off,
                        "nothing to page: both are disabled",
                    )?;
                }
                history_whole_columns(app)?;
                Ok(format!("earlier {earlier}, later {later}: {off} to {now}"))
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "history-wheel",
            act: |app, cx| {
                let Some(l) = app.view.hist.layout else {
                    return;
                };
                app.note = format!(
                    "{}|{}",
                    l.max_offset > 1.0,
                    app.view.hist.tl.scroll_area().offset().0.round()
                );
                let (x, y) = (l.strip.cx(), l.strip.cy());
                app.event(cx, Event::PointerMove { x, y });
                app.event(
                    cx,
                    Event::Wheel {
                        dx: 0.0,
                        dy: 120.0,
                        precise: false,
                    },
                );
            },
            check: |app| {
                let (can, off) = app.note.split_once('|').unwrap_or_default();
                let now = app.view.hist.tl.scroll_area().offset().0.round();
                let l = app.view.hist.layout.ok_or("no strip")?;
                // A notch away from the user scrolls towards the oldest; with room to go it moves.
                if can == "true" && l.offset > 1.0 {
                    want(format!("{now}") != off, "the wheel did not move the strip")?;
                }
                Ok(format!("{off} to {now}"))
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "history-wheel-at-end",
            act: |app, cx| {
                history_top(app, cx);
                app.focus.focus(crate::screens::history::TIMELINE);
                app.press_key(cx, KeyName::End, NONE);
            },
            check: |app| {
                let l = app.view.hist.layout.ok_or("no strip")?;
                want(!l.can_later, "the strip is at its newest edge")?;
                history_whole_columns(app)?;
                Ok("the strip is at its newest edge".into())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "history-wheel-falls-through",
            act: |app, cx| {
                if let Some(l) = app.view.hist.layout {
                    app.event(
                        cx,
                        Event::PointerMove {
                            x: l.strip.cx(),
                            y: l.strip.cy(),
                        },
                    );
                    app.event(
                        cx,
                        Event::Wheel {
                            dx: 0.0,
                            dy: -120.0,
                            precise: false,
                        },
                    );
                }
            },
            check: |app| {
                let v = &app.view;
                let l = v.hist.layout.ok_or("no strip")?;
                want(!l.can_later, "the strip stayed at its newest edge")?;
                let room = (v.page_content - v.page_area.h).max(0.0);
                if starts_collapsed(app) {
                    want(room > 0.0, "the compact page must have room to scroll")?;
                }
                let moved = v.page_scroll.target();
                want(
                    (moved - room.min(120.0)).abs() < 0.5,
                    format!("the page moved {moved} DIP with {room} DIP of room"),
                )?;
                Ok(format!("the page moved {moved} DIP"))
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "history-snap-overflow",
            act: |app, cx| {
                history_top(app, cx);
                // The usual eight sample cleanups fit at the wider walk size.
                if app.view.hist.layout.is_some_and(|l| l.max_offset < 1.0) {
                    let mut index = purge_client::sample_history::index();
                    if let Some(oldest) = index.sessions.iter().min_by_key(|s| s.started).cloned() {
                        for n in 1..=4 {
                            let mut session = oldest.clone();
                            session.id =
                                purge_model::exec::session::SessionId::new(session.started, n);
                            session.app = format!("Sample cleanup {n}");
                            session.owner = None;
                            index.sessions.push(session);
                        }
                        let h = &mut app.model.history;
                        h.page.on_index(Ok(index), &h.clock);
                    }
                }
            },
            check: |app| {
                let l = app.view.hist.layout.ok_or("no strip")?;
                want(
                    l.max_offset >= l.column_w - 0.01,
                    "the strip has a column to scroll",
                )?;
                history_whole_columns(app)?;
                Ok(format!(
                    "{} cleanups, {} DIP to scroll",
                    l.count, l.max_offset
                ))
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "history-drag-snaps",
            act: |app, cx| {
                if let Some((x, y)) = history_pan_partway(app, cx) {
                    app.event(
                        cx,
                        Event::Release {
                            x,
                            y,
                            button: Button::Left,
                        },
                    );
                }
            },
            check: history_pan_snapped,
            settle: 400,
            early: false,
        },
        Step {
            name: "history-escape-snaps",
            act: |app, cx| {
                if history_pan_partway(app, cx).is_some() {
                    app.press_key(cx, KeyName::Escape, NONE);
                }
            },
            check: history_pan_snapped,
            settle: 400,
            early: false,
        },
        Step {
            name: "history-press-lost-snaps",
            act: |app, cx| {
                if history_pan_partway(app, cx).is_some() {
                    app.event(
                        cx,
                        Event::PressLost {
                            button: Button::Left,
                        },
                    );
                }
            },
            check: history_pan_snapped,
            settle: 400,
            early: false,
        },
        Step {
            name: "history-small-wheel-snaps",
            act: |app, cx| {
                if let Some(l) = app.view.hist.layout {
                    let (x, y) = (l.strip.cx(), l.strip.cy());
                    app.event(cx, Event::PointerMove { x, y });
                    let dy = if l.can_later { -WHEEL_LINE } else { WHEEL_LINE };
                    app.event(
                        cx,
                        Event::Wheel {
                            dx: 0.0,
                            dy,
                            precise: false,
                        },
                    );
                    let hist = &app.view.hist;
                    let target = hist.tl.scroll_area().offset().0;
                    app.note = format!("{}|{target}|{}", l.offset, hist.wheel_deadline.is_none());
                }
            },
            check: |app| {
                let (offsets, no_deadline) = app.note.rsplit_once('|').ok_or("no wheel event")?;
                let (before, target) = offsets.split_once('|').ok_or("no wheel movement")?;
                let before: f32 = before.parse().map_err(|_| "no starting offset")?;
                let target: f32 = target.parse().map_err(|_| "no snapped target")?;
                let l = app.view.hist.layout.ok_or("no strip")?;
                want(
                    no_deadline == "true" && ((target - before).abs() - l.column_w).abs() < 0.01,
                    format!("one notch from {before} immediately targeted {target}"),
                )?;
                want(
                    (l.offset - target).abs() < 0.01,
                    format!(
                        "one notch from {before} to {target} settled at {}",
                        l.offset
                    ),
                )?;
                history_whole_columns(app)?;
                Ok(format!("offset {before} to {}, one column", l.offset))
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "history-touchpad-idle-snaps",
            act: |app, cx| {
                if let Some(l) = app.view.hist.layout {
                    let (x, y) = (l.strip.cx(), l.strip.cy());
                    app.event(cx, Event::PointerMove { x, y });
                    let dy = if l.can_later { -WHEEL_LINE } else { WHEEL_LINE };
                    app.event(
                        cx,
                        Event::Wheel {
                            dx: 0.0,
                            dy,
                            precise: true,
                        },
                    );
                    let hist = &app.view.hist;
                    let free = hist.tl.scroll_area().offset().0;
                    let waiting = hist.wheel_deadline
                        == Some(cx.now() + std::time::Duration::from_millis(120));
                    app.note = format!("{}|{free}|{waiting}", l.offset);
                }
            },
            check: |app| {
                let (offsets, waiting) = app.note.rsplit_once('|').ok_or("no touchpad event")?;
                let (before, free) = offsets.split_once('|').ok_or("no touchpad movement")?;
                let before: f32 = before.parse().map_err(|_| "no starting offset")?;
                let free: f32 = free.parse().map_err(|_| "no free offset")?;
                let l = app.view.hist.layout.ok_or("no strip")?;
                want(
                    waiting == "true" && ((free - before).abs() - WHEEL_LINE).abs() < 0.01,
                    format!(
                        "the touchpad moved freely from {before} to {free} and armed the deadline"
                    ),
                )?;
                let target = before + l.column_w.copysign(free - before);
                want(
                    app.view.hist.wheel_deadline.is_none() && (l.offset - target).abs() < 0.01,
                    format!(
                        "the touchpad settled at {} after idle, expected {target}",
                        l.offset
                    ),
                )?;
                history_whole_columns(app)?;
                Ok(format!(
                    "offset {before} via {free} to {}, after idle",
                    l.offset
                ))
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "history-snap-fixture-reset",
            act: |app, _| {
                let h = &mut app.model.history;
                h.page
                    .on_index(Ok(purge_client::sample_history::index()), &h.clock);
            },
            check: |app| {
                want(
                    app.view.hist.tl.points().len() == 8,
                    "the normal sample is restored",
                )?;
                Ok("eight cleanups".into())
            },
            settle: 400,
            early: false,
        },
        scroll_step("history-tree-into-view", history_top),
        Step {
            name: "history-tree",
            act: |app, _| {
                app.focus.focus(crate::screens::history::TIMELINE);
                let mut tree = a11y::Tree::new(a11y::id("PurgeWindow"));
                tree.begin();
                let focus = app.build_tree(&mut tree, "Purge", 1.0);
                let u = tree.end(focus);
                let node = |n: accesskit::NodeId| {
                    u.nodes
                        .iter()
                        .find(|(i, _)| *i == n)
                        .map(|(_, x)| x.clone())
                };
                let list = node(a11y::id("HistoryList"));
                let options = list.as_ref().map_or(0, |l| l.children().len());
                let named = list.as_ref().is_some_and(|l| {
                    l.children().iter().any(|c| {
                        node(*c).is_some_and(|n| {
                            n.label().is_some_and(|s| {
                                s.contains("Microsoft Visual Studio Code")
                                    && s.ends_with("Interrupted")
                            })
                        })
                    })
                });
                let buttons = ["HistoryEarlier", "HistoryLater"].iter().all(|b| {
                    node(a11y::id(b)).is_some_and(|n| n.role() == accesskit::Role::Button)
                });
                let selected = list.as_ref().is_some_and(|l| {
                    l.children()
                        .iter()
                        .filter(|c| node(**c).is_some_and(|n| n.is_selected() == Some(true)))
                        .count()
                        == 1
                });
                let listbox = list.is_some_and(|l| {
                    l.role() == accesskit::Role::ListBox && l.label() == Some("Cleanup points")
                });
                let point_focus = node(focus).is_some_and(|n| {
                    n.role() == accesskit::Role::ListBoxOption && n.is_selected() == Some(true)
                });
                app.note =
                    format!("{listbox} {options} {named} {buttons} {selected} {point_focus}");
            },
            check: |app| {
                want(
                    app.note == "true 8 true true true true",
                    format!(
                        "list, points, whole name, buttons, one selected, focus on selection: {}",
                        app.note
                    ),
                )?;
                Ok(app.note.clone())
            },
            settle: 300,
            early: false,
        },
        scroll_step("history-delete-into-view", history_end),
        Step {
            name: "history-delete-items-read",
            act: |app, cx| {
                app.click(cx, id("ShowItems"));
            },
            check: |app| {
                has(app, "HTraceText")?;
                Ok("the selected cleanup's items and watch summary are shown".into())
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "history-delete-item-ticked",
            act: |app, cx| {
                app.click(cx, Id("DItemTick", 1));
            },
            check: |app| {
                // The watch summary and the wrapped restore actions give the wider window
                // enough content below the strip to scroll it behind the header button.
                want(
                    app.model.history.page.checked_count() == 1,
                    "one item ticked",
                )?;
                has(app, "RestoreSelected")?;
                Ok("Put back selected and Put back all are offered".into())
            },
            settle: 400,
            early: false,
        },
        scroll_step("history-delete-actions-into-view", history_end),
        Step {
            name: "history-delete-choice",
            act: |app, cx| {
                app.click(cx, id("HDeleteNow"));
            },
            check: delete_choice_fits,
            settle: 600,
            early: false,
        },
        Step {
            name: "history-delete-choice-escape",
            act: |app, cx| {
                app.press_key(cx, KeyName::Escape, NONE);
            },
            check: |app| {
                want(
                    app.model.quarantine.flyout.is_none(),
                    "Escape closed the choice",
                )?;
                want(
                    app.focus.focused() == Some(id("HDeleteNow")),
                    "the keyboard is back on Delete now",
                )?;
                Ok("closed".to_string())
            },
            settle: 400,
            early: false,
        },
        scroll_step("history-delete-actions-after-escape", history_end),
        Step {
            name: "history-delete-choice-reopen",
            act: |app, cx| {
                app.click(cx, id("HDeleteNow"));
            },
            check: |app| {
                want(app.model.quarantine.flyout.is_some(), "Delete now is open")?;
                Ok("Delete now is open".into())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "history-delete-choice-other-sidebar",
            act: toggle_delete_choice_sidebar,
            check: delete_choice_other_sidebar,
            settle: 650,
            early: false,
        },
        Step {
            name: "history-delete-choice-label",
            act: click_backup_label,
            check: |app| {
                want(
                    app.model
                        .quarantine
                        .flyout
                        .as_ref()
                        .is_some_and(|f| f.also_backups),
                    "clicking the warning label ticks the checkbox",
                )?;
                delete_choice_fits(app)
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "history-delete-choice-restore-sidebar",
            act: restore_delete_choice_sidebar,
            check: delete_choice_fits,
            settle: 650,
            early: false,
        },
        delete_outline_step("history-delete-choice-focus-outline", id("AlsoBackups")),
        Step {
            name: "history-end-with-delete-choice",
            act: history_end,
            check: delete_choice_fits,
            settle: 300,
            early: false,
        },
        Step {
            name: "history-header-overlap-fixture",
            act: |app, _| {
                let selected = app.model.history.page.selected().map(|s| s.id.clone());
                let mut index = purge_client::sample_history::index();
                if let Some(session) = index
                    .sessions
                    .iter_mut()
                    .find(|s| Some(&s.id) == selected.as_ref())
                {
                    session.app = format!("{} {}", session.app, "Long cleanup name ".repeat(12));
                    session.owner = None;
                }
                let h = &mut app.model.history;
                h.page.on_index(Ok(index), &h.clock);
            },
            check: |app| {
                let room = app.view.page_content - app.view.page_area.h;
                want(
                    room > 100.0,
                    format!("history fixture has {room:.1} DIP to scroll"),
                )?;
                Ok("a long cleanup name makes the pane scrollable".into())
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "history-strip-behind-header",
            act: |app, _| {
                if let Some(button) = app.ctl(id("CheckInterrupted")).map(|c| c.rect)
                    && let Some(l) = app.view.hist.layout
                {
                    let v = &mut app.view;
                    let to = v.page_scroll.target() + l.strip.cy() - button.cy();
                    v.page_scroll.jump_to(to, v.page_content, v.page_area.h);
                }
            },
            check: |app| {
                let (x, y) = history_header_overlap(app)?;
                Ok(format!(
                    "the raw strip overlaps the header button at ({x}, {y})"
                ))
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "history-check-interrupted-over-strip",
            act: |app, cx| {
                if app.model.quarantine.flyout.is_some()
                    && let Ok((x, y)) = history_header_overlap(app)
                {
                    app.click_at(cx, x, y);
                }
            },
            check: |app| {
                let h = &app.model.history.page;
                want(
                    h.action_info() == Some(purge_ui_model::history::text::NOTHING_INTERRUPTED),
                    format!(
                        "Check for interrupted cleanups answered: {:?}",
                        h.action_info()
                    ),
                )?;
                Ok("the header received the click with Delete now open".into())
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "quarantine",
            act: |app, _| {
                // Restore the ordinary sample names after the tall overlap fixture.
                let h = &mut app.model.history;
                h.page
                    .on_index(Ok(purge_client::sample_history::index()), &h.clock);
                // Leave Zoom's read items behind so the later watch check reads them afresh.
                if let Some(key) = app
                    .model
                    .history
                    .page
                    .sessions()
                    .iter()
                    .find(|s| s.name == "CCleaner")
                    .map(|s| s.id.clone())
                {
                    app.history_select(&key);
                }
                // The quarantine's storage is History's (docs/DESIGN_1_0.md).
                app.go(Page::Quarantine);
            },
            check: |app| {
                want(app.model.page == Page::Quarantine, "on Quarantine")?;
                for name in [
                    "ReviewButton",
                    "Volumes",
                    "Totals",
                    "ItemsTitle",
                    "VRestore",
                    "VDeleteNow",
                    "BarReview",
                    "BarOpenHistory",
                ] {
                    has(app, name)?;
                }
                let q = &app.model.quarantine.page;
                want(q.batches().len() == 6, "six cleanups hold something")?;
                want(q.review_button().enabled, "something is past its retention")?;
                Ok(q.totals().to_string())
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "quarantine-backups-only-select",
            act: |app, _| {
                let q = &mut app.model.quarantine;
                q.selected = q
                    .page
                    .batches()
                    .iter()
                    .find(|b| b.name == "Adobe Reader XI")
                    .map(|b| b.id.clone());
            },
            check: |app| {
                want(
                    app.model.quarantine.selected_at().is_some(),
                    "backup-only cleanup selected",
                )?;
                has(app, "VDeleteNow")?;
                Ok("backup-only cleanup selected".into())
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "quarantine-backups-only-choice",
            act: |app, cx| {
                app.click(cx, id("VDeleteNow"));
            },
            check: |app| {
                let flyout = app.ctl(id("DeleteNowFlyout")).ok_or("no delete choice")?;
                want(
                    flyout.label == "Only undo backups remain. Tick the box to delete them.",
                    &flyout.label,
                )?;
                want(
                    app.ctl(id("FlyoutContinue")).is_some_and(|c| c.disabled),
                    "Continue waits for the tick",
                )?;
                delete_choice_fits(app)
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "quarantine-backups-only-restore",
            act: |app, _| {
                let q = &mut app.model.quarantine;
                q.flyout = None;
                q.selected = q.page.batches().first().map(|b| b.id.clone());
            },
            check: |app| {
                has(app, "VDeleteNow")?;
                Ok("restored first cleanup".into())
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "quarantine-review-disabled-while-busy",
            act: |app, _| {
                app.focus.focus(id("BarReview"));
                app.focus.key_used();
                app.note = app
                    .ctl(id("BarReview"))
                    .filter(|c| !c.disabled)
                    .map_or_else(String::new, |c| format!("{:?}", c.rect));
                // Hold a History request at the model's broker boundary through both activation checks.
                app.model.history.page.check_interrupted();
            },
            check: |app| {
                want(
                    app.model.history.page.busy(),
                    "a History request is pending",
                )?;
                let ctl = app
                    .ctl(id("BarReview"))
                    .ok_or("Review disappeared while busy")?;
                app.review_bounds_check
                    .clone()
                    .ok_or("no disabled Review geometry")??;
                want(
                    ctl.role == Role::Button
                        && ctl.disabled
                        && !ctl.focusable
                        && ctl.rect.w > 0.0
                        && ctl.rect.h > 0.0
                        && format!("{:?}", ctl.rect) == app.note,
                    format!("Review is visibly disabled in its usual spot: {ctl:?}"),
                )?;
                let mut tree = a11y::Tree::new(a11y::id("PurgeWindow"));
                tree.begin();
                let focus = app.build_tree(&mut tree, "Purge", 1.0);
                let update = tree.end(focus);
                let reason = purge_ui_model::vault::text::REVIEW_WAIT;
                for name in ["ReviewButton", "BarReview"] {
                    want(
                        update.nodes.iter().any(|(id, node)| {
                            *id == a11y::id(name)
                                && node.is_disabled()
                                && node.label().is_some_and(|label| label.ends_with(reason))
                        }),
                        format!("{name} exposes the disabled state and the busy reason"),
                    )?;
                }
                want(
                    app.focus.is_focused(id("BarReview")) && focus == a11y::id("BarReview"),
                    "focus stays on Review while it becomes disabled",
                )?;
                Ok("Review stays visible and announces the same busy reason as the header".into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "quarantine-disabled-review-enter",
            act: |app, cx| {
                app.press_key(cx, KeyName::Enter, NONE);
            },
            check: |app| {
                want(
                    app.focus.is_focused(id("BarReview")) && quarantine_review_inert(app),
                    "Enter on the focused disabled Review did nothing",
                )?;
                Ok("no Quarantine request or dialog".into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "quarantine-disabled-review-click",
            act: |app, cx| {
                app.click(cx, id("BarReview"));
            },
            check: |app| {
                want(
                    quarantine_review_inert(app),
                    "clicking disabled Review did nothing",
                )?;
                Ok("no Quarantine request or dialog".into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "quarantine-review-enabled-after-busy",
            act: |app, _| {
                use purge_ui_model::broker_link::{BrokerLaunch, CallError};
                let page = &mut app.model.history.page;
                page.on_pending(Err(CallError::Cancelled));
                page.on_launch(BrokerLaunch::cancelled(""));
            },
            check: |app| {
                want(
                    app.model.pages_idle() && enabled(app, "BarReview"),
                    "Review is available again",
                )?;
                Ok("Review is enabled".into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "quarantine-items",
            act: |app, cx| {
                app.click(cx, id("VChooseItems"));
            },
            check: |app| {
                let q = &app.model.quarantine.page;
                want(!q.items().is_empty(), "the items are listed")?;
                has_id(app, Id("ItemDelete", 1))?;
                has(app, "ItemsClose")?;
                let pane_max = if app.view.drawn_size.0 < 1200.0 {
                    330.0
                } else {
                    400.0
                };
                want(
                    app.view.page_area.w <= pane_max,
                    "the side pane fits the window width",
                )?;
                Ok(format!("{} items", q.items().len()))
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "quarantine-tab-reveals-item-action",
            act: |app, cx| {
                app.hc_forced = Some(true);
                app.event(cx, Event::Contrast(true));
                app.note.clear();
                if let Some(target) = app
                    .ctls
                    .iter()
                    .rev()
                    .find(|c| c.id.0 == "ItemDelete" && c.focusable)
                    .map(|c| c.id)
                {
                    app.note = target.1.to_string();
                    app.focus.focus(id("VChooseItems"));
                    for _ in 0..app.ctls.len() {
                        app.press_key(cx, KeyName::Tab, NONE);
                        if app.focus.is_focused(target) {
                            break;
                        }
                    }
                }
            },
            check: |app| {
                let target = Id(
                    "ItemDelete",
                    app.note.parse().map_err(|_| "no Quarantine item action")?,
                );
                want(
                    app.hc && app.focus.is_focused(target),
                    "Tab reaches the final item action",
                )?;
                want(
                    app.ctl(target).is_some_and(|c| c.rect.h > 0.0),
                    "the focused item action is visible",
                )?;
                Ok("Tab reached the final Quarantine item action in high contrast".into())
            },
            settle: 350,
            early: false,
        },
        scroll_step("quarantine-delete-actions-into-view", |app, cx| {
            app.hc_forced = None;
            app.event(cx, Event::Contrast(false));
            history_top(app, cx);
        }),
        Step {
            name: "quarantine-delete-choice",
            act: |app, cx| {
                app.click(cx, id("VDeleteNow"));
            },
            check: delete_choice_fits,
            settle: 700,
            early: false,
        },
        Step {
            name: "quarantine-delete-choice-other-sidebar",
            act: toggle_delete_choice_sidebar,
            check: delete_choice_other_sidebar,
            settle: 650,
            early: false,
        },
        Step {
            name: "quarantine-delete-also-backups",
            act: click_backup_label,
            check: |app| {
                let f = app
                    .model
                    .quarantine
                    .flyout
                    .as_ref()
                    .ok_or("no choice open")?;
                want(f.also_backups, "the backups ticked")?;
                has(app, "FlyoutContinue")?;
                has(app, "FlyoutCancel")?;
                Ok("Delete now: also its registry backups".to_string())
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "quarantine-delete-choice-restore-sidebar",
            act: restore_delete_choice_sidebar,
            check: delete_choice_fits,
            settle: 650,
            early: false,
        },
        delete_outline_step("quarantine-delete-choice-focus-outline", id("AlsoBackups")),
        Step {
            name: "quarantine-delete-refused",
            act: |app, cx| {
                app.click(cx, id("FlyoutContinue"));
            },
            check: |app| {
                let q = &app.model.quarantine;
                want(q.flyout.is_none(), "the choice closed")?;
                let error = q.page.action_error().unwrap_or_default();
                want(
                    error.contains("Sample data"),
                    format!("the error says {error:?}"),
                )?;
                want(q.page.batches().len() == 6, "nothing was deleted")?;
                Ok(error.to_string())
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "settings",
            act: |app, cx| {
                app.click(cx, id("NavSettings"));
            },
            check: |app| {
                want(app.model.page == Page::Settings, "on Settings")?;
                // Theme is a segmented row: an option each (toolkit #154).
                for k in 1..=ThemeChoice::ALL.len() {
                    has_id(app, Id("ThemeChoice", k as u32))?;
                }
                for name in ["BackdropSwitch", "ConfirmEach"] {
                    has(app, name)?;
                }
                for i in 0..Preset::ALL.len() {
                    let sid = crate::screens::swatch_id(i);
                    want(app.ctl(sid).is_some(), format!("no swatch {sid:?}"))?;
                }
                // The version facts are the status strip's on this page (About itself is far
                // down: `settings-scrolled-down`), and the sample notice is the strip's too.
                let about = app
                    .ctl(id("StatusLeft"))
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                want(
                    about.starts_with(&format!("Purge {}", env!("CARGO_PKG_VERSION"))),
                    format!("the strip says {about:?}"),
                )?;
                let notice = app
                    .ctl(id("StatusRight"))
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                want(
                    notice == crate::screens::SAMPLE_NOTICE,
                    format!("the notice is {notice:?}"),
                )?;
                Ok(about)
            },
            settle: 700,
            early: false,
        },
        // TK-4: the Settings pane's scrollbar takes the mouse (docs/UI_TODO.md user finding 4).
        Step {
            name: "bars-settings-thumb-drag",
            act: |app, cx| {
                use crate::bars::Pane;
                let Some((d, (track, thumb))) = page_bar(app, Pane::Page) else {
                    app.note = "no bar".to_string();
                    return;
                };
                let before = app.view.page_scroll.target();
                press_at(app, cx, thumb.cx(), thumb.cy(), Button::Left);
                let held = app.bar_ptrs.get(Pane::Page).dragging().is_some();
                let pressed = app.pressed;
                app.event(
                    cx,
                    Event::PointerMove {
                        x: thumb.cx(),
                        y: thumb.cy() + 60.0,
                    },
                );
                let moved = app.view.page_scroll.target();
                // Far off the bar, and off the window: the drag goes on.
                app.event(
                    cx,
                    Event::PointerMove {
                        x: thumb.cx() + 2000.0,
                        y: thumb.cy() + 60.0,
                    },
                );
                let outside = app.view.page_scroll.target();
                release_at(app, cx, thumb.cx() + 2000.0, thumb.cy() + 60.0);
                let want = 60.0 / (track.h - thumb.h) * (d.content - d.view);
                app.note = format!(
                    "{held} {} {before} {moved} {outside} {want} {}",
                    pressed.is_none(),
                    app.bar_ptrs.get(Pane::Page).held().is_none()
                );
            },
            check: |app| {
                let f: Vec<&str> = app.note.split(' ').collect();
                want(f.len() == 7, format!("no drag: {}", app.note))?;
                want(f[0] == "true", "the thumb was not taken")?;
                want(f[1] == "true", "the press reached what is under the bar")?;
                let n = |k: usize| f[k].parse::<f32>().unwrap_or(f32::NAN);
                want(
                    ((n(3) - n(2)) - n(5)).abs() <= 1.0,
                    format!("60 px of thumb moved {} of {}", n(3) - n(2), n(5)),
                )?;
                want(n(4) == n(3), "the drag stopped off the window")?;
                want(f[6] == "true", "the release did not let go")?;
                Ok(format!("{} px of the page for 60 of thumb", n(3) - n(2)))
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "bars-settings-top",
            act: |app, _| {
                app.view.page_scroll = mdshared_ui::scroll::SmoothScroll::new();
            },
            check: |app| {
                want(app.view.page_scroll.target() == 0.0, "not at the top")?;
                Ok("at the top".to_string())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "bars-settings-track-page",
            act: |app, cx| {
                use crate::bars::Pane;
                let Some((d, (track, thumb))) = page_bar(app, Pane::Page) else {
                    app.note = "no bar".to_string();
                    return;
                };
                let y = (thumb.bottom() + 6.0).min(track.bottom() - 2.0);
                press_at(app, cx, track.cx(), y, Button::Left);
                let paged = app.view.page_scroll.target();
                let repeats = app.bar_ptrs.get(Pane::Page).deadline().is_some();
                // Alt+Tab with the track held: the repeat ends and the move after scrolls nothing.
                app.event(
                    cx,
                    Event::PressLost {
                        button: Button::Left,
                    },
                );
                app.event(
                    cx,
                    Event::PointerMove {
                        x: track.cx(),
                        y: y + 100.0,
                    },
                );
                app.note = format!(
                    "{paged} {} {repeats} {} {}",
                    d.view,
                    app.bar_ptrs.get(Pane::Page).deadline().is_none(),
                    app.view.page_scroll.target()
                );
            },
            check: |app| {
                let f: Vec<&str> = app.note.split(' ').collect();
                want(f.len() == 5, format!("no page: {}", app.note))?;
                let n = |k: usize| f[k].parse::<f32>().unwrap_or(f32::NAN);
                want(
                    n(0) > 0.0 && n(0) <= n(1),
                    format!("one track press paged to {} (a view is {})", n(0), n(1)),
                )?;
                want(f[2] == "true", "the held track set no repeat")?;
                want(f[3] == "true", "the lost press left the repeat on")?;
                want(n(4) == n(0), "the move after the lost press scrolled")?;
                Ok(format!("paged {} of a {} view", n(0), n(1)))
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "bars-settings-back-to-top",
            act: |app, _| {
                app.view.page_scroll = mdshared_ui::scroll::SmoothScroll::new();
            },
            check: ok,
            settle: 300,
            early: false,
        },
        Step {
            name: "settings-tab-reveals-offscreen-control",
            act: |app, cx| {
                app.hc_forced = Some(true);
                app.event(cx, Event::Contrast(true));
                let target = id("ThirdPartyNoticesLink");
                app.note = app
                    .ctl(target)
                    .map_or("missing", |c| {
                        if c.rect.h == 0.0 {
                            "offscreen"
                        } else {
                            "visible"
                        }
                    })
                    .into();
                app.focus.focus(crate::screens::section_id(0));
                for _ in 0..80 {
                    app.press_key(cx, KeyName::Tab, NONE);
                    if app.focus.is_focused(target) {
                        break;
                    }
                }
            },
            check: |app| {
                want(
                    app.hc && app.note == "offscreen",
                    format!("the setting began {}", app.note),
                )?;
                want(
                    app.focus.is_focused(id("ThirdPartyNoticesLink")),
                    "Tab reaches the notices link",
                )?;
                want(
                    app.ctl(id("ThirdPartyNoticesLink"))
                        .is_some_and(|c| c.rect.h > 0.0),
                    "the focused control is visible",
                )?;
                Ok("Tab revealed an offscreen Settings control in high contrast".into())
            },
            settle: 350,
            early: false,
        },
        page_step("settings-scroll-reset-after-keyboard", |app, cx| {
            app.hc_forced = None;
            app.event(cx, Event::Contrast(false));
            app.view.page_scroll = mdshared_ui::scroll::SmoothScroll::new();
        }),
        Step {
            // UI-FULLFROST: the backdrop's two rows took the room the tick rules had at the
            // first sight of the page; they are a little way down.
            name: "settings-tick-rules",
            act: |app, _| {
                let v = &mut app.view;
                // M5-UI: the watch switch's row (66) is above them where watching is served.
                v.page_scroll.jump_to(426.0, v.page_content, v.page_area.h);
            },
            check: |app| {
                has_id(app, Id("TickRule", 1))?;
                Ok("the tick rules".to_string())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "settings-scrolled-down",
            act: |app, cx| {
                let r = app.view.page_area;
                app.event(
                    cx,
                    Event::PointerMove {
                        x: r.cx(),
                        y: r.cy(),
                    },
                );
                for _ in 0..24 {
                    app.event(
                        cx,
                        Event::Wheel {
                            dx: 0.0,
                            dy: -120.0,
                            precise: true,
                        },
                    );
                }
            },
            check: |app| {
                for name in ["MarkersExpander", "AboutLine", "ThirdPartyNoticesLink"] {
                    has(app, name)?;
                }
                let about = app
                    .ctl(id("AboutLine"))
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                want(
                    about.starts_with(&format!("Purge {}", env!("CARGO_PKG_VERSION")))
                        && about.ends_with("sample data"),
                    format!("About says {about:?}"),
                )?;
                has_id(app, Id("Shortcut", 1))?;
                // At the end of the scroll the last section is current, though its title never
                // reaches the top (user 2026-12-04).
                want(
                    app.ctl(crate::screens::section_id(
                        crate::screens::SECTIONS.len() - 1,
                    ))
                    .is_some_and(|c| c.role == Role::Item(true)),
                    "the last section is current at the foot",
                )?;
                Ok("the foot of the page".to_string())
            },
            settle: 900,
            early: false,
        },
        Step {
            name: "settings-markers-expander",
            act: |app, cx| {
                app.click(cx, id("MarkersExpander"));
            },
            check: |app| {
                want(app.model.settings.markers_open, "the expander opened")?;
                has(app, "Markers")?;
                Ok("launch markers shown".to_string())
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "settings-back-to-top",
            act: |app, _| {
                app.view.page_scroll = mdshared_ui::scroll::SmoothScroll::new();
            },
            check: |_| Ok("back at the top".to_string()),
            settle: 300,
            early: false,
        },
        Step {
            name: "settings-theme-by-keys",
            act: |app, cx| {
                // The theme's segmented row by keyboard: the keyboard on the chosen option,
                // Home to the first ("Use Windows setting"), End to the last (Bold), then Left
                // to Dark.
                let on = app.model.prefs.theme.index() as u32 + 1;
                app.focus.focus(Id("ThemeChoice", on));
                app.press_key(cx, KeyName::Home, NONE);
                app.note = format!("{:?}", app.model.prefs.theme);
                app.press_key(cx, KeyName::End, NONE);
                app.note += &format!(" {:?}", app.model.prefs.theme);
                app.press_key(cx, KeyName::Left, NONE);
            },
            check: |app| {
                want(
                    app.note == "System Bold",
                    format!("Home, End chose {}", app.note),
                )?;
                want(
                    app.focus.is_focused(Id("ThemeChoice", 3)),
                    "the keyboard followed the choice",
                )?;
                let c = app.ctl(Id("ThemeChoice", 3)).ok_or("no Dark option")?;
                want(
                    c.role
                        == Role::Segment {
                            on: true,
                            group: "Theme",
                        }
                        && c.label == "Dark"
                        && c.focusable,
                    format!("Dark says {:?} {:?}", c.label, c.role),
                )?;
                want(
                    app.model.prefs.theme == ThemeChoice::Dark,
                    format!("theme is {:?}", app.model.prefs.theme),
                )?;
                want(app.pal.dark, "the palette is dark")?;
                Ok("segments by keys; dark".to_string())
            },
            settle: 800,
            early: false,
        },
        Step {
            name: "settings-segments-by-mouse",
            act: |app, cx| {
                // Light by a click, Bold by a click, then Dark again by a click.
                app.click(cx, Id("ThemeChoice", 2));
                app.note = format!("{:?}", app.model.prefs.theme);
                app.click(cx, Id("ThemeChoice", 4));
                app.note += &format!(" {:?}", app.model.prefs.theme);
                app.click(cx, Id("ThemeChoice", 3));
            },
            check: |app| {
                want(
                    app.note == "Light Bold",
                    format!("the clicks gave {}", app.note),
                )?;
                want(
                    app.model.prefs.theme == ThemeChoice::Dark && app.pal.dark,
                    "back to dark",
                )?;
                Ok("segments by mouse".to_string())
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "dark-programs",
            act: |app, cx| {
                app.press_key(cx, KeyName::Escape, NONE);
                app.press_key(cx, KeyName::Char('1'), CTRL);
                // The search still says "firefox", which is uninstalled by now: clear it, so
                // this frame and the ones after it show a list.
                app.focus_filter();
                app.press_key(cx, KeyName::Escape, NONE);
            },
            check: |app| {
                want(app.model.page == Page::Programs, "Ctrl+1 opened Programs")?;
                let pr = &app.model.programs;
                want(
                    pr.query.is_empty(),
                    format!("the search is cleared, is {:?}", pr.query),
                )?;
                want(
                    pr.rows.len() == pr.count(pr.tab) && !pr.rows.is_empty(),
                    format!("{} rows listed", pr.rows.len()),
                )?;
                Ok(format!("Programs in dark, {} rows", pr.rows.len()))
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "high-contrast",
            act: |app, cx| {
                app.hc_forced = Some(true);
                app.event(cx, Event::Contrast(true));
            },
            check: |app| {
                want(app.hc, "the high-contrast palette is in use")?;
                Ok("Event::Contrast(true) remade the palette".to_string())
            },
            settle: 700,
            early: false,
        },
        page_step("high-contrast-leftovers", |app, cx| {
            app.press_key(cx, KeyName::Char('2'), CTRL);
        }),
        Step {
            name: "high-contrast-history",
            act: |app, cx| {
                app.go(Page::History);
                history_top(app, cx);
                if let Some(key) = app
                    .model
                    .history
                    .page
                    .sessions()
                    .iter()
                    .find(|s| s.name == "Zoom Workplace")
                    .map(|s| s.id.clone())
                {
                    app.history_select(&key);
                }
                app.history_contrast_check = None;
            },
            check: |app| {
                want(
                    app.hc && app.model.page == Page::History,
                    "History in high contrast",
                )?;
                app.history_contrast_check
                    .clone()
                    .ok_or("no high-contrast History frame")?
            },
            settle: 700,
            early: false,
        },
        page_step("high-contrast-settings", |app, cx| {
            app.press_key(cx, KeyName::Char('4'), CTRL);
        }),
        Step {
            name: "contrast-off-light",
            act: |app, cx| {
                app.hc_forced = None;
                app.set_theme(cx, ThemeChoice::Light);
                app.event(cx, Event::Contrast(false));
                app.press_key(cx, KeyName::Char('1'), CTRL);
            },
            check: |app| {
                want(!app.hc && !app.pal.dark, "light again")?;
                Ok("light".to_string())
            },
            settle: 600,
            early: false,
        },
    ]);
    s.extend(programs_step3_steps());
    s.extend(flow_steps());
    s.extend(appearance_steps());
    s.extend(shell_steps());
    s.extend(force_steps());
    s.extend(records_steps());
    s.extend(settings_steps());
    s.extend(level_steps());
    s.extend(watch_steps());
    s.extend(assist_steps());
    s.extend(uninstall_step4_steps());
    s.extend(search_steps());
    s.extend(prefs_notice_steps());
    s.extend(assist_service_conflict_steps());
    s.extend(program_identity::steps());
    s.extend(layout::steps());
    scroll_state::add_steps(&mut s);
    scroll_review::add_steps(&mut s);
    s.extend(removed_review_idle_steps());
    s.extend(arp_wait_steps());
    s.extend(list_not_saved_steps());
    s
}

/// The Programs page's bar when the engine could not save its list: one bar, in both themes, read
/// by a screen reader and closed from the keyboard.
fn list_not_saved_steps() -> Vec<Step> {
    use purge_ui_model::programs::strings::LIST_NOT_SAVED;

    fn fail(app: &mut PurgeApp) {
        let pr = &mut app.model.programs;
        pr.page.on_list_saved(false);
        pr.page.on_forget(false);
        pr.sync();
    }
    fn one_bar(app: &PurgeApp) -> Result<String, String> {
        let bars = bar_texts(app);
        want(
            bars.iter().filter(|b| *b == LIST_NOT_SAVED).count() == 1,
            format!("not one bar: {bars:?}"),
        )?;
        let mut tree = a11y::Tree::new(a11y::id("PurgeWindow"));
        tree.begin();
        let focus = app.build_tree(&mut tree, "Purge", 1.0);
        let nodes = tree.end(focus).nodes;
        want(
            nodes.iter().any(|(key, node)| {
                *key == a11y::id("ListNotSavedDismiss")
                    && node.label() == Some("Close")
                    && node.description() == Some(LIST_NOT_SAVED)
                    && node.supports_action(accesskit::Action::Click)
                    && !node.is_hidden()
            }),
            "a screen reader cannot close the bar, or not tell which it closes",
        )?;
        Ok("one bar, with its Close".into())
    }
    vec![
        Step {
            name: "list-not-saved-light",
            act: |app, cx| {
                app.go(Page::Programs);
                app.set_theme(cx, ThemeChoice::Light);
                fail(app);
                fail(app);
            },
            check: one_bar,
            settle: 450,
            early: false,
        },
        Step {
            name: "list-not-saved-dark",
            act: |app, cx| app.set_theme(cx, ThemeChoice::Dark),
            check: one_bar,
            settle: 450,
            early: false,
        },
        Step {
            name: "list-not-saved-closed-by-keyboard",
            act: |app, cx| {
                app.focus
                    .focus(crate::screens::nav_id(app.model.page.dest()));
                for _ in 0..app.ctls.len() {
                    app.press_key(cx, KeyName::Tab, NONE);
                    if app.focus.is_focused(id("ListNotSavedDismiss")) {
                        break;
                    }
                }
                app.press_key(cx, KeyName::Enter, NONE);
                fail(app);
            },
            check: |app| {
                let bars = bar_texts(app);
                want(
                    !bars.iter().any(|b| b == LIST_NOT_SAVED),
                    format!("the closed bar came back: {bars:?}"),
                )?;
                Ok("Tab reached Close, Enter closed the bar, and it stayed closed".into())
            },
            settle: 350,
            early: false,
        },
    ]
}

// ---- M4-LEFTOVERS-UI: the rows of the Leftovers page (docs/M4_PLAN.md F4-F6) --------------------

/// A plain click on leftover row `n` (`Item_n`), as the user makes it: a row that can be ticked
/// is ticked, or unticked when it was; any other row only comes into the detail pane.
fn click_leftover(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, n: usize) {
    app.click(cx, Id("Item", n as u32));
}

/// Unticks every leftover, so a step starts from nothing picked (as `click_row` empties the
/// Programs selection).
fn check_unticked_reason(app: &PurgeApp) -> Result<String, String> {
    let l = &app.model.flow.leftovers;
    let (index, item) = l
        .items()
        .iter()
        .enumerate()
        .find(|(_, item)| l.selected() == Some(&item.candidate_id))
        .ok_or("no inspected leftover")?;
    want(!item.checked, "inspecting the item did not tick it")?;
    let reason = l
        .unticked_reasons(item)
        .first()
        .copied()
        .ok_or("no reason")?;
    let row = app
        .ctl(Id("ItemTickReason", index as u32 + 1))
        .ok_or("no reason on the row")?;
    let detail = app
        .ctl(Id("DUntickedReason", 1))
        .ok_or("no reason in the detail")?;
    want(
        row.label == reason && detail.label == reason,
        "the list and detail give the same complete reason",
    )?;
    want(
        row.rect.h > 20.0
            && detail.rect.h > 20.0
            && row.rect.y > app.view.left_area.y
            && row.rect.bottom() < app.view.left_area.bottom()
            && detail.rect.y > app.view.ev_area.y
            && detail.rect.bottom() < app.view.ev_area.bottom(),
        "the long reason wraps and fits in the list and detail",
    )?;
    want(
        label_of(app, "AssistantTickPolicy") == ltext::ASSISTANT_TICK_POLICY,
        "the review explains the Assistant's role",
    )?;
    Ok("wrapped reason in the list and detail, with the Assistant selection policy".into())
}

fn untick_leftovers(app: &mut PurgeApp) {
    let l = &mut app.model.flow.leftovers;
    let ticked: Vec<_> = l
        .items()
        .iter()
        .filter(|i| i.checked)
        .map(|i| i.candidate_id)
        .collect();
    for c in ticked {
        l.set_checked(&c, false);
    }
}

/// The ticked leftovers, as their `Item_n` numbers.
fn ticked_leftovers(app: &PurgeApp) -> Vec<usize> {
    let l = &app.model.flow.leftovers;
    (0..l.items().len())
        .filter(|&i| l.items()[i].checked)
        .map(|i| i + 1)
        .collect()
}

/// The `Item_n` number of the first leftover `f` takes.
fn leftover_where(app: &PurgeApp, f: impl Fn(&LeftoverItem) -> bool) -> Option<usize> {
    app.model
        .flow
        .leftovers
        .items()
        .iter()
        .position(f)
        .map(|i| i + 1)
}

/// The leftover rows the last frame drew whole enough to click, as `Item_n` numbers, top first.
fn clickable_leftovers(app: &PurgeApp) -> Vec<usize> {
    let area = app.view.left_area;
    let mut rows: Vec<(f32, usize)> = app
        .ctls
        .iter()
        .filter(|c| c.id.0 == "Item" && area.contains(c.rect.cx(), c.rect.cy()))
        .map(|c| (c.rect.y, c.id.1 as usize))
        .collect();
    rows.sort_by(|a, b| a.0.total_cmp(&b.0));
    rows.into_iter().map(|(_, n)| n).collect()
}

/// The leftover `Item_n`.
fn leftover(app: &PurgeApp, n: usize) -> Result<&LeftoverItem, String> {
    app.model
        .flow
        .leftovers
        .items()
        .get(n.wrapping_sub(1))
        .ok_or_else(|| format!("no leftover {n}"))
}

/// The row `Item_n` is in the detail pane.
fn in_pane(app: &PurgeApp, n: usize) -> Result<(), String> {
    let item = leftover(app, n)?;
    want(
        app.model.flow.leftovers.selected() == Some(&item.candidate_id),
        format!("{} is not in the pane", item.display_name),
    )
}

/// Scrolls the list of leftovers to its top or its end.
fn leftovers_scroll(app: &mut PurgeApp, end: bool) {
    let v = &mut app.view;
    let to = if end {
        (v.left_content - v.left_area.h).max(0.0)
    } else {
        0.0
    };
    v.left_scroll.jump_to(to, v.left_content, v.left_area.h);
}

/// The labels of the detail pane's notes (`DNote_n`).
fn pane_notes(app: &PurgeApp) -> Vec<String> {
    app.ctls
        .iter()
        .filter(|c| c.id.0 == "DNote")
        .map(|c| c.label.clone())
        .collect()
}

/// The steps of package 16 in the review the walk holds: clicks and Space tick and untick rows
/// and keep the others; rows that cannot be ticked only come into the pane; the Tidy-up group,
/// the Other users section, the notes, a hint's "Open Settings" (never opened by the walk) and
/// "Always keep this" with its rule on the Settings card, removed there again.
fn leftovers_m4_steps() -> Vec<Step> {
    vec![
        Step {
            // The user's choice (2026-12-02), as on the Programs list: plain clicks tick several
            // rows one after another, and a second click on a ticked one unticks it.
            name: "leftovers-clicks-add-and-remove",
            act: |app, cx| {
                untick_leftovers(app);
                let rows: Vec<usize> = clickable_leftovers(app)
                    .into_iter()
                    .filter(|&n| leftover(app, n).is_ok_and(|i| i.selectable()))
                    .take(2)
                    .collect();
                let [a, b] = rows[..] else {
                    app.note = format!("two rows to click, found {rows:?}");
                    return;
                };
                click_leftover(app, cx, a);
                click_leftover(app, cx, b);
                app.note = format!("{a} {b} {:?}", ticked_leftovers(app));
                click_leftover(app, cx, a);
            },
            check: |app| {
                let mut parts = app.note.splitn(3, ' ');
                let a: usize = parts
                    .next()
                    .and_then(|s| s.parse().ok())
                    .ok_or(app.note.clone())?;
                let b: usize = parts
                    .next()
                    .and_then(|s| s.parse().ok())
                    .ok_or(app.note.clone())?;
                let both = parts.next().unwrap_or_default();
                want(
                    both == format!("{:?}", [a.min(b), a.max(b)]),
                    format!("clicks on {a} and {b} ticked {both}"),
                )?;
                let got = ticked_leftovers(app);
                want(
                    got == vec![b],
                    format!("a second click on {a} left {got:?}"),
                )?;
                in_pane(app, a)?;
                Ok(format!("{a} and {b}, then {got:?}"))
            },
            settle: 500,
            early: false,
        },
        Step {
            // Space ticks the row with the keyboard; the arrows move to the next row and show
            // it, ticking nothing.
            name: "leftovers-space-ticks",
            act: |app, cx| {
                let ticked = ticked_leftovers(app);
                let Some(n) = clickable_leftovers(app).into_iter().find(|&n| {
                    !ticked.contains(&n) && leftover(app, n).is_ok_and(|i| i.selectable())
                }) else {
                    app.note = "no row to tick".to_string();
                    return;
                };
                app.focus.focus(Id("Item", n as u32));
                app.press_key(cx, KeyName::Char(' '), NONE);
                let after_space = ticked_leftovers(app);
                app.press_key(cx, KeyName::Down, NONE);
                app.note = format!("{n} {after_space:?}");
            },
            check: |app| {
                let (n, after_space) = app.note.split_once(' ').ok_or(app.note.clone())?;
                let n: usize = n.parse().map_err(|_| app.note.clone())?;
                let item = leftover(app, n)?;
                want(
                    after_space.contains(&n.to_string()) && item.checked,
                    format!("Space on {n} gave {after_space}"),
                )?;
                want(
                    format!("{:?}", ticked_leftovers(app)) == after_space,
                    "the Down arrow ticked or unticked a row",
                )?;
                want(
                    app.model.flow.leftovers.selected() != Some(&item.candidate_id),
                    "the Down arrow did not move the pane",
                )?;
                Ok(format!("Space ticked {n}; ticked {after_space}"))
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "leftovers-new-kinds",
            act: |app, _| leftovers_scroll(app, true),
            check: |app| {
                let l = &app.model.flow.leftovers;
                let kinds: Vec<String> = l.groups().iter().map(|g| g.name.clone()).collect();
                let tidy = l
                    .groups()
                    .iter()
                    .position(|g| g.kind == GroupKind::TidyUp)
                    .ok_or(format!("no Tidy-up group in {kinds:?}"))?;
                let g = &l.groups()[tidy];
                want(
                    g.name == ltext::GROUP_TIDY_UP,
                    format!("Tidy-up is {:?}", g.name),
                )?;
                want(!g.expanded, "the Tidy-up group starts closed")?;
                want(!l.group_can_tick(tidy), "the Tidy-up group has a box")?;
                want(
                    app.ctl(Id("GroupTick", tidy as u32 + 1)).is_none(),
                    "a box is drawn on Tidy-up",
                )?;
                let others = l
                    .groups()
                    .iter()
                    .position(|g| g.kind == GroupKind::OtherUsers)
                    .ok_or(format!("no Other users section in {kinds:?}"))?;
                want(
                    l.groups()[others].is_section && others + 1 == l.groups().len(),
                    "Other users is the last section",
                )?;
                for (what, f) in [
                    (
                        "new scanner",
                        LeftoverItem::is_new_scanner as fn(&LeftoverItem) -> bool,
                    ),
                    ("pack", LeftoverItem::is_kb_pack),
                    ("tidy-up", LeftoverItem::is_tidy_up),
                    ("other user", LeftoverItem::is_other_profile),
                    ("report only", LeftoverItem::is_report_only),
                ] {
                    let n = leftover_where(app, f).ok_or(format!("no {what} row"))?;
                    want(
                        !leftover(app, n)?.checked,
                        format!("the {what} row is ticked"),
                    )?;
                }
                Ok(kinds.join(", "))
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "leftovers-click-report-only",
            act: |app, cx| {
                let n = leftover_where(app, |i| i.is_report_only() && !i.is_other_profile())
                    .unwrap_or(0);
                app.note = n.to_string();
                click_leftover(app, cx, n);
            },
            check: |app| {
                let n: usize = app.note.parse().unwrap_or(0);
                want(
                    !leftover(app, n)?.checked,
                    "a click ticked a report-only row",
                )?;
                in_pane(app, n)?;
                let hint = label_of(app, "DHintText");
                want(
                    hint == ltext::HINT_DEFENDER,
                    format!("the hint says {hint:?}"),
                )?;
                want(
                    label_of(app, "DHintSettingsLink") == ltext::OPEN_SETTINGS,
                    "no \"Open Settings\"",
                )?;
                want(
                    app.ctl(id("KeepAlwaysButton")).is_none(),
                    "a report-only row offers Always keep",
                )?;
                Ok(hint)
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "leftovers-hint-not-opened",
            act: |app, cx| {
                app.click(cx, id("DHintSettingsLink"));
            },
            check: |app| {
                want(
                    app.opened_page == Some("windowsdefender://threatsettings"),
                    format!("the link chose {:?}", app.opened_page),
                )?;
                Ok("Windows Security's page, not opened by the walk".to_string())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "leftovers-click-other-user",
            act: |app, cx| {
                let n = leftover_where(app, LeftoverItem::is_other_profile).unwrap_or(0);
                app.note = n.to_string();
                click_leftover(app, cx, n);
            },
            check: |app| {
                let n: usize = app.note.parse().unwrap_or(0);
                want(
                    !leftover(app, n)?.checked,
                    "a click ticked another user's row",
                )?;
                in_pane(app, n)?;
                let notes = pane_notes(app);
                want(
                    notes.first().is_some_and(|t| t.contains("Alex")),
                    format!("the notes say {notes:?}"),
                )?;
                Ok(notes.join(" | "))
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "leftovers-pack-notes",
            act: |app, _| {
                let Some(n) = leftover_where(app, LeftoverItem::is_kb_pack) else {
                    return;
                };
                let c = app.model.flow.leftovers.items()[n - 1].candidate_id;
                let r = app.model.flow.leftovers.select(c);
                app.model.flow.ltake(r);
                app.note = n.to_string();
            },
            check: |app| {
                let n: usize = app.note.parse().unwrap_or(0);
                in_pane(app, n)?;
                let notes = pane_notes(app);
                for note in [ltext::NOTE_NEW_SCANNER, ltext::NOTE_KB_PACK] {
                    want(
                        notes.iter().any(|t| t == note),
                        format!("no {note:?} in {notes:?}"),
                    )?;
                }
                Ok(format!("{} notes", notes.len()))
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "leftovers-keep-offered",
            act: |app, _| {
                leftovers_scroll(app, false);
                let l = &app.model.flow.leftovers;
                let Some(&i) = l
                    .groups()
                    .first()
                    .and_then(|g| g.items.iter().find(|&&i| l.items()[i].selectable()))
                else {
                    return;
                };
                let c = l.items()[i].candidate_id;
                let l = &mut app.model.flow.leftovers;
                l.set_checked(&c, true);
                let r = l.select(c);
                app.model.flow.ltake(r);
                app.note = (i + 1).to_string();
            },
            check: |app| {
                let n: usize = app.note.parse().unwrap_or(0);
                in_pane(app, n)?;
                want(
                    label_of(app, "KeepAlwaysButton") == ltext::KEEP_ALWAYS,
                    "no \"Always keep this\"",
                )?;
                Ok(leftover(app, n)?.display_name.clone())
            },
            settle: 600,
            early: false,
        },
        // Step 4: "Always keep" asks first (mockup rev 4: "Always keep this item?"), with the
        // keyboard on Cancel.
        Step {
            name: "leftovers-reveal-keep-action",
            act: |app, _| {
                let v = &mut app.view;
                v.ev_scroll.jump_to(v.ev_content, v.ev_content, v.ev_area.h);
            },
            check: |app| {
                let button = app
                    .ctl(id("KeepAlwaysButton"))
                    .ok_or("no Always keep action")?;
                want(
                    button.rect.h >= 25.0 && button.rect.bottom() <= app.view.ev_area.bottom(),
                    "Always keep is fully in view",
                )?;
                Ok("Always keep is in view".into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "leftovers-always-keep-asks",
            act: |app, cx| {
                app.click(cx, id("KeepAlwaysButton"));
            },
            check: |app| {
                want(
                    matches!(&app.view.ask, Some(crate::view::Ask::KeepItem(row, name))
                        if Some(row) == app.model.flow.leftovers.selected() && !name.is_empty()),
                    "the question is open, for the inspected row, naming it",
                )?;
                if let Some(crate::view::Ask::KeepItem(_, name)) = &app.view.ask {
                    want(
                        label_of(app, "DialogText").contains(name.as_str()),
                        format!(
                            "the question's body {:?} names {name:?}",
                            label_of(app, "DialogText")
                        ),
                    )?;
                }
                want(
                    label_of(app, "DialogTitle") == ltext::KEEP_ASK_TITLE,
                    format!("the question says {:?}", label_of(app, "DialogTitle")),
                )?;
                want(
                    app.focus.focused() == Some(id("AskCancelButton")),
                    format!("the keyboard is on {:?}", app.focus.focused()),
                )?;
                let n: usize = app.note.parse().unwrap_or(0);
                want(!leftover(app, n)?.kept, "kept before the answer")?;
                Ok(ltext::KEEP_ASK_TITLE.to_string())
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "leftovers-always-keep",
            act: |app, cx| {
                app.click(cx, id("AskOkButton"));
            },
            check: |app| {
                want(app.view.ask.is_none(), "the question closed")?;
                let n: usize = app.note.parse().unwrap_or(0);
                let item = leftover(app, n)?;
                let l = &app.model.flow.leftovers;
                want(
                    item.kept && !item.checked,
                    "the row is not kept and unticked",
                )?;
                want(
                    l.keep_rules().rules().len() == 1 && l.kept_count() >= 1,
                    format!("{} rules", l.keep_rules().rules().len()),
                )?;
                want(
                    app.ctl(id("KeepAlwaysButton")).is_none(),
                    "Always keep is still offered",
                )?;
                Ok(l.keep_rules().rules()[0].text())
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "leftovers-click-kept",
            act: |app, cx| {
                let n: usize = app.note.parse().unwrap_or(0);
                click_leftover(app, cx, n);
            },
            check: |app| {
                let n: usize = app.note.parse().unwrap_or(0);
                let item = leftover(app, n)?;
                want(item.kept && !item.checked, "a click ticked a kept row")?;
                in_pane(app, n)?;
                let chip = app
                    .ctl(Id("Item", n as u32))
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                want(
                    chip.contains(ltext::A11Y_KEPT),
                    format!("the row reads {chip:?}"),
                )?;
                Ok(chip)
            },
            settle: 500,
            early: false,
        },
        page_step("keep-to-settings", |app, cx| {
            app.press_key(cx, KeyName::Char('4'), CTRL);
            let v = &mut app.view;
            let content = v.page_content.max(20_000.0);
            v.page_scroll.jump_to(content, content, v.page_area.h);
        }),
        Step {
            name: "settings-keep-and-packs",
            act: |app, cx| {
                // The index's "Uninstall & leftovers", then its "Leftovers" part (a link's
                // anchor: the section is longer than the view).
                app.click(cx, crate::screens::section_id(1));
                app.view.settings_anchor = Some(crate::screens::Anchor::Leftovers);
            },
            check: |app| {
                want(app.model.page == Page::Settings, "on Settings")?;
                want(
                    app.ctl(crate::screens::section_id(1))
                        .is_some_and(|c| c.role == Role::Item(true)),
                    "Uninstall & leftovers is the current section",
                )?;
                has(app, "CardKeep")?;
                has(app, "CardPacks")?;
                let rules = label_of(app, "KeepRuleList");
                want(rules == "1 rule", format!("KeepRuleList says {rules:?}"))?;
                let rule = app
                    .ctl(Id("KeepRuleText", 1))
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                let kept = app.model.flow.leftovers.keep_rules().rules()[0].text();
                want(rule == kept, format!("the rule reads {rule:?}"))?;
                has_id(app, Id("KeepRuleRemove", 1))?;
                let packs = label_of(app, "KbPackList");
                let n = purge_client::sample::sample_packs().packs.len();
                want(
                    packs == format!("{n} packs"),
                    format!("KbPackList says {packs:?}"),
                )?;
                for k in 1..=n {
                    has_id(app, Id("KbPackText", k as u32))?;
                }
                Ok(format!("{rules}; {packs}"))
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "settings-keep-removed",
            act: |app, cx| {
                app.click(cx, Id("KeepRuleRemove", 1));
            },
            check: |app| {
                let n: usize = app.note.parse().unwrap_or(0);
                let item = leftover(app, n)?;
                let l = &app.model.flow.leftovers;
                want(l.keep_rules().rules().is_empty(), "the rule is still there")?;
                want(!item.kept && item.selectable(), "the row is still kept")?;
                want(!item.checked, "removing the rule ticked the row")?;
                let rules = label_of(app, "KeepRuleList");
                want(
                    rules == ltext_keep_none(),
                    format!("KeepRuleList says {rules:?}"),
                )?;
                Ok(rules)
            },
            settle: 600,
            early: false,
        },
        page_step("keep-back-to-leftovers", |app, cx| {
            app.press_key(cx, KeyName::Char('2'), CTRL);
            leftovers_scroll(app, false);
        }),
    ]
}

/// What the "Always keep" card says without a rule.
fn ltext_keep_none() -> &'static str {
    crate::screens::KEEP_NONE
}

/// The flow of the standard look: the run and then the review of its leftovers on one page.
fn flow_steps() -> Vec<Step> {
    let [undo_history, undo_return] = layout::undo_history_steps();
    vec![
        Step {
            name: "flow-select",
            act: |app, cx| click_row(app, cx, 4),
            check: |app| {
                want(
                    app.model.programs.sel().len() == 1,
                    format!("{} selected", app.model.programs.sel().len()),
                )?;
                Ok("one program selected".to_string())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "flow-confirm",
            act: |app, cx| {
                app.click(cx, id("UninstallButton"));
            },
            check: |app| {
                want(app.model.flow.confirm.is_some(), "the confirmation opens")?;
                let c = app.model.flow.page.controller();
                want(
                    c.state_of(purge_ui_model::pipeline::UninstallStep::Run)
                        == purge_ui_model::pipeline::StepState::Pending,
                    "nothing runs before it is confirmed",
                )?;
                Ok("open".to_string())
            },
            settle: 1800,
            early: false,
        },
        Step {
            name: "flow-runs",
            act: |app, cx| {
                app.click(cx, id("ConfirmUninstallButton"));
            },
            check: |app| {
                want(app.model.page == Page::Pipeline, "on the pipeline page")?;
                want(app.model.flow.page.is_busy(), "running")?;
                for name in [
                    "StepperHost",
                    "StepperStatus",
                    "ProgramNameText",
                    "CommandTitle",
                    "CommandText",
                    "RunLog",
                    "SafetyNet",
                ] {
                    has(app, name)?;
                }
                for k in 1..=6 {
                    has_id(app, Id("Step", k))?;
                }
                // The six stages in the mockup's words, the uninstaller's busy; while the
                // security prompt is up nothing runs yet, and the stage says it is the user's
                // turn, never "running".
                let step3 = label_of_id(app, Id("Step", 3));
                let prompt = app.model.flow.page.controller().awaiting_prompt();
                want(
                    if prompt {
                        step3.starts_with("Uninstaller, your turn") && !step3.contains("running")
                    } else {
                        step3.starts_with("Uninstaller running, ")
                    },
                    format!("step 3 reads {step3:?} (prompt up: {prompt})"),
                )?;
                // The guarantees are in place, never done (TOOLKIT_ANSWERS TK-16 Final).
                let net: Vec<String> = (1..=3)
                    .map(|k| label_of_id(app, Id("SafetyRow", k)))
                    .collect();
                want(
                    net[1] == "In place: Leftovers go to quarantine first"
                        && net[2].starts_with("In place: Put back held files from History")
                        && net.iter().all(|r| !r.starts_with("Done")),
                    format!("the safety net says {net:?}"),
                )?;
                want(
                    app.ctl(id("MoveButton")).is_none(),
                    "no review while it runs",
                )?;
                Ok("running".to_string())
            },
            settle: 1500,
            early: false,
        },
        Step {
            name: "flow-arrives-at-review",
            // From here the stages change in place (user 2026-12-04): `flow-moved` checks no
            // page entrance began since.
            act: |app, _| app.note = app.view.entrances.to_string(),
            check: |app| {
                want(
                    app.model.page == Page::Pipeline,
                    "still on the pipeline page",
                )?;
                let l = &app.model.flow.leftovers;
                want(
                    l.phase() == LeftoversPhase::Review,
                    format!("the review is there, is {:?}", l.phase()),
                )?;
                has(app, "MoveButton")?;
                for c in &app.ctls {
                    if c.id.0 == "ItemTick" {
                        let item = l.items().get(c.id.1 as usize - 1).ok_or("no item")?;
                        want(
                            c.role == Role::Check(Some(item.checked)),
                            "boxes show the model",
                        )?;
                    }
                }
                let program = &app.model.flow.page.view(app.model.flow_env()).program_name;
                want(
                    l.program_name() == program,
                    format!("the review is {}'s, not {}", program, l.program_name()),
                )?;
                Ok(format!(
                    "review in the flow, {} ticked of {}",
                    l.selected_count(),
                    l.selectable_count()
                ))
            },
            settle: 9000,
            early: true,
        },
        Step {
            name: "flow-moved",
            act: |app, cx| {
                app.click(cx, id("MoveButton"));
            },
            check: |app| {
                want(
                    app.model.page == Page::Pipeline,
                    "the result stays in the flow",
                )?;
                want(
                    app.model.flow.leftovers.phase() == LeftoversPhase::Result,
                    format!("moved, is {:?}", app.model.flow.leftovers.phase()),
                )?;
                for name in [
                    "ResultTitleText",
                    "UndoAllButton",
                    "DoneButton",
                    "OpenHistory",
                ] {
                    has(app, name)?;
                }
                // The receipt is the mockup's centred card (UI_TODO 0.2.1 #1: not lost in a
                // corner).
                let t = app.ctl(id("ResultTitleText")).ok_or("no title")?.rect;
                let page = app.view.drawn_size.0;
                want(
                    t.cx() > page * 0.35 && t.cx() < page * 0.75,
                    format!("the receipt's title is at {t:?}"),
                )?;
                want(
                    app.view.entrances.to_string() == app.note,
                    format!(
                        "a stage change played the page entrance ({} then {})",
                        app.note, app.view.entrances
                    ),
                )?;
                Ok(app.model.flow.leftovers.result_title_text().to_string())
            },
            settle: 5000,
            early: true,
        },
        layout::receipt_step(),
        layout::receipt_paging_step(),
        layout::receipt_end_step(),
        layout::undo_step("layout-undo-final-pins-actions"),
        layout::undo_end_step("layout-undo-final-end", false),
        undo_history,
        undo_return,
        Step {
            name: "flow-done",
            act: |app, cx| {
                app.click(cx, id("DoneButton"));
            },
            check: |app| {
                want(
                    app.model.page == Page::Programs,
                    "Done goes back to Programs",
                )?;
                want(!app.model.flow.page.is_busy(), "nothing runs")?;
                Ok("back on Programs".to_string())
            },
            settle: 800,
            early: false,
        },
    ]
}

fn on(app: &PurgeApp, page: Page, theme: ThemeChoice) -> Result<String, String> {
    want(
        app.model.prefs.theme == theme,
        format!("theme is {:?}", app.model.prefs.theme),
    )?;
    want(
        app.model.page == page,
        format!("page is {:?}", app.model.page),
    )?;
    want(app.ctls.len() > 12, "controls are declared")?;
    Ok(format!("{} controls", app.ctls.len()))
}

/// The sidebar row of `dest` is the selected tab, and no other is.
fn selected_place(app: &PurgeApp, dest: Dest) -> Result<(), String> {
    for (d, name) in crate::screens::NAV {
        let c = app.ctl(id(name)).ok_or(format!("no {name}"))?;
        let on = matches!(c.role, Role::Tab(true));
        want(on == (d == dest), format!("{name} selected: {on}"))?;
    }
    Ok(())
}

/// The shell's measures as the walk's window has them.
/// The shell's measures at the width the last frame drew at (1360 in the full walk, 1080 in
/// the compact one).
fn look(app: &PurgeApp) -> crate::ui::Look {
    app.look_at(app.view.drawn_size.0)
}

/// Whether, with no choice saved, the sidebar starts with icons only at the walk's width: below
/// 1200 DIP (DECISIONS 467; mockup rev 4 `collapsed = innerWidth < 1200`), so in the compact
/// walk and not in the full one.
fn starts_collapsed(app: &PurgeApp) -> bool {
    app.view.drawn_size.0 < crate::ui::COLLAPSE_BELOW
}

/// The sidebar's width with no choice saved, at the walk's width.
fn default_rail(app: &PurgeApp) -> f32 {
    if starts_collapsed(app) {
        crate::ui::Look::RAIL_ICONS
    } else {
        crate::ui::Look::RAIL_LABELLED
    }
}

/// The user opens the sidebar's labels when the walk's width started it collapsed (a click on
/// the collapse control, a choice that is remembered), so the steps after it check collapsing
/// from labels at every size.
fn open_labels_if_collapsed(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
    if look(app).rail_icons {
        app.click(cx, crate::screens::NAV_COLLAPSE);
    }
}

/// The look's choices on Settings → Appearance: the theme's four options, the accent's swatches,
/// the backdrop's switch, and the section index.
fn appearance_steps() -> Vec<Step> {
    vec![
        page_step("settings-again", |app, cx| {
            app.press_key(cx, KeyName::Char('4'), CTRL);
        }),
        Step {
            name: "appearance-rows",
            act: nothing,
            check: |app| {
                let titles = ["Use Windows setting", "Light", "Dark", "Bold"];
                for (k, title) in titles.iter().enumerate() {
                    let c = app
                        .ctl(Id("ThemeChoice", k as u32 + 1))
                        .ok_or(format!("no theme option {title}"))?;
                    want(c.label == *title, format!("option {k} is {:?}", c.label))?;
                }
                for (i, p) in Preset::ALL.iter().enumerate() {
                    let c = app
                        .ctl(crate::screens::swatch_id(i))
                        .ok_or(format!("no swatch {p:?}"))?;
                    want(c.label == p.label(), format!("swatch {i} is {:?}", c.label))?;
                }
                let b = app.ctl(id("BackdropSwitch")).ok_or("no backdrop switch")?;
                want(
                    b.role == Role::Switch(false) && b.label == "Use window backdrop",
                    format!("the switch says {:?} {:?}", b.label, b.role),
                )?;
                for (k, (name, _)) in crate::screens::SECTIONS.iter().enumerate() {
                    let c = app
                        .ctl(crate::screens::section_id(k))
                        .ok_or(format!("no index entry {name}"))?;
                    want(c.label == *name, format!("entry {k} is {:?}", c.label))?;
                }
                want(
                    app.ctl(crate::screens::section_id(0))
                        .is_some_and(|c| c.role == Role::Item(true)),
                    "Appearance is the current section",
                )?;
                for gone in [
                    "LookChoice",
                    "TransitionChoice",
                    "BackdropChoice",
                    "BackdropCoversChoice",
                    "BackdropStrength",
                    "ColourChoice",
                    "PreviewTransition",
                ] {
                    want(
                        app.ctls.iter().all(|c| c.id.0 != gone),
                        format!("{gone} is still there"),
                    )?;
                }
                Ok("Theme, Accent colour, Use window backdrop".to_string())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "preset-teal-light",
            act: |app, cx| {
                app.click(cx, crate::screens::swatch_id(Preset::Teal.index()));
                app.click(cx, Id("ThemeChoice", 2));
            },
            check: |app| {
                want(
                    app.model.prefs.preset == Preset::Teal,
                    "a click on the swatch chose Teal",
                )?;
                want(
                    app.model.prefs.theme == ThemeChoice::Light && !app.pal.dark,
                    "a click on Light chose it",
                )?;
                want(
                    app.pal.accent == Preset::Teal.palette(false, None).accent,
                    "the palette is Teal's",
                )?;
                want(
                    app.ctl(crate::screens::swatch_id(Preset::Teal.index()))
                        .is_some_and(|c| matches!(c.role, Role::Segment { on: true, .. })),
                    "the Teal swatch is the chosen one",
                )?;
                Ok("Teal, light".to_string())
            },
            settle: 800,
            early: false,
        },
        Step {
            name: "light-is-flat",
            act: nothing,
            check: |app| {
                let s = app.view.shell;
                want(
                    s.rail == Some(crate::rail::Background::Flat(app.pal.title)),
                    format!("the sidebar is {:?}", s.rail),
                )?;
                want(!s.band, "no band behind the title")?;
                want(!look(app).outlined, "cards without an outline")?;
                Ok("flat".to_string())
            },
            settle: 100,
            early: false,
        },
        Step {
            name: "preset-rose-dark-keys",
            act: |app, cx| {
                app.click(cx, Id("ThemeChoice", 3));
                // The swatches are a radio group: Right (and Down) choose the next one, and the
                // keyboard's ring stays on it.
                app.focus
                    .focus(crate::screens::swatch_id(Preset::Teal.index()));
                app.press_key(cx, KeyName::Down, NONE);
                for _ in 1..(Preset::Rose.index() - Preset::Teal.index()) {
                    app.press_key(cx, KeyName::Right, NONE);
                }
            },
            check: |app| {
                want(
                    app.model.prefs.preset == Preset::Rose,
                    format!("the arrows chose {:?}", app.model.prefs.preset),
                )?;
                let rose = crate::screens::swatch_id(Preset::Rose.index());
                want(
                    app.focus.ring_visible(rose),
                    "the ring is on the chosen swatch",
                )?;
                let stops = (0..Preset::ALL.len())
                    .filter_map(|i| app.ctl(crate::screens::swatch_id(i)))
                    .filter(|c| c.focusable)
                    .count();
                want(stops == 1, format!("{stops} Tab stops among the swatches"))?;
                want(app.pal.dark, "dark")?;
                let s = app.view.shell;
                want(
                    s.rail == Some(crate::rail::Background::Flat(app.pal.title)) && !s.band,
                    "Dark is flat too",
                )?;
                let tip = app
                    .ctl(crate::screens::PAGE_TIP)
                    .ok_or("no name beside the ringed swatch")?;
                want(
                    tip.label == "Rose",
                    format!("the name says {:?}", tip.label),
                )?;
                Ok("Rose, dark".to_string())
            },
            settle: 800,
            early: false,
        },
        // WCAG 1.4.13: Esc dismisses the swatch's name with the keyboard still on it.
        Step {
            name: "preset-tip-esc",
            act: |app, cx| app.press_key(cx, KeyName::Escape, NONE),
            check: |app| {
                want(
                    app.ctl(crate::screens::PAGE_TIP).is_none(),
                    "Esc left the swatch's name",
                )?;
                want(
                    app.focus
                        .ring_visible(crate::screens::swatch_id(Preset::Rose.index())),
                    "the ring stays on the swatch",
                )?;
                want(app.model.prefs.preset == Preset::Rose, "Esc chose nothing")?;
                Ok("dismissed".to_string())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "theme-bold",
            act: |app, cx| {
                app.click(cx, crate::screens::swatch_id(Preset::Violet.index()));
                app.click(cx, Id("ThemeChoice", 4));
            },
            check: |app| {
                want(
                    app.model.prefs.theme == ThemeChoice::Bold && app.pal.dark,
                    "Bold is dark",
                )?;
                let p = app.pal;
                let wash = crate::rail::Background::Wash {
                    top: mdshared_ui::gfx::mix(p.title, p.accent, crate::look::WASH.0),
                    bottom: mdshared_ui::gfx::mix(p.title, p.accent, crate::look::WASH.1),
                };
                let s = app.view.shell;
                want(s.rail == Some(wash), format!("the sidebar is {:?}", s.rail))?;
                want(s.band, "the band behind the title")?;
                want(look(app).outlined, "outlined cards")?;
                Ok("Bold: the wash, the band, outlined cards".to_string())
            },
            settle: 800,
            early: false,
        },
        Step {
            name: "theme-by-keys",
            act: |app, cx| {
                // The keyboard on the chosen option (Bold), Home to "Use Windows setting", End
                // back to Bold.
                app.focus.focus(Id("ThemeChoice", 4));
                app.press_key(cx, KeyName::Home, NONE);
                app.note = format!("{:?}", app.model.prefs.theme);
                app.press_key(cx, KeyName::End, NONE);
            },
            check: |app| {
                want(app.note == "System", format!("Home chose {}", app.note))?;
                want(app.model.prefs.theme == ThemeChoice::Bold, "End chose Bold")?;
                want(
                    app.focus.is_focused(Id("ThemeChoice", 4)),
                    "the keyboard followed the choice",
                )?;
                Ok("System, then Bold".to_string())
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "backdrop-switch",
            act: |app, cx| {
                app.click(cx, id("BackdropSwitch"));
                app.note = format!("{}", app.model.prefs.backdrop);
            },
            check: |app| {
                want(app.note == "true", "a click turned it on")?;
                let b = app.ctl(id("BackdropSwitch")).ok_or("no switch")?;
                want(
                    b.role == Role::Switch(true),
                    format!("it says {:?}", b.role),
                )?;
                Ok("on".to_string())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "backdrop-switch-off",
            act: |app, cx| {
                app.focus.focus(id("BackdropSwitch"));
                app.press_key(cx, KeyName::Space, NONE);
            },
            check: |app| {
                want(!app.model.prefs.backdrop, "Space turned it off")?;
                Ok("off".to_string())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "settings-index-about",
            act: |app, cx| {
                app.click(cx, crate::screens::section_id(3));
            },
            check: |app| {
                has(app, "AboutLine")?;
                has_id(app, Id("Shortcut", 1))?;
                want(
                    app.ctl(crate::screens::section_id(3))
                        .is_some_and(|c| c.role == Role::Item(true)),
                    "Keyboard & about is the current section",
                )?;
                Ok("Keyboard & about".to_string())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "settings-index-request-history",
            act: |app, cx| {
                app.click(
                    cx,
                    crate::screens::section_id(crate::screens::ASSISTANT_SECTION),
                );
            },
            check: |app| {
                has(app, "CardAssistant")?;
                has(app, "AssistServiceBox")?;
                want(
                    app.ctl(crate::screens::section_id(
                        crate::screens::ASSISTANT_SECTION,
                    ))
                    .is_some_and(|c| c.role == Role::Item(true)),
                    "Assistant & privacy is the current section",
                )?;
                Ok("the assistant's card".to_string())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "settings-request-history-row",
            act: |app, _| {
                app.view.settings_anchor = Some(crate::screens::Anchor::RequestHistory);
            },
            check: |app| {
                has(app, "RequestHistoryButton")?;
                // The caption reads the part's name, not its capitals (captions in page order:
                // Uninstalling, Records, Leftovers, Quarantine, Assistant services, Request
                // history, Privacy, Keyboard, About).
                let caption = app
                    .ctl(crate::screens::caption_id(5))
                    .map(|c| (c.role.clone(), c.label.clone()))
                    .ok_or("no caption over the request history")?;
                want(
                    caption == (Role::Text, "Request history".to_string()),
                    format!("the caption reads {caption:?}"),
                )?;
                let privacy = app
                    .ctl(crate::screens::caption_id(6))
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                want(
                    privacy == "Privacy",
                    format!("the next caption reads {privacy:?}"),
                )?;
                let fact = app.ctl(Id("PrivacyFact", 1)).ok_or("no privacy guidance")?;
                want(
                    fact.label.contains("Outside clients need your permission")
                        && fact.rect.bottom() <= app.view.page_area.bottom(),
                    "the privacy guidance is visible",
                )?;
                // The link's section stays current, though the next section's title is near.
                want(
                    app.ctl(crate::screens::section_id(
                        crate::screens::ASSISTANT_SECTION,
                    ))
                    .is_some_and(|c| c.role == Role::Item(true)),
                    "Assistant & privacy is the current section",
                )?;
                Ok(caption.1)
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "settings-request-history-opens",
            act: |app, cx| {
                app.click(cx, id("RequestHistoryButton"));
            },
            check: |app| {
                want(
                    matches!(
                        app.model.assist.dialog,
                        Some(crate::link::assist::Dialog::Outbox)
                    ),
                    "the row opened the request history",
                )?;
                has(app, "DialogCloseButton")?;
                Ok(label_of(app, "DialogTitle"))
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "settings-request-history-closed",
            act: |app, cx| {
                app.click(cx, id("DialogCloseButton"));
            },
            check: |app| {
                want(
                    app.model.assist.dialog.is_none(),
                    "Close closed the request history",
                )?;
                has(app, "RequestHistoryButton")?;
                Ok("closed".to_string())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "settings-index-by-keys",
            act: |app, cx| {
                app.focus.focus(crate::screens::section_id(1));
                app.press_key(cx, KeyName::Up, NONE);
            },
            check: |app| {
                want(
                    app.ctl(crate::screens::section_id(0))
                        .is_some_and(|c| c.role == Role::Item(true)),
                    "Up chose Appearance",
                )?;
                want(
                    app.focus.ring_visible(crate::screens::section_id(0)),
                    "the ring stays on the entry the arrow chose",
                )?;
                has_id(app, Id("ThemeChoice", 1))?;
                Ok("Appearance".to_string())
            },
            settle: 500,
            early: false,
        },
        // 1.0's one page entrance, slowed down so the walk can act in the middle of it.
        Step {
            name: "entrance-runs",
            act: |app, cx| {
                app.view.entrance = Duration::from_millis(900);
                app.press_key(cx, KeyName::Char('1'), CTRL);
            },
            check: |app| {
                want(app.view.page_tx.running(), "the page is still coming in")?;
                Ok("midway".to_string())
            },
            settle: 120,
            early: false,
        },
        Step {
            name: "entrance-rapid-navigation",
            act: |app, cx| {
                app.press_key(cx, KeyName::Char('3'), CTRL);
            },
            check: |app| {
                want(app.view.page_tx.running(), "the new page is coming in")?;
                want(app.model.page == Page::History, "on History")?;
                Ok("the old entrance gave way".to_string())
            },
            settle: 120,
            early: false,
        },
        Step {
            name: "paint-matches-the-toolkit",
            act: |_, _| {},
            check: |app| match &app.paint_check {
                Some(Ok(n)) => Ok(format!("{n} boxes and gradients, pixel for pixel")),
                Some(Err(e)) => Err(e.clone()),
                None => Err("not checked".to_string()),
            },
            settle: 10,
            early: false,
        },
        Step {
            name: "entrance-lays-the-held-page",
            act: |app, cx| app.press_key(cx, KeyName::Char('1'), CTRL),
            check: |app| {
                want(app.view.page_tx.running(), "the page is still coming in")?;
                want(!app.view.page_drawn, "the last frame drew the page again")?;
                want(
                    app.ctl(crate::screens::programs_tab_id(Tab::Apps))
                        .is_some(),
                    "the held page's controls are declared",
                )?;
                Ok("laid, not drawn".to_string())
            },
            settle: 120,
            early: false,
        },
        Step {
            name: "entrance-passes-over-a-click",
            act: |app, cx| {
                let from = app.model.programs.tab;
                app.note = format!("{from:?}");
                let to = if from == Tab::Apps {
                    Tab::Components
                } else {
                    Tab::Apps
                };
                app.click(cx, crate::screens::programs_tab_id(to));
            },
            check: |app| {
                want(app.view.page_tx.running(), "the page is still coming in")?;
                want(
                    format!("{:?}", app.model.programs.tab) == app.note,
                    format!("the click went through: {:?}", app.model.programs.tab),
                )?;
                Ok("passed over".to_string())
            },
            settle: 20,
            early: false,
        },
        Step {
            name: "entrance-in-place-takes-clicks",
            act: |app, cx| {
                app.view.entrance = crate::transition::ENTRANCE_TIME;
                app.view.page_tx.cancel(cx.anim());
                let to = if app.model.programs.tab == Tab::Apps {
                    Tab::Components
                } else {
                    Tab::Apps
                };
                app.click(cx, crate::screens::programs_tab_id(to));
            },
            check: |app| {
                want(!app.view.page_tx.running(), "still moving")?;
                want(
                    format!("{:?}", app.model.programs.tab) != app.note,
                    "the click was passed over",
                )?;
                Ok(format!("{:?}", app.model.programs.tab))
            },
            settle: 100,
            early: false,
        },
        Step {
            name: "entrance-tab-back",
            act: |app, cx| {
                let back = Tab::ALL
                    .iter()
                    .copied()
                    .find(|t| format!("{t:?}") == app.note);
                if let Some(t) = back {
                    app.click(cx, crate::screens::programs_tab_id(t));
                }
            },
            check: |app| {
                want(
                    format!("{:?}", app.model.programs.tab) == app.note,
                    "the tab is not back",
                )?;
                Ok(app.note.clone())
            },
            settle: 100,
            early: false,
        },
        Step {
            name: "entrance-description-first",
            act: |app, cx| {
                app.view.entrance = Duration::from_millis(10000);
                app.press_key(cx, KeyName::Char('4'), CTRL);
            },
            check: |app| {
                let expected = "Whether a leftover list starts with the weak matches shown. They are never ticked for you.";
                let first = app
                    .view
                    .page_descs
                    .iter()
                    .find(|(key, _)| *key == id("PrefWeakSwitch"))
                    .map(|(_, text)| text.as_str());
                want(
                    app.view.page_tx.running() && first == Some(expected),
                    format!("first description: {first:?}"),
                )?;
                Ok("first frame description recorded".into())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "entrance-description-held",
            act: |_, cx| cx.request_redraw_all(),
            check: |app| {
                let first = app
                    .view
                    .page_descs
                    .iter()
                    .find(|(key, _)| *key == id("PrefWeakSwitch"))
                    .map(|(_, text)| text.as_str());
                let held = app
                    .descs
                    .iter()
                    .find(|(key, _)| *key == id("PrefWeakSwitch"))
                    .map(|(_, text)| text.as_str());
                want(
                    app.view.page_tx.running() && !app.view.page_drawn,
                    "held transition frame",
                )?;
                want(
                    first.is_some() && held == first,
                    format!("first {first:?}; held {held:?}"),
                )?;
                Ok("first and held frame descriptions match".into())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "entrance-description-settled",
            act: |app, cx| {
                app.view.page_tx.cancel(cx.anim());
                app.view.entrance = crate::transition::ENTRANCE_TIME;
            },
            check: |app| {
                let expected = "Whether a leftover list starts with the weak matches shown. They are never ticked for you.";
                let text = app
                    .descs
                    .iter()
                    .find(|(key, _)| *key == id("PrefWeakSwitch"))
                    .map(|(_, text)| text.as_str());
                want(
                    app.view.page_drawn && text == Some(expected),
                    format!("settled description: {text:?}"),
                )?;
                Ok("settled frame description matches".into())
            },
            settle: 200,
            early: false,
        },
        Step {
            name: "entrance-is-120-ms",
            act: |app, cx| app.press_key(cx, KeyName::Char('2'), CTRL),
            check: |app| {
                want(
                    !app.view.page_tx.running(),
                    "the entrance outlasted 120 ms and a frame",
                )?;
                want(app.model.page == Page::Pipeline, "on Uninstall")?;
                Ok("settled".to_string())
            },
            settle: 400,
            early: false,
        },
    ]
}

/// The shell (docs/DESIGN_1_0.md, "Shell and navigation"): the four places and their keys, the
/// sidebar collapsing to icons with its labels on focus and hover, the title row's search field
/// (the palette until plan step 6), the old pages' aliases, the status strip, and Bold under a
/// contrast theme.
fn shell_steps() -> Vec<Step> {
    vec![
        Step {
            name: "shell-four-places",
            act: |app, cx| app.press_key(cx, KeyName::Char('1'), CTRL),
            check: |app| {
                let want_names = [
                    ("NavPrograms", "Programs, "),
                    ("NavQueue", "Uninstall"),
                    ("NavHistory", "History"),
                    ("NavSettings", "Settings"),
                ];
                for (name, label) in want_names {
                    let c = app.ctl(id(name)).ok_or(format!("no {name}"))?;
                    want(
                        c.label.starts_with(label),
                        format!("{name} is {:?}", c.label),
                    )?;
                }
                let count = app.model.programs.count(Tab::Apps);
                want(
                    label_of(app, "NavPrograms") == format!("Programs, {count}"),
                    "the Programs row carries its count",
                )?;
                for gone in ["NavLeftovers", "NavVault", "ElevationChip"] {
                    want(
                        app.ctl(id(gone)).is_none(),
                        format!("{gone} is still there"),
                    )?;
                }
                // No choice saved: open with labels at 1360, collapsed at 1080 (DECISIONS
                // 467), and the control says which.
                let open = !starts_collapsed(app);
                want(
                    app.model.prefs.sidebar_icons.is_none(),
                    "no sidebar choice is saved yet",
                )?;
                let c = app.ctl(crate::screens::NAV_COLLAPSE).ok_or("no collapse")?;
                want(
                    c.role == Role::Expander(open) && c.label == "Collapse or expand sidebar",
                    format!("the collapse control says {:?} {:?}", c.label, c.role),
                )?;
                want(
                    look(app).rail_w == default_rail(app),
                    format!("the sidebar is {} wide", look(app).rail_w),
                )?;
                let f = app.ctl(id("CommandField")).ok_or("no search field")?;
                want(
                    f.label == crate::search_bar::PLACEHOLDER,
                    format!("the search field is {:?}", f.label),
                )?;
                let w = app.view.drawn_size.0;
                want(
                    (f.rect.cx() - w / 2.0).abs() < 1.0 && f.rect.w == 460.0 && f.rect.h == 40.0,
                    format!("the field is at {:?}", f.rect),
                )?;
                selected_place(app, Dest::Programs)?;
                Ok("Programs, Uninstall, History, Settings".to_string())
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "shell-status-strip",
            act: nothing,
            check: |app| {
                let right = label_of(app, "StatusRight");
                want(
                    right == crate::screens::SAMPLE_NOTICE,
                    format!("the strip's notice is {right:?}"),
                )?;
                let left = label_of(app, "StatusLeft");
                want(
                    left.contains(" apps \u{b7} "),
                    format!("the facts are {left:?}"),
                )?;
                want(
                    app.ctls.iter().all(|c| c.id.0 != "SampleBar"),
                    "no page spends a row on the sample's notice",
                )?;
                Ok(left)
            },
            settle: 100,
            early: false,
        },
        Step {
            name: "shell-ctrl-2",
            act: |app, cx| app.press_key(cx, KeyName::Char('2'), CTRL),
            check: |app| {
                want(app.model.page == Page::Pipeline, "Ctrl+2 opened Uninstall")?;
                want(
                    app.focus.focused() == Some(id("NavQueue")),
                    "the keyboard went with the page",
                )?;
                selected_place(app, Dest::Uninstall)?;
                Ok(label_of(app, "StatusLeft"))
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "shell-ctrl-3",
            act: |app, cx| app.press_key(cx, KeyName::Char('3'), CTRL),
            check: |app| {
                want(app.model.page == Page::History, "Ctrl+3 opened History")?;
                selected_place(app, Dest::History)?;
                has(app, "OpenStorage")?;
                Ok(label_of(app, "StatusLeft"))
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "shell-history-storage",
            act: |app, cx| {
                app.click(cx, id("OpenStorage"));
            },
            check: |app| {
                want(app.model.page == Page::Quarantine, "the storage opened")?;
                selected_place(app, Dest::History)?;
                Ok("Quarantine storage, under History".to_string())
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "shell-ctrl-4-and-5",
            act: |app, cx| {
                app.press_key(cx, KeyName::Char('4'), CTRL);
                // Ctrl+5 and Ctrl+6 have no place now.
                app.press_key(cx, KeyName::Char('5'), CTRL);
                app.press_key(cx, KeyName::Char('6'), CTRL);
            },
            check: |app| {
                want(app.model.page == Page::Settings, "Ctrl+4 opened Settings")?;
                selected_place(app, Dest::Settings)?;
                Ok(label_of(app, "StatusLeft"))
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "shell-arrows",
            act: |app, cx| {
                app.focus.focus(id("NavPrograms"));
                app.press_key(cx, KeyName::Down, NONE);
                app.note = format!("{:?}", app.focus.focused());
                app.press_key(cx, KeyName::End, NONE);
                app.note += &format!(" {:?}", app.focus.focused());
                app.press_key(cx, KeyName::Home, NONE);
                app.press_key(cx, KeyName::Enter, NONE);
            },
            check: |app| {
                // The toolkit's rail (TK-2): End goes to the last row, the collapse control.
                want(
                    app.note == "Some(Id(\"NavQueue\", 0)) Some(Id(\"NavCollapse\", 0))",
                    format!("Down, End went to {}", app.note),
                )?;
                want(
                    app.model.page == Page::Programs,
                    "Home, Enter opened Programs",
                )?;
                Ok("Down, End, Home, Enter".to_string())
            },
            settle: 600,
            early: false,
        },
        // Collapsed by the width (1080, no choice saved): Right on the collapse control opens
        // the labels first, so the steps after it fold the sidebar from labels at every size.
        // What the user had chosen is kept in the note and put back after "shell-collapse-right".
        Step {
            name: "shell-labels-first",
            act: |app, cx| {
                app.note = format!("{:?}", app.model.prefs.sidebar_icons);
                if look(app).rail_icons {
                    app.focus.focus(crate::screens::NAV_COLLAPSE);
                    app.press_key(cx, KeyName::Right, NONE);
                }
            },
            check: |app| {
                want(
                    look(app).rail_w == crate::ui::Look::RAIL_LABELLED,
                    "Right opened the labels",
                )?;
                let c = app.ctl(crate::screens::NAV_COLLAPSE).ok_or("no collapse")?;
                want(c.role == Role::Expander(true), "the control says expanded")?;
                Ok(format!("labels (saved before: {})", app.note))
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "shell-collapse-left",
            act: |app, cx| {
                // The collapse control is an expander: Left folds the sidebar, Right opens it
                // (as before TK-2); the arrows' walk along the rows does not take them.
                let kept = app.note.clone();
                app.focus.focus(crate::screens::NAV_COLLAPSE);
                app.press_key(cx, KeyName::Left, NONE);
                app.note = kept;
            },
            check: |app| {
                want(
                    app.model.prefs.sidebar_icons == Some(true),
                    "Left did not fold the sidebar",
                )?;
                Ok("Left folds".to_string())
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "shell-collapse-right",
            act: |app, cx| {
                let kept = match app.note.as_str() {
                    "Some(true)" => Some(true),
                    "Some(false)" => Some(false),
                    _ => None,
                };
                app.press_key(cx, KeyName::Right, NONE);
                app.note = format!("{:?}", app.model.prefs.sidebar_icons);
                app.model.prefs.sidebar_icons = kept;
            },
            check: |app| {
                want(
                    app.note == "Some(false)",
                    format!("Right left the sidebar at {}", app.note),
                )?;
                Ok("Right opens".to_string())
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "shell-collapse",
            act: |app, cx| {
                click_row(app, cx, 2);
                app.note = format!("{:?}", app.model.programs.selected());
                open_labels_if_collapsed(app, cx);
                app.click(cx, crate::screens::NAV_COLLAPSE);
            },
            check: |app| {
                want(
                    app.model.prefs.sidebar_icons == Some(true),
                    "the choice is remembered",
                )?;
                want(look(app).rail_w == 64.0, "the sidebar shows icons only")?;
                let row = app.ctl(id("NavPrograms")).ok_or("no Programs row")?;
                want(row.rect.w == 48.0, format!("the row is {:?}", row.rect))?;
                let c = app.ctl(crate::screens::NAV_COLLAPSE).ok_or("no collapse")?;
                want(c.role == Role::Expander(false), "it says collapsed")?;
                want(
                    app.focus.focused() == Some(crate::screens::NAV_COLLAPSE),
                    "the keyboard stays on the control",
                )?;
                want(app.model.page == Page::Programs, "the page stays")?;
                want(
                    app.note == format!("{:?}", app.model.programs.selected()),
                    "the selection stays",
                )?;
                selected_place(app, Dest::Programs)?;
                want(
                    !app.view.page_tx.running(),
                    "no switch runs over the moved card",
                )?;
                Ok("icons only".to_string())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "shell-collapsed-label-on-focus",
            act: |app, cx| {
                app.focus.focus(id("NavQueue"));
                app.press_key(cx, KeyName::Down, NONE);
            },
            check: |app| {
                let tip = app
                    .ctl(Id("NavTip", 0))
                    .ok_or("no label beside the focused icon")?;
                want(
                    tip.label.starts_with("History: ") && tip.label.ends_with("Ctrl+3"),
                    format!("the label says {:?}", tip.label),
                )?;
                Ok(tip.label.clone())
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "shell-collapsed-label-esc",
            act: |app, cx| app.press_key(cx, KeyName::Escape, NONE),
            check: |app| {
                want(app.ctl(Id("NavTip", 0)).is_none(), "Esc left the label")?;
                want(
                    app.focus.focused() == Some(id("NavHistory")),
                    "the keyboard stays on the row",
                )?;
                Ok("dismissed".to_string())
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "shell-collapsed-label-after-tab-back",
            act: |app, cx| {
                // The keyboard leaves the row whose label Esc dismissed and comes back: the
                // label shows again.
                app.press_key(cx, KeyName::Tab, NONE);
                app.press_key(cx, KeyName::Tab, SHIFT);
            },
            check: |app| {
                want(
                    app.focus.focused() == Some(id("NavHistory")),
                    format!("the keyboard is on {:?}", app.focus.focused()),
                )?;
                let tip = app
                    .ctl(crate::screens::NAV_TIP)
                    .ok_or("no label once the keyboard came back")?;
                want(
                    tip.label.starts_with("History: "),
                    format!("the label says {:?}", tip.label),
                )?;
                // Shown by the keyboard alone it is the card, not the gap beside its row.
                let row = app.ctl(id("NavHistory")).ok_or("no History row")?;
                want(
                    tip.rect.x > row.rect.right(),
                    format!("the label is {:?} beside {:?}", tip.rect, row.rect),
                )?;
                Ok(tip.label.clone())
            },
            settle: 600,
            early: false,
        },
        // One tip at a time (DECISIONS (c)): the pointer on the collapse row wins over the
        // ringed row's label.
        Step {
            name: "shell-collapsed-one-tip",
            act: |app, cx| {
                if let Some(r) = app.ctl(crate::screens::NAV_COLLAPSE).map(|c| c.rect) {
                    app.event(
                        cx,
                        Event::PointerMove {
                            x: r.cx(),
                            y: r.cy(),
                        },
                    );
                }
            },
            check: |app| {
                want(
                    app.ctl(crate::screens::FOLD_TIP).is_some(),
                    "no tooltip on the collapse row under the pointer",
                )?;
                want(
                    app.ctl(crate::screens::NAV_TIP).is_none(),
                    "the ringed row's label shows beside the collapse row's tooltip",
                )?;
                want(
                    app.focus.focused() == Some(id("NavHistory")),
                    "the keyboard stays on the row",
                )?;
                Ok("one".to_string())
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "shell-collapsed-label-on-hover",
            act: |app, cx| {
                if let Some(r) = app.ctl(id("NavSettings")).map(|c| c.rect) {
                    app.event(
                        cx,
                        Event::PointerMove {
                            x: r.cx(),
                            y: r.cy(),
                        },
                    );
                }
            },
            check: |app| {
                let tip = app
                    .ctl(Id("NavTip", 0))
                    .ok_or("no label beside the icon under the pointer")?;
                want(
                    tip.label.starts_with("Settings: Purge ") && tip.label.ends_with("Ctrl+4"),
                    format!("the label says {:?}", tip.label),
                )?;
                Ok(tip.label.clone())
            },
            settle: 600,
            early: false,
        },
        // WCAG 1.4.13: the pointer can move onto the label, a press there reaches nothing under
        // it, and Esc dismisses it with the pointer resting and the keyboard elsewhere.
        Step {
            name: "shell-collapsed-label-hoverable",
            act: |app, cx| {
                let (row, tip) = (
                    app.ctl(id("NavSettings")).map(|c| c.rect),
                    app.ctl(crate::screens::NAV_TIP).map(|c| c.rect),
                );
                if let (Some(row), Some(tip)) = (row, tip) {
                    // Across the gap, then onto the card, then a press and a release there.
                    let (x, y) = (row.right() + 4.0, row.cy());
                    app.event(cx, Event::PointerMove { x, y });
                    let (x, y) = (tip.right() - 8.0, tip.cy());
                    app.event(cx, Event::PointerMove { x, y });
                    app.note = format!("{:?} {:?}", app.model.page, app.model.programs.selected());
                    press_at(app, cx, x, y, Button::Left);
                    release_at(app, cx, x, y);
                }
            },
            check: |app| {
                let tip = app
                    .ctl(crate::screens::NAV_TIP)
                    .ok_or("the label left as the pointer moved onto it")?;
                want(
                    tip.label.starts_with("Settings: "),
                    format!("the label says {:?}", tip.label),
                )?;
                want(
                    app.note == format!("{:?} {:?}", app.model.page, app.model.programs.selected()),
                    "a press on the label went to the page under it",
                )?;
                Ok("held".to_string())
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "shell-collapsed-label-esc-on-hover",
            act: |app, cx| {
                app.focus
                    .focus(crate::screens::programs_tab_id(crate::model::Tab::Apps));
                app.note = format!("{:?}", app.model.programs.selected());
                app.press_key(cx, KeyName::Escape, NONE);
            },
            check: |app| {
                want(
                    app.ctl(crate::screens::NAV_TIP).is_none(),
                    "Esc left the label under the pointer",
                )?;
                want(
                    app.note == format!("{:?}", app.model.programs.selected()),
                    "Esc took the label, not the selection",
                )?;
                Ok("dismissed".to_string())
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "shell-expand-by-keys",
            act: |app, cx| {
                app.event(cx, Event::PointerMove { x: 600.0, y: 400.0 });
                // Where the Programs tabs are with the sidebar collapsed: the same with labels
                // (`.compact main` changes only the side padding).
                app.note = format!(
                    "{:?}",
                    app.ctl(crate::screens::programs_tab_id(crate::model::Tab::Apps))
                        .map(|c| c.rect.y)
                );
                app.focus.focus(crate::screens::NAV_COLLAPSE);
                app.press_key(cx, KeyName::Enter, NONE);
            },
            check: |app| {
                let y = app
                    .ctl(crate::screens::programs_tab_id(crate::model::Tab::Apps))
                    .map(|c| c.rect.y);
                want(
                    y.is_some() && app.note == format!("{y:?}"),
                    format!("the tabs moved from {} to {y:?}", app.note),
                )?;
                want(
                    app.model.prefs.sidebar_icons == Some(false),
                    "labels, remembered",
                )?;
                want(look(app).rail_w == 200.0, "the sidebar has its labels")?;
                want(
                    app.ctl(Id("NavTip", 0)).is_none(),
                    "no label with labels shown",
                )?;
                Ok("labels".to_string())
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "shell-search-field-click",
            act: |app, cx| {
                app.click(cx, id("CommandField"));
            },
            check: |app| {
                want(
                    app.view.title_search.widget.is_open(),
                    "the field opens the search",
                )?;
                want(app.view.shell.field_open, "the field is drawn open")?;
                Ok("open".to_string())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "title-search-undo",
            act: field_input::title,
            check: field_input::checked,
            settle: 200,
            early: false,
        },
        Step {
            name: "shell-search-field-keys",
            act: |app, cx| {
                app.press_key(cx, KeyName::Escape, NONE);
                app.focus.focus(id("CommandField"));
                app.press_key(cx, KeyName::Enter, NONE);
            },
            check: |app| {
                want(
                    app.ctl(id("CommandField")).is_some_and(|c| c.focusable),
                    "the field is a Tab stop",
                )?;
                want(
                    app.view.title_search.widget.is_open(),
                    "Enter on the field opens the search",
                )?;
                Ok("open".to_string())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "shell-search-ctrl-f",
            act: |app, cx| {
                app.press_key(cx, KeyName::Escape, NONE);
                app.note = format!("{}", app.view.title_search.widget.is_open());
                app.press_key(cx, KeyName::Char('3'), CTRL);
                app.press_key(cx, KeyName::Char('f'), CTRL);
            },
            check: |app| {
                want(app.note == "false", "Esc closed the search")?;
                want(
                    app.view.title_search.widget.is_open() && app.model.page == Page::History,
                    "Ctrl+F opened the search on History",
                )?;
                Ok("Ctrl+F".to_string())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "search-finds-an-alias",
            act: |app, cx| app.type_text(cx, "quar"),
            check: |app| {
                let search = &app.view.title_search.widget;
                want(
                    search.is_open() && search.text() == "quar",
                    format!("search query: {:?}", search.text()),
                )?;
                want(
                    search
                        .results()
                        .first()
                        .is_some_and(|r| r.title == "Quarantine"),
                    "no Quarantine alias",
                )?;
                Ok("Quarantine found".into())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "search-right-click-menu",
            act: |app, cx| {
                if let Some(r) = app.view.title_search.area {
                    press_at(app, cx, r.cx(), r.cy(), Button::Right);
                }
            },
            check: |app| {
                want(
                    app.view.title_search.input.menu_open(),
                    "right click opened no edit menu",
                )?;
                Ok("the query edit menu is open".into())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "search-menu-takes-escape",
            act: |app, cx| app.press_key(cx, KeyName::Escape, NONE),
            check: |app| {
                let title = &app.view.title_search;
                want(
                    title.widget.is_open() && !title.input.menu_open(),
                    "Escape did not close only the menu",
                )?;
                want(title.widget.text() == "quar", "the query changed")?;
                Ok("Escape closed the edit menu and kept the query".into())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "search-press-lost",
            act: |app, cx| {
                app.note.clear();
                if let Some(r) = app.view.title_search.widget.row_rect(0) {
                    let (x, y) = (r.cx(), r.cy());
                    press_at(app, cx, x, y, Button::Left);
                    app.event(
                        cx,
                        Event::PressLost {
                            button: Button::Left,
                        },
                    );
                    release_at(app, cx, x, y);
                    app.note = "pressed row 0".into();
                }
            },
            check: |app| {
                want(
                    app.note == "pressed row 0",
                    "the first result has no rectangle",
                )?;
                let search = &app.view.title_search.widget;
                want(
                    search.is_open() && search.current_index() == Some(0),
                    "the lost press ran or moved the result",
                )?;
                Ok("the release after PressLost ran nothing".into())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "search-alias-runs",
            act: |app, cx| app.press_key(cx, KeyName::Enter, NONE),
            check: |app| {
                want(!app.view.title_search.widget.is_open(), "closed")?;
                on(app, Page::Quarantine, ThemeChoice::Bold)?;
                selected_place(app, Dest::History)?;
                want(
                    app.focus.focused() == Some(id("NavHistory")),
                    format!(
                        "the keyboard went with the page, is on {:?}",
                        app.focus.focused()
                    ),
                )?;
                Ok("Quarantine, under History".to_string())
            },
            settle: 800,
            early: false,
        },
        Step {
            name: "search-leftovers-alias",
            act: |app, cx| {
                app.press_key(cx, KeyName::Char('k'), CTRL);
                app.type_text(cx, "leftovers");
                app.press_key(cx, KeyName::Enter, NONE);
            },
            check: |app| {
                want(!app.view.title_search.widget.is_open(), "closed")?;
                want(
                    app.model.page == Page::Pipeline,
                    format!("Leftovers opened {:?}", app.model.page),
                )?;
                selected_place(app, Dest::Uninstall)?;
                Ok("Uninstall".to_string())
            },
            settle: 800,
            early: false,
        },
        Step {
            name: "search-runs-a-command",
            act: |app, cx| {
                app.press_key(cx, KeyName::Char('k'), CTRL);
                app.type_text(cx, "Filter the programs list");
                app.press_key(cx, KeyName::Enter, NONE);
            },
            check: |app| {
                want(
                    !app.view.title_search.widget.is_open(),
                    "command left the search open",
                )?;
                want(
                    app.model.page == Page::Programs && app.focus.is_focused(id("SearchBox")),
                    "command did not focus the Programs filter",
                )?;
                Ok("the imported palette command focused the separate Programs filter".into())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "search-no-results",
            act: |app, cx| {
                app.type_text(cx, "zog");
                app.press_key(cx, KeyName::Char('f'), CTRL);
                app.type_text(cx, "photoshp");
            },
            check: |app| {
                let search = &app.view.title_search.widget;
                want(
                    search.is_open() && search.results().is_empty() && search.text() == "photoshp",
                    "the example query did not reach the empty state",
                )?;
                let empty = search.empty().ok_or("no empty message")?;
                want(
                    empty.text.contains("Nothing matches “photoshp”")
                        && empty.buttons.len() == 2
                        && search.button_rect(1).is_some(),
                    "missing empty message or actions",
                )?;
                want(
                    app.view.search.text() == "zog",
                    "global search changed the Programs filter",
                )?;
                Ok("the query has scan and clear actions, and the Programs filter stays independent".into())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "search-escape-restores-focus",
            act: |app, cx| {
                app.press_key(cx, KeyName::Escape, NONE);
                let first = !app.view.title_search.widget.is_open()
                    && app.view.title_search.widget.text().is_empty()
                    && app.focus.is_focused(crate::search_bar::FIELD);
                app.press_key(cx, KeyName::Escape, NONE);
                let back = app.focus.is_focused(id("SearchBox"));
                // A third Escape is the Programs filter's own: it empties "zog" again, so the
                // steps after this one see the whole list.
                app.press_key(cx, KeyName::Escape, NONE);
                app.note = format!("{first} {back}");
            },
            check: |app| {
                want(
                    app.note == "true true",
                    format!("Escape, Escape: {}", app.note),
                )?;
                want(
                    app.view.search.text().is_empty(),
                    "the Programs filter kept its text",
                )?;
                Ok(
                    "Escape closes and clears, then gives the Programs filter the keyboard back"
                        .into(),
                )
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "bold-programs",
            act: |app, cx| app.press_key(cx, KeyName::Char('1'), CTRL),
            check: |app| {
                on(app, Page::Programs, ThemeChoice::Bold)?;
                selected_place(app, Dest::Programs)?;
                Ok("Programs".to_string())
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "bold-keeps-state",
            act: |app, cx| {
                click_row(app, cx, 2);
                app.note = format!("{:?}", app.model.programs.selected());
                app.set_theme(cx, ThemeChoice::Light);
                app.set_theme(cx, ThemeChoice::Bold);
            },
            check: |app| {
                on(app, Page::Programs, ThemeChoice::Bold)?;
                want(
                    !app.model.programs.sel().is_empty()
                        && app.note == format!("{:?}", app.model.programs.selected()),
                    "the selection is kept",
                )?;
                Ok("Bold, violet, same selection".to_string())
            },
            settle: 800,
            early: false,
        },
        Step {
            name: "bold-backdrop-on",
            act: |app, cx| app.set_backdrop(cx, true),
            check: |app| {
                on(app, Page::Programs, ThemeChoice::Bold)?;
                want(app.model.prefs.backdrop, "on")?;
                Ok("Bold over Mica".to_string())
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "bold-high-contrast",
            act: |app, cx| {
                app.set_backdrop(cx, false);
                app.hc_forced = Some(true);
                app.event(cx, Event::Contrast(true));
                app.press_key(cx, KeyName::Char('2'), CTRL);
            },
            check: |app| {
                want(app.hc, "the high-contrast palette is in use")?;
                let s = app.view.shell;
                want(
                    s.rail == Some(crate::rail::Background::Flat(app.pal.title)),
                    format!("no wash under a contrast theme: {:?}", s.rail),
                )?;
                want(!s.band, "no band under a contrast theme")?;
                Ok("Bold under high contrast: the system's colours".to_string())
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "back-to-system",
            act: |app, cx| {
                app.hc_forced = None;
                app.event(cx, Event::Contrast(false));
                app.set_theme(cx, ThemeChoice::System);
                app.set_preset(cx, Preset::Blue);
                app.press_key(cx, KeyName::Char('1'), CTRL);
            },
            check: |app| {
                on(app, Page::Programs, ThemeChoice::System)?;
                want(!app.hc, "contrast off")?;
                Ok("the walk's own look again".to_string())
            },
            settle: 700,
            early: false,
        },
    ]
}

// ---- forced removal (M4-FORCE-UI, docs/M4_PLAN.md F1 and F2) --------------------------------------

/// Every bar's text on the page as the last frame declared it ("Title Message").
/// The History page shows `line` as its waiting bar, inside the page.
fn recovery_waiting_bar(app: &PurgeApp, line: &str) -> Result<String, String> {
    let h = &app.model.history.page;
    want(
        h.waiting() == Some(line),
        format!("waiting {:?}", h.waiting()),
    )?;
    let bar = app
        .ctls
        .iter()
        .find(|c| c.id.0 == "InfoBarHost" && c.label.starts_with(line))
        .ok_or_else(|| format!("no bar starting {line:?}: {:?}", bar_texts(app)))?;
    let page = app.view.page_area;
    let r = bar.rect;
    want(
        r.x >= page.x && r.right() <= page.right() + 0.5,
        format!("the bar {r:?} leaves the page {page:?}"),
    )?;
    Ok(bar.label.clone())
}

/// Ends the History page's recovery wait: a pending launch is answered "Not now", a recovery
/// already sent to a live link is answered as cancelled (the walk never sends either).
fn end_recovery_wait(app: &mut PurgeApp) {
    let page = &mut app.model.history.page;
    let _ = page.on_launch(purge_ui_model::broker_link::BrokerLaunch {
        started: false,
        cancelled: true,
        message: String::new(),
        declined_explanation: true,
    });
    let _ = page.on_recovered(Err(purge_ui_model::CallError::Cancelled));
}

fn bar_texts(app: &PurgeApp) -> Vec<String> {
    app.ctls
        .iter()
        .filter(|c| c.id.0 == "InfoBarHost")
        .map(|c| c.label.clone())
        .collect()
}

fn label_of(app: &PurgeApp, name: &'static str) -> String {
    app.ctl(id(name))
        .map(|c| c.label.clone())
        .unwrap_or_default()
}

fn enabled(app: &PurgeApp, name: &'static str) -> bool {
    app.ctl(id(name)).is_some_and(|c| !c.disabled)
}

/// The force-remove dialog is open with these controls, and the keyboard is on `start`.
fn force_open(app: &PurgeApp, title: &str, start: &'static str) -> Result<String, String> {
    want(
        app.model.flow.force.is_some(),
        "the force-remove dialog is open",
    )?;
    let shown = label_of(app, "DialogTitle");
    want(shown == title, format!("the title is {shown:?}"))?;
    for name in [
        "DialogText",
        "ForceUnderstandBox",
        "DialogPrimaryButton",
        "DialogCloseButton",
    ] {
        has(app, name)?;
    }
    want(
        app.ctl(id("ForceUnderstandBox"))
            .is_some_and(|c| c.modal && c.role == Role::Check(Some(false))),
        "the box starts empty, inside the dialog",
    )?;
    want(
        !enabled(app, "DialogPrimaryButton"),
        "Force remove waits for the box",
    )?;
    want(
        app.focus.focused() == Some(id(start)),
        format!(
            "the keyboard starts on {start}, is on {:?}",
            app.focus.focused()
        ),
    )?;
    want(!app.model.flow.page.is_busy(), "nothing runs yet")?;
    Ok(format!("'{shown}', keyboard on {start}"))
}

/// The forced removal's Leftovers page: the review, nothing ticked, the forced bar in the words
/// of a removal the user chose.
fn forced_review(app: &PurgeApp) -> Result<Vec<String>, String> {
    want(!app.model.flow.page.is_busy(), "the run ended")?;
    // The review is the Uninstall page's last step (the flow).
    want(
        matches!(app.model.page, Page::Leftovers | Page::Pipeline),
        format!("on the review, is {:?}", app.model.page),
    )?;
    let l = &app.model.flow.leftovers;
    want(
        l.phase() == LeftoversPhase::Review,
        format!("the review is there, is {:?}", l.phase()),
    )?;
    want(l.is_forced(), "the scan is forced")?;
    want(
        !l.items().is_empty() && l.items().iter().all(|i| !i.checked && !i.preselected),
        "nothing is ticked",
    )?;
    want(l.selected_count() == 0, "zero ticked")?;
    for c in &app.ctls {
        if c.id.0 == "ItemTick" {
            want(
                c.role == Role::Check(Some(false)),
                "every box is drawn empty",
            )?;
        }
    }
    let sub = l.subtitle();
    want(
        sub.contains("Forced scan"),
        format!("the mode line is {sub:?}"),
    )?;
    let bars = bar_texts(app);
    want(
        bars.iter().any(|b| {
            b.contains("Nothing is ticked for you.")
                && b.contains("You chose a forced removal, so nothing is ticked for you.")
        }),
        format!("the forced bar says it was chosen: {bars:?}"),
    )?;
    Ok(bars)
}

fn force_steps() -> Vec<Step> {
    vec![
        // F1: an entry with no uninstall command: its Uninstall runs nothing and offers Force
        // remove; from then on the Programs page says why it cannot be uninstalled.
        page_step("force-show-unnamed-tab", |app, cx| {
            app.press_key(cx, KeyName::Char('1'), CTRL);
            // An empty search: Esc in the field clears what an earlier step left there.
            app.focus_filter();
            app.press_key(cx, KeyName::Escape, NONE);
            app.click(cx, id("TabUnnamed"));
            refocus(app, cx);
        }),
        Step {
            name: "force-no-uninstaller",
            act: |app, cx| {
                let pr = &app.model.programs;
                let row = pr
                    .rows
                    .iter()
                    .position(|&n| pr.all[n].name.starts_with("{E7F8"))
                    .unwrap_or(0);
                click_row(app, cx, row);
            },
            check: |app| {
                let shown = label_of(app, "DName");
                want(
                    shown.starts_with("{E7F8"),
                    format!("the unnamed entry is selected, the pane shows {shown:?}"),
                )?;
                want(
                    enabled(app, "DUninstallButton"),
                    "Uninstall is offered until Purge knows better",
                )?;
                Ok(shown)
            },
            settle: 900,
            early: false,
        },
        Step {
            name: "force-no-uninstaller-runs-nothing",
            act: |app, cx| {
                app.click(cx, id("DUninstallButton"));
            },
            check: |app| {
                want(app.model.page == Page::Pipeline, "on the Uninstall page")?;
                want(!app.model.flow.page.is_busy(), "the run stopped")?;
                want(
                    app.model.flow.confirm.is_none(),
                    "no confirmation: nothing can run",
                )?;
                let bars = bar_texts(app);
                want(
                    bars.iter().any(|b| {
                        b.starts_with("Its uninstaller cannot run. No uninstaller is registered.")
                    }),
                    format!("a bar says why: {bars:?}"),
                )?;
                want(
                    app.ctls
                        .iter()
                        .any(|c| c.id.0 == "BarButton" && c.label == "Force remove…"),
                    "the bar offers Force remove",
                )?;
                Ok(bars.join(" | "))
            },
            settle: 2500,
            early: true,
        },
        Step {
            name: "force-from-the-bar",
            act: |app, cx| {
                if let Some(b) = app
                    .ctls
                    .iter()
                    .find(|c| c.id.0 == "BarButton" && c.label == "Force remove…")
                    .map(|c| c.id)
                {
                    app.click(cx, b);
                }
            },
            check: |app| {
                let title = label_of(app, "DialogTitle");
                want(
                    title.starts_with("Force remove {E7F8"),
                    format!("the dialog is the program's: {title:?}"),
                )?;
                let t = title.clone();
                force_open(app, &t, "DialogCloseButton")
            },
            settle: 800,
            early: false,
        },
        Step {
            name: "force-no-uninstaller-programs",
            act: |app, cx| {
                app.press_key(cx, KeyName::Escape, NONE);
                app.press_key(cx, KeyName::Char('1'), CTRL);
            },
            check: |app| {
                want(app.model.flow.force.is_none(), "Esc closed the dialog")?;
                let why = label_of(app, "DNoUninstallerText");
                want(
                    why == "No uninstaller is registered.",
                    format!("DNoUninstallerText says {why:?}"),
                )?;
                want(
                    app.ctl(id("DUninstallButton")).is_some_and(|c| c.disabled),
                    "the details pane's Uninstall is disabled",
                )?;
                // Force remove is a row of the details pane's More menu now: the button is there
                // and the row would be offered.
                want(enabled(app, "DMoreButton"), "the pane's More is offered")?;
                want(
                    app.model.sample() || app.model.programs.view.commands.force_enabled,
                    "Force remove stays",
                )?;
                Ok(why)
            },
            settle: 900,
            early: false,
        },
        page_step("force-filter-to-keepass", |app, cx| {
            app.click(cx, id("TabApps"));
            retype_search(app, cx, "keepass");
            refocus(app, cx);
        }),
        Step {
            name: "force-show-keepass",
            act: |app, cx| click_row(app, cx, 0),
            check: |app| {
                want(
                    said(app, id("DName")) == "KeePassXC",
                    "KeePassXC's pane did not paint",
                )
                .map(|()| "KeePassXC's More button is ready".into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "force-dialog-opens",
            act: |app, cx| {
                menu_pick(app, cx, crate::screens::DMORE, "Force remove\u{2026}");
            },
            check: |app| force_open(app, "Force remove KeePassXC?", "DialogCloseButton"),
            settle: 900,
            early: false,
        },
        Step {
            name: "force-primary-waits-for-the-box",
            act: |app, cx| {
                app.click(cx, id("DialogPrimaryButton"));
            },
            check: |app| {
                want(app.model.flow.force.is_some(), "still open")?;
                want(!app.model.flow.page.is_busy(), "nothing started")?;
                want(app.model.page == Page::Programs, "still on Programs")?;
                Ok("unticked: Force remove does nothing".to_string())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "force-tab-stays-in-dialog",
            act: |app, cx| {
                app.visited = tab_round(app, cx, false);
            },
            check: |app| {
                let inside = focusable(app, true);
                let seen: HashSet<Id> = app.visited.iter().copied().collect();
                want(
                    seen == inside,
                    format!("Tab visited {seen:?}, the dialog has {inside:?}"),
                )?;
                want(
                    seen.contains(&id("ForceUnderstandBox"))
                        && seen.contains(&id("DialogCloseButton")),
                    "the box and Not now are reached",
                )?;
                Ok(format!("{} stops, all in the dialog", seen.len()))
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "force-esc-closes",
            act: |app, cx| app.press_key(cx, KeyName::Escape, NONE),
            check: |app| {
                want(app.model.flow.force.is_none(), "closed")?;
                want(!app.model.flow.page.is_busy(), "nothing runs")?;
                want(
                    app.focus.focused() == Some(crate::screens::DMORE),
                    format!(
                        "the keyboard is back on More, is on {:?}",
                        app.focus.focused()
                    ),
                )?;
                Ok("closed by Esc; keyboard back".to_string())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "force-dialog-by-key",
            act: |app, cx| {
                // Enter on More opens its menu; End goes to Force remove…, Enter chooses it.
                app.press_key(cx, KeyName::Enter, NONE);
                app.press_key(cx, KeyName::End, NONE);
                app.press_key(cx, KeyName::Enter, NONE);
            },
            check: |app| force_open(app, "Force remove KeePassXC?", "DialogCloseButton"),
            settle: 700,
            early: false,
        },
        Step {
            name: "force-not-now-closes",
            act: |app, cx| {
                app.click(cx, id("DialogCloseButton"));
            },
            check: |app| {
                want(app.model.flow.force.is_none(), "Not now closed it")?;
                want(!app.model.flow.page.is_busy(), "nothing runs")?;
                want(
                    app.focus.focused() == Some(crate::screens::DMORE),
                    format!(
                        "the keyboard is back on More, is on {:?}",
                        app.focus.focused()
                    ),
                )?;
                Ok("closed by Not now; keyboard back".to_string())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "force-dialog-third",
            act: |app, cx| {
                // Space opens the menu and chooses as Enter does.
                app.press_key(cx, KeyName::Space, NONE);
                app.press_key(cx, KeyName::End, NONE);
                app.press_key(cx, KeyName::Space, NONE);
            },
            check: |app| force_open(app, "Force remove KeePassXC?", "DialogCloseButton"),
            settle: 700,
            early: false,
        },
        Step {
            name: "force-box-ticked",
            act: |app, cx| {
                app.click(cx, id("ForceUnderstandBox"));
            },
            check: |app| {
                let d = app.model.flow.force.as_ref().ok_or("closed")?;
                want(d.understood(), "ticked")?;
                want(
                    app.ctl(id("ForceUnderstandBox"))
                        .is_some_and(|c| c.role == Role::Check(Some(true))),
                    "drawn ticked",
                )?;
                want(
                    enabled(app, "DialogPrimaryButton"),
                    "Force remove can fire now",
                )?;
                Ok("ticked and armed".to_string())
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "force-confirm-runs",
            act: |app, cx| {
                app.click(cx, id("DialogPrimaryButton"));
            },
            check: |app| {
                want(app.model.flow.force.is_none(), "the dialog closed")?;
                want(app.model.page == Page::Pipeline, "on the Uninstall page")?;
                want(app.model.flow.page.is_forcing(), "a forced removal runs")?;
                has(app, "StepperHost")?;
                let step2 = app
                    .ctl(Id("Step", 2))
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                want(
                    step2.starts_with("Not run, skipped"),
                    format!("step 2 reads {step2:?}"),
                )?;
                want(
                    app.ctl(id("CommandText")).is_none(),
                    "no command: nothing runs",
                )?;
                Ok(step2)
            },
            settle: 1500,
            early: false,
        },
        Step {
            name: "force-reaches-leftovers",
            act: nothing,
            check: |app| {
                let step2 = app
                    .model
                    .flow
                    .page
                    .view(app.model.flow_env())
                    .steps
                    .get(1)
                    .map(|s| s.state);
                want(
                    step2 == Some(purge_ui_model::pipeline::StepState::Skipped),
                    format!("step 2 is skipped, is {step2:?}"),
                )?;
                let bars = forced_review(app)?;
                want(
                    bars.iter().any(|b| {
                        b.contains(
                            "Windows Installer still lists KeePassXC; its registration is kept. Use Uninstall to remove it.",
                        )
                    }),
                    format!("the Windows Installer bar: {bars:?}"),
                )?;
                Ok(format!(
                    "{} rows, 0 ticked; {} bars",
                    app.model.flow.leftovers.items().len(),
                    bars.len()
                ))
            },
            settle: 6000,
            early: true,
        },
        Step {
            name: "search-scan-leftovers-opens-review",
            act: |app, cx| {
                app.press_key(cx, KeyName::Char('1'), CTRL);
                run_search_action(app, cx, "keepassxc", 0, "Scan leftovers");
            },
            check: |app| {
                let review = &app.model.flow.leftovers;
                want(app.model.page == Page::Pipeline, "the review did not open")?;
                want(app.model.flow.force.is_none(), "a new scan was offered")?;
                want(
                    review.phase() == LeftoversPhase::Review
                        && review.program_id() == "HKLM|64|KeePassXC".parse().ok().as_ref()
                        && review.program_name() == "KeePassXC",
                    "the review is not KeePassXC's",
                )?;
                Ok("opened the existing KeePassXC review".into())
            },
            settle: 400,
            early: false,
        },
        // F2: a folder.
        page_step("force-back-to-programs", |app, cx| {
            app.press_key(cx, KeyName::Char('1'), CTRL);
        }),
        Step {
            name: "force-folder-opens",
            act: |app, cx| {
                app.script_force_caret_mid = None;
                menu_pick(
                    app,
                    cx,
                    crate::screens::MORE,
                    "Force remove a folder\u{2026}",
                );
            },
            check: |app| {
                has(app, "ForcePathField")?;
                has(app, "ForceBrowseButton")?;
                want(app.ctl(id("ForcePathError")).is_none(), "no error yet")?;
                field_input::caret_inside(app, id("ForcePathField"))?;
                let mid = app
                    .script_force_caret_mid
                    .ok_or("no IME caret sampled during the dialog entrance")?;
                let settled = app.script_ime_focus.ok_or("no settled IME caret")?;
                want(
                    mid.y > settled.y && mid.x == settled.x && mid.h == settled.h,
                    format!("IME caret should rise with the dialog: {mid:?} to {settled:?}"),
                )?;
                force_open(app, "Force remove a folder", "ForcePathField")
            },
            settle: 900,
            early: false,
        },
        Step {
            name: "force-folder-dark",
            act: |app, cx| app.set_theme(cx, ThemeChoice::Dark),
            check: |app| {
                want(app.pal.dark, "dark")?;
                want(app.model.flow.force.is_some(), "the dialog stays")?;
                Ok("the folder dialog in dark".to_string())
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "force-folder-high-contrast",
            act: |app, cx| {
                app.hc_forced = Some(true);
                app.event(cx, Event::Contrast(true));
            },
            check: |app| {
                want(app.hc, "high contrast")?;
                want(app.model.flow.force.is_some(), "the dialog stays")?;
                Ok("the folder dialog in high contrast".to_string())
            },
            settle: 600,
            early: false,
        },
        // The button acts as the last frame drew it: each tick gets a frame before Enter.
        Step {
            name: "forced-folder-undo",
            act: field_input::folder,
            check: field_input::checked,
            settle: 200,
            early: false,
        },
        Step {
            name: "force-folder-typed",
            act: |app, cx| {
                app.hc_forced = None;
                app.event(cx, Event::Contrast(false));
                app.set_theme(cx, ThemeChoice::Light);
                app.type_text(cx, "portableapps");
                app.click(cx, id("ForceUnderstandBox"));
            },
            check: |app| {
                let d = app.model.flow.force.as_ref().ok_or("closed")?;
                want(d.understood(), "ticked")?;
                want(
                    app.view.force_path.text() == "portableapps",
                    format!("the field holds {:?}", app.view.force_path.text()),
                )?;
                Ok("typed and ticked".to_string())
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "force-folder-first-check",
            act: |app, cx| {
                app.focus.focus(id("ForcePathField"));
                app.press_key(cx, KeyName::Enter, NONE);
            },
            check: |app| {
                want(app.model.flow.force.is_some(), "the dialog stays open")?;
                let e = label_of(app, "ForcePathError");
                want(
                    e == purge_ui_model::pipeline::strings::FORCE_PATH_NOT_LOCAL,
                    format!("ForcePathError says {e:?}"),
                )?;
                want(
                    !app.model.flow.page.is_busy() && app.model.page == Page::Programs,
                    "nothing was sent",
                )?;
                Ok(e)
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "force-folder-ime-enter",
            act: field_input::force_ime,
            check: field_input::checked,
            settle: 250,
            early: false,
        },
        Step {
            name: "force-folder-sent",
            act: |app, cx| app.press_key(cx, KeyName::Enter, NONE),
            check: |app| {
                // The forced review of KeePassXC holds the administrator part: the question
                // before it ends comes first.
                want(app.model.flow.force.is_none(), "the dialog closed")?;
                let t = app
                    .model
                    .flow
                    .takeover
                    .as_ref()
                    .ok_or("the question before the review ends")?;
                Ok(format!("{:?} asks {:?}", t.asking, t.holder))
            },
            settle: 900,
            early: false,
        },
        Step {
            name: "force-folder-refused",
            act: |app, cx| {
                app.click(cx, id("TakeoverEndButton"));
            },
            check: |app| {
                let e = label_of(app, "ForcePathError");
                want(
                    e == "This folder belongs to 7-Zip 24.08 (x64), which is installed. Use Uninstall.",
                    format!("ForcePathError says {e:?}"),
                )?;
                want(app.model.force_folder_open(), "the folder dialog is back")?;
                want(
                    app.view.force_path.text() == r"c:\program files\7-zip",
                    format!("the field holds {:?}", app.view.force_path.text()),
                )?;
                want(
                    app.focus.focused() == Some(id("ForcePathField")),
                    "the keyboard is in the field",
                )?;
                ime_focus_is(app, id("ForcePathField"), true)?;
                let f = app.model.flow.page.force_controller();
                want(
                    !f.is_busy() && f.completed_outcome().is_none(),
                    "nothing was scanned, and nothing more was sent",
                )?;
                Ok(e)
            },
            settle: 2500,
            early: true,
        },
        Step {
            name: "force-folder-retyped",
            act: |app, cx| {
                app.press_key(cx, KeyName::Char('a'), CTRL);
                app.type_text(cx, r"d:\portableapps\notepad2");
                app.click(cx, id("ForceUnderstandBox"));
            },
            check: |app| {
                let d = app.model.flow.force.as_ref().ok_or("closed")?;
                want(d.understood(), "ticked again")?;
                want(d.error().is_none(), "the refusal went with the edit")?;
                Ok(app.view.force_path.text().to_string())
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "force-folder-accepted",
            act: |app, cx| {
                app.focus.focus(id("ForcePathField"));
                app.press_key(cx, KeyName::Enter, NONE);
            },
            check: |app| {
                want(app.model.flow.force.is_none(), "the dialog closed")?;
                want(app.model.page == Page::Pipeline, "on the Uninstall page")?;
                let titles: Vec<&str> = app
                    .model
                    .flow
                    .page
                    .view(app.model.flow_env())
                    .steps
                    .iter()
                    .map(|s| s.title)
                    .collect();
                want(
                    titles == ["Reading the folder", "Finding leftovers"],
                    format!("the steps are {titles:?}"),
                )?;
                Ok(titles.join(", "))
            },
            settle: 900,
            early: false,
        },
        Step {
            name: "force-folder-leftovers",
            act: nothing,
            check: |app| {
                let bars = forced_review(app)?;
                let l = &app.model.flow.leftovers;
                want(
                    l.items()
                        .iter()
                        .filter(|i| i.display_name == r"d:\portableapps\notepad2")
                        .count()
                        == 1,
                    "the folder is one row",
                )?;
                want(
                    !bars.iter().any(|b| b.contains("Windows Installer")),
                    "no Windows Installer bar for a folder",
                )?;
                Ok(format!(
                    "{}: {} rows, 0 ticked",
                    l.program_name(),
                    l.items().len()
                ))
            },
            settle: 5000,
            early: true,
        },
    ]
}

// ---- records (M4-EXT-UI, docs/M4_PLAN.md F3) ------------------------------------------------------

/// The sample's programs with a made-up record, and how many the window lists.
fn sample_counts(app: &PurgeApp) -> (usize, usize) {
    let all = &app.model.programs.all;
    let recorded = all
        .iter()
        .filter(|p| purge_client::sample::sample_has_record(&p.id))
        .count();
    (recorded, all.len())
}

/// Brings the records card into the Settings page's view: its part's caption to the top, as the
/// Programs page's bar about recording does.
fn records_into_view(app: &mut PurgeApp) {
    app.view.settings_anchor = Some(crate::screens::Anchor::Records);
}

/// The text of the one-time bar, as `bar_texts` has it (a bar without a title).
fn records_bar_shown(app: &PurgeApp) -> bool {
    bar_texts(app)
        .iter()
        .any(|b| b == purge_ui_model::records::text::PROGRAMS_BAR)
}

fn records_steps() -> Vec<Step> {
    use purge_ui_model::records::{RecordsPhase, text};
    vec![
        // The one-time bar on Programs, and the removed rows: one with a record, one without.
        Step {
            name: "records-bar-shows",
            act: |app, cx| {
                // The walk started with the bar answered (`PurgeApp::new`); a first run's bar.
                app.model.records = crate::model::Records::new(
                    crate::clock::now,
                    purge_client::sample::sample_has_record,
                    false,
                );
                app.press_key(cx, KeyName::Char('1'), CTRL);
            },
            check: |app| {
                want(app.model.page == Page::Programs, "on Programs")?;
                want(
                    records_bar_shown(app),
                    format!("the one-time bar shows: {:?}", bar_texts(app)),
                )?;
                let button = app.ctl(Id("BarButton", 1)).ok_or("no BarButton_1")?;
                want(
                    button.label == "Record now" && !button.disabled,
                    format!("its button is {:?}", button.label),
                )?;
                has_id(app, Id("BarClose", 1))?;
                Ok(bar_texts(app).join(" | "))
            },
            settle: 900,
            early: false,
        },
        Step {
            name: "records-removed-rows",
            act: |app, _| {
                // "Needs attention" shows on the plain Apps list only: the force steps left a
                // search in the field.
                app.view.search.clear();
                app.model.programs.set_query("");
            },
            check: |app| {
                let group = app
                    .model
                    .programs
                    .view
                    .removed
                    .as_ref()
                    .ok_or("the removed group")?;
                let row = |name: &str| {
                    group
                        .rows
                        .iter()
                        .find(|r| r.name == name)
                        .ok_or(format!("no removed row {name}"))
                };
                let notion = row("Notion")?;
                want(
                    notion.button_visible && notion.button_text == "Review leftovers",
                    "Notion has a record: Review leftovers",
                )?;
                let slack = row("Slack")?;
                want(!slack.button_visible, "Slack has no record: no button")?;
                want(
                    slack.detail == purge_ui_model::programs::strings::removed::NO_RECORD,
                    format!("Slack's row says {:?}", slack.detail),
                )?;
                let checks = app.ctls.iter().filter(|c| c.id.0 == "RemovedCheck").count();
                want(checks == 1, format!("{checks} RemovedCheck buttons, not 1"))?;
                Ok(format!(
                    "Notion: {}; Slack: {}",
                    notion.detail, slack.detail
                ))
            },
            settle: 300,
            early: false,
        },
        // The card before any run: the probe's count, Record now, no switch for what is not built.
        Step {
            name: "records-card",
            act: |app, cx| {
                app.press_key(cx, KeyName::Char('4'), CTRL);
                records_into_view(app);
            },
            check: |app| {
                want(app.model.page == Page::Settings, "on Settings")?;
                has(app, "CardRecords")?;
                Ok("the records card".to_string())
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "records-card-before-a-run",
            act: |app, _| records_into_view(app),
            check: |app| {
                let (recorded, all) = sample_counts(app);
                let state = label_of(app, "RecordStateText");
                let want_state = text::state_line(recorded as u32, all as u32, None);
                want(
                    state == want_state,
                    format!("RecordStateText says {state:?}, not {want_state:?}"),
                )?;
                want(enabled(app, "RecordNowButton"), "Record now is offered")?;
                want(
                    label_of(app, "RecordNowButton") == "Record now",
                    "its label",
                )?;
                for absent in [
                    "RecordCancelButton",
                    "RecordProgressText",
                    "RecordAutoSwitch",
                ] {
                    want(
                        app.ctl(id(absent)).is_none(),
                        format!("{absent} is not there"),
                    )?;
                }
                want(
                    app.model.records.page.programs_bar().is_some(),
                    "a look at the card does not answer the bar",
                )?;
                Ok(state)
            },
            settle: 700,
            early: false,
        },
        // "Record now" on the bar: the bar is answered, the card shows the run. The forced
        // folder review holds the administrator part, so the question before it ends comes first.
        Step {
            name: "records-back-to-the-bar",
            act: |app, cx| {
                app.press_key(cx, KeyName::Char('1'), CTRL);
            },
            check: |app| {
                want(app.model.page == Page::Programs, "on Programs")?;
                want(records_bar_shown(app), "the one-time bar is still there")?;
                has_id(app, Id("BarButton", 1))?;
                Ok("the bar waits".to_string())
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "records-record-now-from-the-bar",
            act: |app, cx| {
                app.click(cx, Id("BarButton", 1));
            },
            check: |app| {
                want(app.model.page == Page::Settings, "the card's page shows")?;
                want(
                    app.model.records.page.programs_bar().is_none()
                        && app.model.prefs.records_bar_seen,
                    "the bar is answered, and saved so",
                )?;
                want(
                    app.model.records.page.phase() != RecordsPhase::Idle,
                    "the run started",
                )?;
                let asked = match &app.model.flow.takeover {
                    Some(t) => format!("{:?} asks {:?}", t.asking, t.holder),
                    None => "no question".to_string(),
                };
                Ok(asked)
            },
            settle: 900,
            early: false,
        },
        Step {
            name: "records-takeover-or-start",
            act: |app, cx| {
                if app.model.flow.takeover.is_some() {
                    app.click(cx, id("TakeoverEndButton"));
                } else if app.model.flow.elevation.showing().is_some() {
                    app.click(cx, id("DialogPrimaryButton"));
                }
            },
            check: |app| {
                want(app.model.flow.takeover.is_none(), "no question is open")?;
                want(
                    app.model.records.page.phase() == RecordsPhase::Recording,
                    format!("recording, is {:?}", app.model.records.page.phase()),
                )?;
                let holder = app.link.as_ref().and_then(|l| l.broker.holder());
                want(
                    holder == Some(crate::link::Owner::Records),
                    format!("the card holds the session, {holder:?} does"),
                )?;
                Ok("recording".to_string())
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "records-progress",
            act: |app, _| records_into_view(app),
            check: |app| {
                let (_, all) = sample_counts(app);
                let p = label_of(app, "RecordProgressText");
                want(
                    p.starts_with("Recording ") && p.contains(&format!(" of {all}: ")),
                    format!("RecordProgressText says {p:?}"),
                )?;
                want(enabled(app, "RecordCancelButton"), "Cancel is offered")?;
                want(
                    app.ctl(id("RecordNowButton")).is_none(),
                    "Record now gives way to Cancel",
                )?;
                has(app, "RecordProgressBar")?;
                Ok(p)
            },
            settle: 900,
            early: false,
        },
        Step {
            name: "records-cancel",
            act: |app, cx| {
                app.click(cx, id("RecordCancelButton"));
            },
            check: |app| {
                let r = &app.model.records.page;
                want(r.phase() == RecordsPhase::Idle, format!("{:?}", r.phase()))?;
                let bars = bar_texts(app);
                want(
                    bars.iter().any(|b| b.starts_with(text::STOPPED_TITLE)),
                    format!("the card says it stopped: {bars:?}"),
                )?;
                let (_, all) = sample_counts(app);
                let state = label_of(app, "RecordStateText");
                want(
                    state.contains(&format!(" of {all} programs recorded \u{b7} last on ")),
                    format!("the broker's count with its date: {state:?}"),
                )?;
                want(enabled(app, "RecordNowButton"), "Record now again")?;
                want(
                    app.link.as_ref().and_then(|l| l.broker.holder()).is_none(),
                    "the session was given back",
                )?;
                Ok(state)
            },
            settle: 1800,
            early: false,
        },
        // A whole run: the rest is recorded, the unnamed entry cannot be and is listed.
        Step {
            name: "records-whole-run",
            act: |app, cx| {
                records_into_view(app);
                app.click(cx, id("RecordNowButton"));
            },
            check: |app| {
                let r = &app.model.records.page;
                want(r.phase() == RecordsPhase::Idle, format!("{:?}", r.phase()))?;
                let (_, all) = sample_counts(app);
                let state = label_of(app, "RecordStateText");
                want(
                    state.starts_with(&format!("{} of {all} programs recorded", all - 1)),
                    format!("all but one recorded: {state:?}"),
                )?;
                let bars = bar_texts(app);
                want(
                    bars.iter().any(|b| {
                        b.starts_with("Recorded ")
                            && b.contains("1 could not be recorded; it is listed below.")
                    }),
                    format!("the card's bar: {bars:?}"),
                )?;
                let failed = app
                    .ctl(Id("RecordFailedText", 1))
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                want(
                    failed.starts_with("{E7F8") && failed.contains("It could not be read"),
                    format!("RecordFailedText_1 says {failed:?}"),
                )?;
                // The sample's run passes its shared walk's cap and warns, as the broker does
                // (M4-PREHARVEST-R2): the card lists the run's own warning.
                let note = app
                    .ctl(Id("RecordWarningText", 1))
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                want(
                    note.starts_with("harvest: the shared reference walk"),
                    format!("RecordWarningText_1 says {note:?}"),
                )?;
                Ok(format!("{state}; {failed}; {note}"))
            },
            settle: 9000,
            early: true,
        },
        Step {
            name: "records-bar-closes",
            act: |app, cx| {
                records_into_view(app);
                app.click(cx, id("RecordBarClose"));
            },
            check: |app| {
                want(app.model.records.page.notice().is_none(), "the bar closed")?;
                has_id(app, Id("RecordFailedText", 1))?;
                Ok("closed; the failed program stays listed".to_string())
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "records-bar-never-again",
            act: |app, cx| {
                app.press_key(cx, KeyName::Char('1'), CTRL);
            },
            check: |app| {
                want(app.model.page == Page::Programs, "on Programs")?;
                want(!records_bar_shown(app), "the one-time bar is gone")?;
                want(app.ctl(Id("BarButton", 1)).is_none(), "and its button")?;
                Ok(bar_texts(app).join(" | "))
            },
            settle: 700,
            early: false,
        },
        // A removed program with a record: its scan comes from the record, mode External, with
        // the bar that says so. The sample engine changes nothing, so the row's button is drawn
        // disabled; the walk asks the Programs model directly, as the button does.
        Step {
            name: "records-external-scan",
            act: |app, _| {
                let notion = purge_client::sample::sample_removed()[0].program_id.clone();
                let pr = &mut app.model.programs;
                let r = pr.page.check_removed(&notion);
                pr.take(r);
            },
            check: |app| {
                let l = &app.model.flow.leftovers;
                want(
                    l.phase() == LeftoversPhase::Review,
                    format!("the review is there, is {:?}", l.phase()),
                )?;
                want(
                    l.scan()
                        .is_some_and(|s| s.mode == purge_model::ScanMode::External),
                    "the scan is external",
                )?;
                let sub = l.subtitle();
                want(
                    sub.contains("External scan"),
                    format!("the mode line is {sub:?}"),
                )?;
                want(app.model.page == Page::Pipeline, "on the Uninstall page")?;
                want(
                    app.ctl(id("EmptyCard")).is_none(),
                    "external scan must not draw the idle card",
                )?;
                want(
                    app.ctl(id("StepperHost")).is_none(),
                    "external scan has no uninstall stepper",
                )?;
                want(
                    label_of(app, "LeftoversTitleText") == "Leftovers of Notion",
                    format!("header title is {:?}", label_of(app, "LeftoversTitleText")),
                )?;
                want(
                    label_of(app, "SubtitleText").contains("External scan"),
                    format!("header subtitle is {:?}", label_of(app, "SubtitleText")),
                )?;
                want(
                    label_of(app, "StatusLeft") == "Notion \u{b7} External scan",
                    format!("status strip is {:?}", label_of(app, "StatusLeft")),
                )?;
                for name in ["MoveButton", "VerdictText", "ScanBarImage"] {
                    has(app, name)?;
                }
                let bars = bar_texts(app);
                want(
                    bars.iter().any(|b| {
                        b.starts_with("Removed outside Purge.")
                            && b.contains("This list comes from")
                    }),
                    format!("the external bar: {bars:?}"),
                )?;
                Ok(format!("{}: {sub}", l.program_name()))
            },
            settle: 4500,
            early: true,
        },
    ]
}

// ---- M4-SETTINGS: the switches that work (docs/M4_PLAN.md F7) -------------------------------------

/// Scrolls the Settings page so the "Uninstalling" card is at the top, from where the last frame
/// drew its first row.
fn uninstalling_into_view(app: &mut PurgeApp) {
    let v = &mut app.view;
    if let Some(c) = app.ctls.iter().find(|c| c.id == id("ConfirmEach")) {
        let to = v.page_scroll.target() + (c.rect.y - v.page_area.y) - 24.0;
        v.page_scroll
            .jump_to(to.max(0.0), v.page_content, v.page_area.h);
    }
}

/// Chooses the drop-down `field`'s next entry by keyboard.
fn next_choice(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, field: Id) {
    app.focus.focus(field);
    app.press_key(cx, KeyName::Enter, NONE);
    app.press_key(cx, KeyName::Down, NONE);
    app.press_key(cx, KeyName::Enter, NONE);
}

/// "End it" when the question before another page's session is open.
fn end_the_other_session(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
    if app.model.flow.takeover.is_some() {
        app.click(cx, id("TakeoverEndButton"));
    } else if app.model.flow.elevation.showing().is_some() {
        app.click(cx, id("DialogPrimaryButton"));
    }
}

/// The "Find leftovers" button of the Uninstall page's bar, as the last frame drew it.
fn find_button(app: &PurgeApp) -> Option<Id> {
    app.ctls
        .iter()
        .find(|c| c.id.0 == "BarButton" && c.label == "Find leftovers")
        .map(|c| c.id)
}

fn settings_steps() -> Vec<Step> {
    use purge_rpc::methods::RestorePoint;
    use purge_ui_model::pipeline::AfterUninstall;
    vec![
        Step {
            name: "prefs-open",
            act: |app, cx| {
                app.press_key(cx, KeyName::Char('4'), CTRL);
                let v = &mut app.view;
                v.page_scroll.jump_to(0.0, v.page_content, v.page_area.h);
            },
            check: |app| {
                want(app.model.page == Page::Settings, "on Settings")?;
                has(app, "ConfirmEach")?;
                Ok("Settings from the top".to_string())
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "prefs-rows",
            act: |app, _| uninstalling_into_view(app),
            check: |app| {
                for name in [
                    "PrefQuietSwitch",
                    "PrefRestorePoint",
                    "PrefAfterUninstall",
                    "PrefWeakSwitch",
                ] {
                    has(app, name)?;
                }
                let mut tree = a11y::Tree::new(a11y::id("PurgeWindow"));
                tree.begin();
                let focus = app.build_tree(&mut tree, "Purge", 1.0);
                let tree = tree.end(focus);
                for (name, detail) in [
                    (
                        "ConfirmEach",
                        "Nothing reaches the uninstaller without the confirmation.",
                    ),
                    (
                        "PrefRestorePoint",
                        "Where the confirmation's restore-point choice starts. A forced removal and a program removed outside Purge have no choice of their own: \"Always\" applies to them, \"Off\" does not.",
                    ),
                    (
                        "PrefWeakSwitch",
                        "Whether a leftover list starts with the weak matches shown. They are never ticked for you.",
                    ),
                ] {
                    let node = tree
                        .nodes
                        .iter()
                        .find(|(i, _)| *i == a11y::id(name))
                        .map(|(_, node)| node)
                        .ok_or_else(|| format!("missing UIA node {name}"))?;
                    want(
                        node.description() == Some(detail),
                        format!("{name} description: {:?}", node.description()),
                    )?;
                    if name == "ConfirmEach" {
                        want(
                            node.value().is_some_and(|s| s.contains("Always required")),
                            "locked value is announced",
                        )?;
                        want(
                            !node.supports_action(accesskit::Action::Click),
                            "locked value cannot toggle",
                        )?;
                        want(
                            !app.ctl(id(name)).unwrap().focusable,
                            "locked value is skipped by Tab",
                        )?;
                    }
                }
                // While the broker does not serve other profiles the row is absent.
                want(
                    app.ctl(id("PrefOtherProfilesSwitch")).is_some()
                        == crate::prefs::OTHER_PROFILES_SERVED,
                    "PrefOtherProfilesSwitch shows only once it is served",
                )?;
                let p = app.model.prefs;
                want(
                    p.prefer_quiet
                        && p.restore_point == RestorePoint::HighRisk
                        && p.after_uninstall == AfterUninstall::Scan
                        && !p.show_weak,
                    "the walk starts from the defaults",
                )?;
                Ok("the rows, at their defaults".to_string())
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "prefs-confirm-skipped-by-tab",
            act: |app, cx| {
                let before = app.view.page_scroll.target();
                let seen = tab_round(app, cx, false);
                let v = &mut app.view;
                v.page_scroll.jump_to(before, v.page_content, v.page_area.h);
                app.note = format!(
                    "{}|{}",
                    seen.contains(&id("ConfirmEach")),
                    seen.contains(&id("PrefQuietSwitch"))
                );
            },
            check: |app| {
                want(app.note == "false|true", format!("Tab cycle: {}", app.note))?;
                Ok("Tab skips the required confirmation value".into())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "prefs-quiet-off",
            act: |app, cx| {
                app.click(cx, id("PrefQuietSwitch"));
            },
            check: |app| {
                want(!app.model.prefs.prefer_quiet, "quiet starts off now")?;
                Ok("PrefQuietSwitch off".to_string())
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "prefs-restore-always",
            act: |app, cx| next_choice(app, cx, id("PrefRestorePoint")),
            check: |app| {
                let rp = app.model.prefs.restore_point;
                want(rp == RestorePoint::Always, format!("{rp:?}"))?;
                Ok("PrefRestorePoint: Always".to_string())
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "prefs-after-ask",
            act: |app, cx| next_choice(app, cx, id("PrefAfterUninstall")),
            check: |app| {
                let after = app.model.prefs.after_uninstall;
                want(after == AfterUninstall::Ask, format!("{after:?}"))?;
                Ok("PrefAfterUninstall: Ask".to_string())
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "prefs-weak-on",
            act: |app, cx| {
                app.click(cx, id("PrefWeakSwitch"));
            },
            check: |app| {
                want(app.model.prefs.show_weak, "weak matches start shown")?;
                Ok("PrefWeakSwitch on".to_string())
            },
            settle: 600,
            early: false,
        },
        // An uninstall under these settings: the first listed program with a quiet command.
        Step {
            name: "prefs-pick-a-program",
            act: |app, cx| {
                app.press_key(cx, KeyName::Char('1'), CTRL);
                app.focus_filter();
                app.press_key(cx, KeyName::Escape, NONE);
                app.click(cx, id("TabApps"));
                refocus(app, cx);
            },
            check: |app| {
                want(app.model.page == Page::Programs, "on Programs")?;
                want(!app.model.programs.rows.is_empty(), "programs are listed")?;
                Ok(format!("{} rows", app.model.programs.rows.len()))
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "prefs-uninstall",
            act: |app, cx| {
                let pr = &app.model.programs;
                let row = pr
                    .rows
                    .iter()
                    .position(|&n| pr.all[n].quiet && !pr.all[n].removed)
                    .unwrap_or(0);
                click_row(app, cx, row);
                app.click(cx, id("DUninstallButton"));
            },
            check: |app| {
                want(
                    app.model.flow.confirm.is_some() || app.model.flow.takeover.is_some(),
                    format!("asked: {:?}", bar_texts(app)),
                )?;
                Ok("started".to_string())
            },
            settle: 2500,
            early: false,
        },
        Step {
            name: "prefs-confirm-starts-from-them",
            act: end_the_other_session,
            check: |app| {
                let c = app.model.flow.confirm.as_ref().ok_or("no confirmation")?;
                want(c.dialog.quiet_enabled, "the program has a quiet command")?;
                want(!c.quiet_on, "the quiet switch starts off")?;
                want(
                    c.restore_point == RestorePoint::Always,
                    format!("the restore point starts at {:?}", c.restore_point),
                )?;
                Ok(c.dialog.title.clone())
            },
            settle: 2500,
            early: false,
        },
        Step {
            name: "prefs-ask-waits",
            act: |app, cx| {
                app.click(cx, id("ConfirmUninstallButton"));
            },
            check: |app| {
                let page = &app.model.flow.page;
                want(
                    page.controller().is_asking() && !page.is_busy(),
                    format!("waiting for Find leftovers: {:?}", bar_texts(app)),
                )?;
                want(page.controller().completed_outcome().is_none(), "no scan")?;
                want(find_button(app).is_some(), "the bar offers Find leftovers")?;
                Ok(bar_texts(app).join(" | "))
            },
            settle: 5000,
            early: false,
        },
        Step {
            name: "prefs-find-leftovers",
            act: |app, cx| {
                if let Some(b) = find_button(app) {
                    app.click(cx, b);
                }
            },
            check: |app| {
                let l = &app.model.flow.leftovers;
                want(
                    l.phase() == LeftoversPhase::Review,
                    format!("the review is there, is {:?}", l.phase()),
                )?;
                want(l.show_weak(), "the weak matches start shown")?;
                want(
                    l.restore_point() == RestorePoint::Always,
                    "the cleanup asks for a restore point",
                )?;
                Ok(l.program_name().to_string())
            },
            settle: 4500,
            early: true,
        },
        Step {
            name: "prefs-weak-changed-on-the-page",
            act: |app, _| app.model.flow.leftovers.toggle_weak(),
            check: |app| {
                want(!app.model.flow.leftovers.show_weak(), "hidden again")?;
                want(app.model.prefs.show_weak, "the setting is as it was")?;
                Ok("the page's own button wins for this scan".to_string())
            },
            settle: 400,
            early: false,
        },
        // The About card's baseline line.
        Step {
            name: "prefs-about-baseline",
            act: |app, cx| {
                app.press_key(cx, KeyName::Char('4'), CTRL);
                let v = &mut app.view;
                v.page_scroll
                    .jump_to(v.page_content, v.page_content, v.page_area.h);
            },
            check: |app| {
                let line = label_of(app, "AboutBaselineText");
                want(
                    line == "Windows baseline: one made for exactly this Windows",
                    format!("AboutBaselineText says {line:?}"),
                )?;
                Ok(line)
            },
            settle: 900,
            early: false,
        },
        // "Empty quarantine…": the sample broker lists, and refuses the purge.
        Step {
            name: "prefs-empty-quarantine",
            act: |app, _| {
                // The quarantine's storage is History's (docs/DESIGN_1_0.md).
                app.go(Page::Quarantine);
            },
            check: |app| {
                want(app.model.page == Page::Quarantine, "on Quarantine")?;
                want(
                    enabled(app, "EmptyQuarantineButton"),
                    "something is held: Empty quarantine is offered",
                )?;
                Ok(label_of(app, "EmptyQuarantineButton"))
            },
            settle: 900,
            early: false,
        },
        Step {
            name: "prefs-empty-quarantine-asks",
            act: |app, cx| {
                app.click(cx, id("EmptyQuarantineButton"));
            },
            check: |app| {
                want(
                    app.model.quarantine.page.busy() || app.model.flow.takeover.is_some(),
                    "it asks for the administrator part",
                )?;
                Ok("asked".to_string())
            },
            settle: 2500,
            early: false,
        },
        Step {
            name: "prefs-empty-quarantine-refused",
            act: end_the_other_session,
            check: |app| {
                let q = &app.model.quarantine.page;
                let error = q.action_error().unwrap_or_default();
                want(
                    error.contains("Sample data"),
                    format!(
                        "the error says {error:?}; busy {}, waiting {:?}, info {:?}, asks {:?}, explains {:?}",
                        q.busy(),
                        q.waiting(),
                        q.action_info(),
                        app.model.flow.takeover,
                        app.model.flow.elevation.showing(),
                    ),
                )?;
                want(q.batches().len() == 6, "nothing was deleted")?;
                Ok(error.to_string())
            },
            settle: 1500,
            early: false,
        },
    ]
}

// ---- M5-UI: watching the uninstaller ----------------------------------------------------------

/// To Programs, in a step of its own: the list's rows are where the next frame draws them.
fn to_programs(name: &'static str) -> Step {
    Step {
        name,
        act: |app, cx| app.press_key(cx, KeyName::Char('1'), CTRL),
        check: |app| {
            want(app.model.page == Page::Programs, "on Programs")?;
            Ok("Programs".to_string())
        },
        settle: 700,
        early: false,
    }
}

/// On Programs: every tick is taken back, on other tabs too (as `click_row` empties the
/// selection), the search is set to `query` and Down selects its first row.
fn select_found(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, query: &str) {
    app.click(cx, id("TabApps"));
    let pr = &mut app.model.programs;
    let ticked: Vec<_> = pr.page.ticked().iter().cloned().collect();
    let _ = pr.page.on_selection_changed(&[], &ticked);
    pr.sel_mut().clear();
    retype_search(app, cx, query);
    app.press_key(cx, KeyName::Down, NONE);
}

/// `name` alone is selected and ticked, so Uninstall takes it alone.
fn selected_alone(app: &PurgeApp, name: &str) -> Result<String, String> {
    let pr = &app.model.programs;
    let shown = label_of(app, "DName");
    want(
        shown.starts_with(name) && pr.sel().len() == 1 && pr.page.ticked().len() == 1,
        format!(
            "the pane shows {shown:?}, {} selected, {} ticked",
            pr.sel().len(),
            pr.page.ticked().len()
        ),
    )?;
    Ok(shown)
}

/// The confirmation, or the question before another page's session, is open.
fn uninstall_asked(app: &PurgeApp) -> Result<String, String> {
    want(
        app.model.flow.confirm.is_some() || app.model.flow.takeover.is_some(),
        format!("asked: {:?}", bar_texts(app)),
    )?;
    Ok("asked".to_string())
}

/// The confirmation is open for `name`.
fn confirming(app: &PurgeApp, name: &str) -> Result<String, String> {
    let c = app.model.flow.confirm.as_ref().ok_or("no confirmation")?;
    want(
        c.dialog.title.contains(name),
        format!("the confirmation is {:?}", c.dialog.title),
    )?;
    Ok(c.dialog.title.clone())
}

/// The run is over and waits for "Find leftovers" (the settings walk left "Ask" on), with this
/// watch line.
fn watched_as(app: &PurgeApp, line: &str) -> Result<String, String> {
    let page = &app.model.flow.page;
    want(
        page.controller().is_asking() && !page.is_busy(),
        format!("waiting for Find leftovers: {:?}", bar_texts(app)),
    )?;
    let said = label_of(app, "TraceStatusText");
    want(said == line, format!("TraceStatusText says {said:?}"))?;
    Ok(said)
}

/// The Leftovers review is on screen.
fn reviewing(app: &PurgeApp) -> Result<(), String> {
    let l = &app.model.flow.leftovers;
    want(
        l.phase() == LeftoversPhase::Review,
        format!("the review is there, is {:?}", l.phase()),
    )
}

/// The leftover the watch found whose name ends with `end`.
fn traced_item(app: &PurgeApp, end: &str) -> Option<purge_rpc::methods::CandidateRef> {
    app.model
        .flow
        .leftovers
        .items()
        .iter()
        .find(|i| i.display_name.ends_with(end))
        .map(|i| i.candidate_id)
}

/// The watch's bar on the Leftovers page, when it shows.
fn incomplete_bar_shown(app: &PurgeApp) -> bool {
    use purge_ui_model::pipeline::watch::{INCOMPLETE_MESSAGE, INCOMPLETE_TITLE};
    bar_texts(app)
        .iter()
        .any(|t| t.contains(INCOMPLETE_TITLE) && t.contains(INCOMPLETE_MESSAGE))
}

/// The control whose label is `label`, as the last frame declared it (a bar's button).
fn labelled(app: &PurgeApp, host: &'static str, label: &str) -> Option<Id> {
    app.ctls
        .iter()
        .find(|c| c.id.0 == host && c.label == label)
        .map(|c| c.id)
}

/// The Programs page shows the level bar saying `message`, with "Restart normally" or not, and
/// "Dismiss".
fn level_bar_shown(app: &PurgeApp, message: &str, restart: bool) -> Result<String, String> {
    want(app.model.page == Page::Programs, "on Programs")?;
    let texts = bar_texts(app);
    want(
        texts.iter().any(|t| t == message),
        format!("the level bar says {message:?}: {texts:?}"),
    )?;
    match app.ctl(id("LevelRestartButton")) {
        Some(b) if restart => want(
            b.label == "Restart normally" && !b.disabled,
            format!("its button is {:?}", b.label),
        )?,
        Some(_) => return Err("Restart normally where a restart does not help".into()),
        None if restart => return Err("no LevelRestartButton".into()),
        None => {}
    }
    let dismiss = app
        .ctl(id("LevelDismissButton"))
        .ok_or("no LevelDismissButton")?;
    want(
        dismiss.label == "Dismiss",
        format!("Dismiss is {:?}", dismiss.label),
    )?;
    Ok(texts.join(" | "))
}

/// UI-LEVEL: the bar of a Purge above the desktop's level, at the start (as `main` leaves it
/// when its relaunch was not taken) and when the engine refuses a run by its level rule, with
/// "Restart normally" (the walk starts nothing: `fake_relaunch`) and "Dismiss".
fn level_steps() -> Vec<Step> {
    use purge_rpc::error::LevelRefusal;
    use purge_ui_model::level::{LevelBar, text};
    vec![
        Step {
            name: "level-startup-bar",
            act: |app, cx| {
                app.model.level = Some(LevelBar::Elevated);
                app.press_key(cx, KeyName::Char('1'), CTRL);
            },
            check: |app| level_bar_shown(app, text::ELEVATED, true),
            settle: 900,
            early: false,
        },
        Step {
            name: "level-restart-not-taken",
            act: |app, cx| {
                app.fake_relaunch = Err("FindWindowSW failed (0x80004005)".into());
                app.click(cx, id("LevelRestartButton"));
            },
            check: |app| {
                want(
                    app.relaunch_asked == 1,
                    format!("asked {} times", app.relaunch_asked),
                )?;
                want(
                    app.model.level == Some(LevelBar::RestartFailed),
                    format!("{:?}", app.model.level),
                )?;
                level_bar_shown(app, text::RESTART_FAILED, true)
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "level-restart-taken",
            act: |app, cx| {
                app.fake_relaunch = Ok(());
                app.note.clear();
                app.click(cx, id("LevelRestartButton"));
            },
            check: |app| {
                want(
                    app.relaunch_asked == 2 && app.note == "restarted",
                    format!("asked {} times, {:?}", app.relaunch_asked, app.note),
                )?;
                Ok("the shell took it (the walk closes nothing)".to_string())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "level-dismiss",
            act: |app, cx| {
                app.click(cx, id("LevelDismissButton"));
            },
            check: |app| {
                want(app.model.level.is_none(), "the bar is closed")?;
                want(
                    app.ctl(id("LevelRestartButton")).is_none()
                        && app.ctl(id("LevelDismissButton")).is_none(),
                    "its buttons are gone",
                )?;
                Ok(bar_texts(app).join(" | "))
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "level-other-user",
            act: |app, _| app.model.level = Some(LevelBar::OtherUser),
            check: |app| level_bar_shown(app, text::OTHER_USER, false),
            settle: 700,
            early: false,
        },
        Step {
            name: "level-other-user-dismiss",
            act: |app, cx| {
                app.click(cx, id("LevelDismissButton"));
            },
            check: |app| {
                want(app.model.level.is_none(), "the bar is closed")?;
                Ok("dismissed".to_string())
            },
            settle: 600,
            early: false,
        },
        // The engine's level rule refuses the medium-route sample: the Uninstall page's bar.
        Step {
            name: "level-refusal-select",
            act: |app, cx| {
                purge_client::sample::set_sample_level_refusal(Some(LevelRefusal::AboveShell));
                select_found(app, cx, "obsidian");
            },
            check: |app| selected_alone(app, "Obsidian"),
            settle: 700,
            early: false,
        },
        Step {
            name: "level-refusal-uninstall",
            act: |app, cx| {
                app.click(cx, id("DUninstallButton"));
            },
            check: uninstall_asked,
            settle: 2500,
            early: false,
        },
        Step {
            name: "level-refusal-confirm",
            act: end_the_other_session,
            check: |app| confirming(app, "Obsidian"),
            settle: 2500,
            early: false,
        },
        Step {
            name: "level-refusal-bar",
            act: |app, cx| {
                app.click(cx, id("ConfirmUninstallButton"));
            },
            check: |app| {
                let texts = bar_texts(app);
                let said = format!("{} {}", text::NOT_RUN_TITLE, text::ELEVATED);
                want(texts.contains(&said), format!("the level bar: {texts:?}"))?;
                want(
                    !texts
                        .iter()
                        .any(|t| t.contains("S-1-") || t.contains("runtime")),
                    format!("never the engine's words: {texts:?}"),
                )?;
                let restart =
                    labelled(app, "BarButton", "Restart normally").ok_or("no Restart normally")?;
                want(
                    app.ctl(restart).is_some_and(|c| !c.disabled),
                    "Restart normally can be pressed",
                )?;
                want(
                    labelled(app, "BarButton", "Start over").is_none(),
                    "no Start over, which would meet the same refusal",
                )?;
                Ok(said)
            },
            settle: 6000,
            early: true,
        },
        Step {
            name: "level-refusal-restart",
            act: |app, cx| {
                app.fake_relaunch = Ok(());
                app.note.clear();
                if let Some(b) = labelled(app, "BarButton", "Restart normally") {
                    app.click(cx, b);
                }
            },
            check: |app| {
                want(
                    app.relaunch_asked == 3 && app.note == "restarted",
                    format!("asked {} times, {:?}", app.relaunch_asked, app.note),
                )?;
                Ok("Restart normally from the Uninstall page".to_string())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "level-refusal-off",
            act: |app, cx| {
                purge_client::sample::set_sample_level_refusal(None);
                app.press_key(cx, KeyName::Char('1'), CTRL);
                // The list as the steps after expect it: nothing ticked, no selection and no
                // cursor, so Down from the search field picks the first row it finds.
                let pr = &mut app.model.programs;
                let ticked: Vec<_> = pr.page.ticked().iter().cloned().collect();
                let _ = pr.page.on_selection_changed(&[], &ticked);
                pr.sel_mut().reset();
            },
            check: |app| {
                want(app.model.page == Page::Programs, "on Programs")?;
                Ok("the sample runs again".to_string())
            },
            settle: 700,
            early: false,
        },
    ]
}

fn watch_steps() -> Vec<Step> {
    use purge_ui_model::pipeline::WatchStatus;
    use purge_ui_model::pipeline::watch::WATCHING;
    vec![
        // Watching starts on (DECISIONS 2026-12-03, the M5 VM rerun): the sample uninstalls are watched as is.
        Step {
            name: "watch-settings",
            act: |app, cx| {
                app.press_key(cx, KeyName::Char('4'), CTRL);
                let v = &mut app.view;
                v.page_scroll.jump_to(0.0, v.page_content, v.page_area.h);
            },
            check: |app| {
                want(app.model.page == Page::Settings, "on Settings")?;
                Ok("Settings".to_string())
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "watch-switch-default-on",
            act: |app, _| uninstalling_into_view(app),
            check: |app| {
                want(app.model.prefs.watch, "watching starts on")?;
                let c = app.ctl(id("PrefWatchSwitch")).ok_or("no switch")?;
                want(c.role == Role::Switch(true), format!("{:?}", c.role))?;
                Ok("PrefWatchSwitch on by default".to_string())
            },
            settle: 700,
            early: false,
        },
        // The updater (`update`): its settings, then the bar with a made-up version.
        Step {
            name: "update-settings",
            act: |app, cx| {
                app.click(cx, crate::screens::section_id(3));
            },
            check: |app| {
                let c = app.ctl(id("PrefUpdateSwitch")).ok_or("no switch")?;
                want(c.role == Role::Switch(true), format!("{:?}", c.role))?;
                has(app, "CheckUpdates")?;
                Ok("looking for updates at start is on".to_string())
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "update-check",
            act: |app, cx| {
                app.click(cx, id("CheckUpdates"));
                app.click(cx, id("PrefUpdateSwitch"));
            },
            check: |app| {
                want(app.note == "looked for updates", "Check now was pressed")?;
                want(!app.model.prefs.update_check, "the switch turned off")?;
                Ok("Check now and the switch answer".to_string())
            },
            settle: 400,
            early: false,
        },
        to_programs("update-programs"),
        Step {
            name: "update-bar",
            act: |app, cx| {
                app.model.update.updates.preview("available");
                app.view.page_dirty = true;
                cx.request_redraw_all();
            },
            check: |app| {
                has(app, "UpdateButton")?;
                has(app, "UpdateClose")?;
                Ok("the bar offers the version".to_string())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "update-bar-not-installed",
            act: |app, cx| {
                app.click(cx, id("UpdateButton"));
            },
            check: |app| {
                want(
                    app.view
                        .toast
                        .as_ref()
                        .is_some_and(|t| t.text == mdshared_app::updater::NOT_INSTALLED),
                    "a copy that is not installed says so",
                )?;
                has(app, "UpdateButton")?;
                Ok("nothing was downloaded".to_string())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "update-bar-installing",
            act: |app, cx| {
                app.model.update.updates.preview("installing");
                app.view.page_dirty = true;
                cx.request_redraw_all();
            },
            check: |app| {
                want(app.ctl(id("UpdateButton")).is_none(), "no second Update")?;
                Ok("the bar says the update runs".to_string())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "update-bar-again",
            act: |app, cx| {
                app.model.update.updates.preview("available");
                app.view.page_dirty = true;
                cx.request_redraw_all();
            },
            check: |app| {
                has(app, "UpdateClose")?;
                Ok("the version is offered again".to_string())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "update-bar-closed",
            act: |app, cx| {
                app.click(cx, id("UpdateClose"));
            },
            check: |app| {
                want(app.ctl(id("UpdateButton")).is_none(), "the bar is gone")?;
                Ok("the bar is closed".to_string())
            },
            settle: 400,
            early: false,
        },
        // The medium route's sample: `uninstall.watch` before `uninstall.run_user`, watched in full.
        to_programs("watch-medium-programs"),
        Step {
            name: "watch-medium-select",
            act: |app, cx| select_found(app, cx, "obsidian"),
            check: |app| selected_alone(app, "Obsidian"),
            settle: 700,
            early: false,
        },
        Step {
            name: "watch-medium-uninstall",
            act: |app, cx| {
                app.click(cx, id("DUninstallButton"));
            },
            check: uninstall_asked,
            settle: 2500,
            early: false,
        },
        Step {
            name: "watch-medium-confirm",
            act: end_the_other_session,
            check: |app| {
                let said = confirming(app, "Obsidian")?;
                let c = app.model.flow.confirm.as_ref().ok_or("no confirmation")?;
                want(
                    c.dialog.steps.iter().any(|s| s.contains("at your level")),
                    format!("the medium route: {:?}", c.dialog.steps),
                )?;
                Ok(said)
            },
            settle: 2500,
            early: false,
        },
        Step {
            name: "watch-medium-watched",
            act: |app, cx| {
                app.click(cx, id("ConfirmUninstallButton"));
            },
            check: |app| {
                let said = watched_as(app, "Watched: 46 changes by 2 processes")?;
                want(
                    matches!(
                        app.model.flow.page.controller().watch(),
                        WatchStatus::Reported(_)
                    ),
                    "the broker's own summary",
                )?;
                Ok(said)
            },
            settle: 6000,
            early: true,
        },
        Step {
            name: "watch-count-hint",
            act: |app, cx| {
                if let Some(status) = app.ctl(id("TraceStatusText")) {
                    app.event(
                        cx,
                        Event::PointerMove {
                            x: status.rect.x + 10.0,
                            y: status.rect.cy(),
                        },
                    );
                }
            },
            check: |app| {
                let tip = app
                    .ctl(id("TraceStatusTip"))
                    .ok_or("the watch count has no tooltip")?;
                want(
                    tip.label == purge_ui_model::pipeline::watch::COUNT_HINT,
                    &tip.label,
                )?;
                Ok(tip.label.clone())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "watch-medium-review",
            act: |app, cx| {
                if let Some(b) = find_button(app) {
                    app.click(cx, b);
                }
            },
            check: |app| {
                reviewing(app)?;
                let l = &app.model.flow.leftovers;
                let traced: Vec<_> = l
                    .items()
                    .iter()
                    .filter(|i| {
                        i.display_name.ends_with(r"\Un_A.exe")
                            || i.display_name.ends_with("-updater")
                    })
                    .collect();
                want(
                    traced.len() == 2,
                    format!("{} watched leftovers", traced.len()),
                )?;
                want(
                    traced.iter().all(|i| !i.checked),
                    "what the watch found starts unticked",
                )?;
                want(
                    traced.iter().all(|i| i.never_preselected()),
                    "the broker mark keeps trace-only rows out of group selection",
                )?;
                want(!incomplete_bar_shown(app), "no bar after a whole watch")?;
                Ok(format!("{} leftovers, 2 from the watch", l.items().len()))
            },
            settle: 4500,
            early: true,
        },
        Step {
            name: "watch-medium-evidence",
            act: |app, _| {
                if let Some(c) = traced_item(app, r"\Un_A.exe") {
                    let calls = app.model.flow.leftovers.select(c);
                    app.model.flow.ltake(calls);
                }
            },
            check: |app| {
                let evidence = label_of(app, "DEvidence");
                want(
                    evidence.contains(purge_model::TRACED_LINE),
                    format!("DEvidence says {evidence:?}"),
                )?;
                let found = label_of(app, "DFoundBy");
                want(
                    found.contains("Watching the uninstaller"),
                    format!("DFoundBy says {found:?}"),
                )?;
                Ok(evidence)
            },
            settle: 2000,
            early: true,
        },
        // A machine-wide NSIS sample whose watch had gaps: the watch line while it runs, the
        // losses after, and the Leftovers page's bar.
        to_programs("watch-gaps-programs"),
        Step {
            name: "watch-gaps-select",
            act: |app, cx| select_found(app, cx, "vlc"),
            check: |app| selected_alone(app, "VLC media player"),
            settle: 700,
            early: false,
        },
        Step {
            name: "watch-gaps-uninstall",
            act: |app, cx| {
                app.click(cx, id("DUninstallButton"));
            },
            check: uninstall_asked,
            settle: 2500,
            early: false,
        },
        Step {
            name: "watch-gaps-confirm",
            act: end_the_other_session,
            check: |app| confirming(app, "VLC"),
            settle: 2500,
            early: false,
        },
        Step {
            name: "watch-gaps-watching",
            act: |app, cx| {
                app.click(cx, id("ConfirmUninstallButton"));
            },
            check: |app| {
                want(app.model.flow.page.is_busy(), "running")?;
                let said = label_of(app, "TraceStatusText");
                want(said == WATCHING, format!("TraceStatusText says {said:?}"))?;
                Ok(said)
            },
            settle: 1500,
            early: false,
        },
        Step {
            name: "watch-gaps-reported",
            act: nothing,
            check: |app| watched_as(app, "Watched with gaps: Windows dropped 37 events"),
            settle: 6000,
            early: true,
        },
        Step {
            name: "watch-gaps-review",
            act: |app, cx| {
                if let Some(b) = find_button(app) {
                    app.click(cx, b);
                }
            },
            check: |app| {
                reviewing(app)?;
                want(
                    incomplete_bar_shown(app),
                    format!("the watch's bar: {:?}", bar_texts(app)),
                )?;
                Ok(bar_texts(app).join(" | "))
            },
            settle: 4500,
            early: true,
        },
        // The switch off: nothing is watched and the line says why.
        Step {
            name: "watch-settings-again",
            act: |app, cx| {
                app.press_key(cx, KeyName::Char('4'), CTRL);
                let v = &mut app.view;
                v.page_scroll.jump_to(0.0, v.page_content, v.page_area.h);
            },
            check: |app| {
                want(app.model.page == Page::Settings, "on Settings")?;
                Ok("Settings".to_string())
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "watch-switch-in-view",
            act: |app, _| uninstalling_into_view(app),
            check: |app| has(app, "PrefWatchSwitch").map(|()| "in view".to_string()),
            settle: 700,
            early: false,
        },
        Step {
            name: "watch-switch-off",
            act: |app, cx| {
                app.click(cx, id("PrefWatchSwitch"));
            },
            check: |app| {
                want(!app.model.prefs.watch, "watching is off now")?;
                Ok("PrefWatchSwitch off".to_string())
            },
            settle: 600,
            early: false,
        },
        to_programs("watch-off-programs"),
        Step {
            name: "watch-off-select",
            act: |app, cx| select_found(app, cx, "notepad++"),
            check: |app| selected_alone(app, "Notepad++"),
            settle: 700,
            early: false,
        },
        Step {
            name: "watch-off-uninstall",
            act: |app, cx| {
                app.click(cx, id("DUninstallButton"));
            },
            check: uninstall_asked,
            settle: 2500,
            early: false,
        },
        Step {
            name: "watch-off-confirm",
            act: end_the_other_session,
            check: |app| confirming(app, "Notepad++"),
            settle: 2500,
            early: false,
        },
        Step {
            name: "watch-off-not-watched",
            act: |app, cx| {
                app.click(cx, id("ConfirmUninstallButton"));
            },
            check: |app| watched_as(app, "Not watched: watching is off in Settings"),
            settle: 7000,
            early: true,
        },
        Step {
            name: "watch-off-review",
            act: |app, cx| {
                if let Some(b) = find_button(app) {
                    app.click(cx, b);
                }
            },
            check: |app| {
                reviewing(app)?;
                want(
                    traced_item(app, r"\Un_A.exe").is_none(),
                    "nothing from a watch",
                )?;
                want(!incomplete_bar_shown(app), "no bar for a watch turned off")?;
                Ok(format!(
                    "{} leftovers",
                    app.model.flow.leftovers.items().len()
                ))
            },
            settle: 4500,
            early: true,
        },
        // History: the watch line of a cleanup, once its items are read.
        Step {
            name: "watch-history",
            act: |app, cx| {
                app.click(cx, id("NavHistory"));
            },
            check: |app| {
                want(app.model.page == Page::History, "on History")?;
                Ok("History".to_string())
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "watch-history-newest",
            act: |app, cx| {
                if let Some(at) = session_point(app, "Zoom Workplace")
                    && let Some((x, y)) = point_middle(app, at)
                {
                    app.click_at(cx, x, y);
                }
            },
            check: |app| {
                let h = &app.model.history.page;
                let name = h.selected().map(|s| s.name.clone()).unwrap_or_default();
                want(name == "Zoom Workplace", format!("{name:?} selected"))?;
                want(
                    h.items().is_none(),
                    "the watch check starts with unread items",
                )?;
                Ok(name)
            },
            settle: 700,
            early: false,
        },
        scroll_step("watch-history-pane-into-view", history_end),
        Step {
            name: "watch-history-show-items",
            act: |app, cx| {
                app.click(cx, id("ShowItems"));
            },
            check: |app| {
                let asked = app.model.flow.takeover.is_some();
                want(
                    asked || app.model.history.page.items().is_some(),
                    "the items are read, or the Leftovers session is to end first",
                )?;
                Ok(if asked {
                    "asked to end the session"
                } else {
                    "read"
                }
                .to_string())
            },
            settle: 900,
            early: false,
        },
        Step {
            name: "watch-history-items",
            act: |app, cx| {
                // "End it": History's read goes on by itself.
                end_the_other_session(app, cx);
            },
            check: |app| {
                let h = &app.model.history.page;
                want(
                    h.items().is_some(),
                    format!("the items are read; page {:?}", app.model.page),
                )?;
                let said = label_of(app, "HTraceText");
                want(
                    said == "Watched: 214 changes by 3 processes",
                    format!("HTraceText says {said:?}"),
                )?;
                Ok(said)
            },
            settle: 900,
            early: false,
        },
        Step {
            name: "watch-settings-last",
            act: |app, cx| {
                app.click(cx, id("NavSettings"));
                let v = &mut app.view;
                v.page_scroll.jump_to(0.0, v.page_content, v.page_area.h);
            },
            check: |app| {
                want(app.model.page == Page::Settings, "on Settings")?;
                Ok("Settings".into())
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "watch-switch-restored",
            act: |app, _| uninstalling_into_view(app),
            check: |app| {
                let c = app.ctl(id("PrefWatchSwitch")).ok_or("no switch")?;
                want(c.role == Role::Switch(false), "the switch is still off")?;
                Ok("PrefWatchSwitch off".into())
            },
            settle: 700,
            early: false,
        },
    ]
}

fn assist_steps() -> Vec<Step> {
    use purge_ui_model::assist::{AssistMode, Card, FailReason, PaneState, WarningState};

    const QUESTION: &str = "why keep these?";
    const PROGRAM_QUESTION: &str = "what would i keep?\nwhich files?";
    const ALT: mdshared_ui::keys::Mods = mdshared_ui::keys::Mods { alt: true, ..NONE };

    fn assist_click<const N: usize>(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
        const CONTROLS: [&str; 9] = [
            "SettingsSection",
            "AssistServiceBox",
            "AssistantToggle",
            "AssistReviewButton",
            "DialogPrimaryButton",
            "AssistLookButton",
            "DialogCloseButton",
            "AssistOutboxLink",
            "AssistModeOff",
        ];
        // The first is the Settings index's "Assistant & privacy" (`screens::SECTIONS`).
        let control = if N == 0 {
            crate::screens::section_id(crate::screens::ASSISTANT_SECTION)
        } else {
            id(CONTROLS[N])
        };
        app.click(cx, control);
    }

    fn preview(app: &PurgeApp) -> Result<String, String> {
        let a = &app.model.assist;
        let Some(crate::link::assist::Dialog::Preview {
            body, destination, ..
        }) = &a.dialog
        else {
            return Err(format!("No preview; {}", a.pane.state_text(&a.settings)));
        };
        if app.view.assist.show_exact {
            let shown = app
                .ctl(id("AssistPreviewText"))
                .ok_or("No exact text control")?;
            want(
                shown.label.as_bytes() == body.as_bytes(),
                "preview exposes exact UTF-8 bytes",
            )?;
        }
        want(
            body.contains("purge.agent-view/1") && !body.contains("c-5a5a"),
            "only the redacted view",
        )?;
        want(
            label_of(app, "AssistDestination").contains(&destination.address),
            "whole service address is shown",
        )?;
        has(app, "AssistPreviewTask")?;
        has(app, "AssistIncluded")?;
        has(app, "AssistPreviewSize")?;
        Ok(format!("{} exact bytes", body.len()))
    }

    fn outbox_count(app: &PurgeApp) -> usize {
        app.model
            .assist
            .outbox
            .as_ref()
            .and_then(|outbox| outbox.entries().ok())
            .map_or(0, |e| e.len())
    }

    fn question_field(app: &PurgeApp) -> &str {
        app.view.assist.text(id("AssistPromptField"))
    }

    fn contrast(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, on: bool) {
        app.hc_forced = Some(on);
        app.event(cx, Event::Contrast(on));
    }

    fn focus_is(app: &PurgeApp, control: Id) -> Result<(), String> {
        want(
            app.focus.is_focused(control),
            format!("expected keyboard focus on {}", control.0),
        )
    }

    fn review_with_ctrl_enter(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, control: Id) {
        let selection = app.model.programs.sel().clone();
        app.press_key(cx, KeyName::Enter, CTRL);
        let a = &app.model.assist;
        let reviewing = matches!(
            a.pane.state(&a.settings),
            PaneState::Waiting | PaneState::Preview
        );
        app.script_review_shortcut_error = if !reviewing {
            Some("Ctrl+Enter did not start review")
        } else if app.model.programs.sel() != &selection {
            Some("Ctrl+Enter changed the Programs selection")
        } else {
            None
        };
        if !reviewing {
            // Keep the rest of the walk usable when this shortcut regresses.
            *app.model.programs.sel_mut() = selection;
            app.focus.focus(control);
            app.press_key(cx, KeyName::Enter, NONE);
        }
    }

    fn address(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, value: &str) {
        app.click(cx, id("AssistAddressField"));
        app.press_key(cx, KeyName::Char('a'), CTRL);
        app.type_text(cx, value);
    }

    vec![
        Step {
            name: "assist-settings",
            act: assist_click::<0>,
            check: |app| {
                has(app, "CardAssistant")?;
                want(
                    app.model.assist.settings.mode() == AssistMode::Off,
                    "assistant starts Off",
                )?;
                Ok("Off".into())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "assist-provider-picker",
            act: assist_click::<1>,
            check: |app| {
                has(app, "AssistPickerQuery")?;
                has_id(app, Id("AssistProvider", 0))?;
                focus_is(app, id("AssistPickerQuery"))?;
                ime_focus_is(app, id("AssistPickerQuery"), true)?;
                Ok("one grouped provider picker with initial keyboard focus".into())
            },
            settle: 330,
            early: false,
        },
        Step {
            name: "assistant-provider-filter-undo",
            act: field_input::provider,
            check: field_input::checked,
            settle: 200,
            early: false,
        },
        Step {
            name: "assist-provider-filter-contrast",
            act: |app, cx| {
                contrast(app, cx, true);
                app.type_text(cx, "ollama");
            },
            check: |app| {
                want(app.hc, "high contrast")?;
                has_id(app, Id("AssistProvider", 0))?;
                want(
                    app.ctl(Id("AssistProvider", 1)).is_none(),
                    "provider filter",
                )?;
                Ok("keyboard filter finds Ollama".into())
            },
            settle: 290,
            early: false,
        },
        Step {
            name: "assistant-provider-enter-during-preedit",
            act: field_input::provider_preedit,
            check: field_input::checked,
            settle: 200,
            early: false,
        },
        Step {
            name: "assist-open-editor",
            act: |app, cx| {
                app.press_key(cx, KeyName::Tab, NONE);
                app.press_key(cx, KeyName::Enter, NONE);
            },
            check: |app| {
                has(app, "AssistAddressField")?;
                ime_focus_is(app, id("AssistServiceNameField"), true)?;
                want(
                    app.model.assist.settings.endpoints().is_empty(),
                    "setup has not saved a service",
                )?;
                Ok("Ollama is an unsaved draft".into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "assist-ime-focus-button",
            act: |app, _| {
                app.focus.focus(id("AssistLoadModels"));
            },
            check: |app| {
                ime_focus_is(app, id("AssistLoadModels"), false)?;
                Ok("moving from the service name to Load models clears IME".into())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "assistant-service-fields-undo-and-ime",
            act: field_input::service,
            check: field_input::checked,
            settle: 200,
            early: false,
        },
        Step {
            name: "assistant-ime-editor-transfer",
            act: field_input::focus_leaves_preedit,
            check: field_input::checked,
            settle: 250,
            early: false,
        },
        Step {
            name: "assistant-name-ime-scrolled-out",
            act: field_input::service_scroll_out::<false>,
            check: field_input::service_out_of_view::<false>,
            settle: 450,
            early: false,
        },
        Step {
            name: "assistant-name-ime-hidden-commit",
            act: field_input::service_commit_hidden::<false>,
            check: field_input::service_committed::<false>,
            settle: 450,
            early: false,
        },
        Step {
            name: "assistant-name-restore-after-ime",
            act: field_input::restore_service::<false>,
            check: ok,
            settle: 250,
            early: false,
        },
        Step {
            name: "assistant-address-ime-scrolled-out",
            act: field_input::service_scroll_out::<true>,
            check: field_input::service_out_of_view::<true>,
            settle: 450,
            early: false,
        },
        Step {
            name: "assistant-address-ime-hidden-commit",
            act: field_input::service_commit_hidden::<true>,
            check: field_input::service_committed::<true>,
            settle: 450,
            early: false,
        },
        Step {
            name: "assistant-address-restore-after-ime",
            act: field_input::restore_service::<true>,
            check: ok,
            settle: 250,
            early: false,
        },
        Step {
            name: "assist-local-model-approval",
            act: |app, cx| {
                app.click(cx, id("AssistLoadModels"));
            },
            check: |app| {
                want(
                    label_of(app, "AssistDestination").contains("127.0.0.1:11434/api/tags")
                        && label_of(app, "AssistTestPreview").contains("empty (0 bytes)")
                        && label_of(app, "AssistCatalogueKey")
                            == purge_ui_model::assist::text::CATALOGUE_NO_KEY,
                    "the loopback catalogue discloses its destination, empty body and no key",
                )?;
                Ok("loopback discovery awaits approval".into())
            },
            settle: 450,
            early: false,
        },
        Step {
            name: "assist-models-loaded",
            act: assist_click::<4>,
            check: |app| {
                use crate::link::assist::Catalogue;
                want(
                    matches!(&app.model.assist.catalogue, Catalogue::Loaded(models) if models.len() == 2),
                    "two canned models returned",
                )?;
                has(app, "AssistModelBox")?;
                want(
                    app.view.assist.model_combo.suggestions().len() == 2,
                    "loaded models reached the live picker",
                )?;
                Ok("draft catalogue loaded with no network".into())
            },
            settle: 650,
            early: true,
        },
        Step {
            name: "assist-model-uia-noop-preserves-focus-and-scroll",
            act: |app, cx| {
                let model = crate::screens::assist::MODEL;
                let other = crate::screens::assist::ADDRESS;
                let node = a11y::id(&model.author());
                let index = app.ctls.iter().position(|c| c.id == model).unwrap();
                let saved = app.ctls[index].clone();
                let area = app.view.page_area;
                app.ctls[index].layout_rect.y = area.bottom() + 500.0;
                app.ctls[index].scroll_targets[0] = Some(crate::ui::ScrollTarget {
                    pane: crate::bars::Pane::Page,
                    view: area,
                    offset: 0.0,
                    content: area.h + 2000.0,
                });
                app.focus.focus(other);
                let before = app.view.page_scroll.target();
                let text = app.view.assist.model_combo.text().to_string();
                let request = |action| {
                    Event::Action(accesskit::ActionRequest {
                        action,
                        target_tree: accesskit::TreeId::ROOT,
                        target_node: node,
                        data: None,
                    })
                };
                app.event(cx, request(accesskit::Action::Collapse));
                let closed = app.focus.is_focused(other)
                    && app.view.page_scroll.target() == before
                    && app.view.assist.model_combo.text() == text;
                let models = match &app.model.assist.catalogue {
                    crate::link::assist::Catalogue::Loaded(models) => models.clone(),
                    _ => Vec::new(),
                };
                app.model.assist.saving = true;
                app.event(cx, request(accesskit::Action::Expand));
                let saving = app.focus.is_focused(other)
                    && app.view.page_scroll.target() == before
                    && app.view.assist.model_combo.text() == text
                    && !app.view.assist.model_combo.is_open();
                app.model.assist.saving = false;
                app.model.assist.catalogue = crate::link::assist::Catalogue::Loaded(models);
                app.ctls[index] = saved;
                app.note = format!("{closed}|{saving}");
            },
            check: |app| {
                want(
                    app.note == "true|true",
                    format!("no-op focus and scroll: {}", app.note),
                )?;
                Ok(
                    "closed Collapse and saving Expand leave focus, scroll and text unchanged"
                        .into(),
                )
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "assist-model-uia-expand-collapse",
            act: |app, cx| {
                let node = a11y::id(&crate::screens::assist::MODEL.author());
                let before = app.view.assist.model_combo.text().to_string();
                let mut states = Vec::new();
                let mut published = Vec::new();
                for action in [
                    accesskit::Action::Expand,
                    accesskit::Action::Expand,
                    accesskit::Action::Collapse,
                    accesskit::Action::Collapse,
                ] {
                    app.event(
                        cx,
                        Event::Action(accesskit::ActionRequest {
                            action,
                            target_tree: accesskit::TreeId::ROOT,
                            target_node: node,
                            data: None,
                        }),
                    );
                    states.push(app.view.assist.model_combo.is_open());
                    if states.len() == 1 {
                        app.note = app
                            .focus
                            .is_focused(crate::screens::assist::MODEL)
                            .to_string();
                    }
                    let mut tree = a11y::Tree::new(a11y::id("PurgeWindow"));
                    tree.begin();
                    let focus = app.build_tree(&mut tree, "Purge", 1.0);
                    let tree = tree.end(focus);
                    published.push(
                        tree.nodes
                            .iter()
                            .find(|(id, _)| *id == node)
                            .and_then(|(_, node)| node.is_expanded()),
                    );
                }
                let previous_dialog = app.model.assist.dialog.take();
                app.model.assist.dialog = Some(crate::link::assist::Dialog::Outbox);
                app.event(
                    cx,
                    Event::Action(accesskit::ActionRequest {
                        action: accesskit::Action::Expand,
                        target_tree: accesskit::TreeId::ROOT,
                        target_node: node,
                        data: None,
                    }),
                );
                let blocked = !app.view.assist.model_combo.is_open();
                app.model.assist.dialog = previous_dialog;
                app.model.assist.saving = true;
                app.event(
                    cx,
                    Event::Action(accesskit::ActionRequest {
                        action: accesskit::Action::Expand,
                        target_tree: accesskit::TreeId::ROOT,
                        target_node: node,
                        data: None,
                    }),
                );
                let blocked_saving = !app.view.assist.model_combo.is_open();
                app.model.assist.saving = false;
                app.note = format!(
                    "{}|{:?}|{:?}|{}|{}|{}",
                    app.note,
                    states,
                    published,
                    app.view.assist.model_combo.text() == before,
                    blocked,
                    blocked_saving
                );
            },
            check: |app| {
                want(
                    app.note
                        == "true|[true, true, false, false]|[Some(true), Some(true), Some(false), Some(false)]|true|true|true",
                    format!("UIA model states: {}", app.note),
                )?;
                Ok(app.note.clone())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "assistant-model-undo-and-ime",
            act: field_input::model,
            check: field_input::checked,
            settle: 200,
            early: false,
        },
        Step {
            name: "assistant-model-ime-scrolled-out",
            act: field_input::model_scroll_out,
            check: field_input::model_out_of_view,
            settle: 450,
            early: false,
        },
        Step {
            name: "assistant-model-ime-hidden-commit",
            act: field_input::model_commit_hidden,
            check: field_input::model_committed,
            settle: 450,
            early: false,
        },
        Step {
            name: "assistant-model-restore-after-ime",
            act: field_input::restore_model,
            check: field_input::checked,
            settle: 250,
            early: false,
        },
        Step {
            name: "assist-model-picker",
            act: |app, cx| {
                app.click(cx, id("AssistModelBox"));
                app.press_key(cx, KeyName::Down, NONE);
            },
            check: |app| {
                focus_is(app, id("AssistModelBox"))?;
                ime_focus_is(app, id("AssistModelBox"), true)?;
                want(
                    app.view.assist.model_combo.is_open()
                        && app.view.assist.model_combo.shown() == [0, 1],
                    "the toolkit combo has both models",
                )?;
                Ok("model catalogue is keyboard reachable".into())
            },
            settle: 350,
            early: false,
        },
        Step {
            name: "assistant-model-preedit-keys",
            act: field_input::model_preedit,
            check: field_input::checked,
            settle: 250,
            early: false,
        },
        Step {
            name: "assist-filter-loaded-models",
            act: |app, cx| {
                app.type_text(cx, "qwen");
            },
            check: |app| {
                want(
                    app.view.assist.model_combo.shown() == [1],
                    "filter removes llama3",
                )?;
                Ok("one matching model".into())
            },
            settle: 250,
            early: false,
        },
        Step {
            name: "assist-choose-loaded-model",
            act: |app, cx| {
                app.press_key(cx, KeyName::Down, NONE);
                app.press_key(cx, KeyName::Enter, NONE);
            },
            check: |app| {
                want(
                    app.view.assist.text(crate::screens::assist::MODEL) == "qwen2.5",
                    "filtered model chosen",
                )?;
                want(
                    matches!(&app.model.assist.catalogue, crate::link::assist::Catalogue::Loaded(models) if models.len() == 2),
                    "choosing a model preserves the catalogue",
                )?;
                Ok("qwen2.5 selected in the draft".into())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "assistant-model-keyboard-choice-undo",
            act: field_input::keyboard_choice_history,
            check: field_input::checked,
            settle: 250,
            early: false,
        },
        Step {
            name: "assist-filter-grouped-catalogue",
            act: |app, cx| {
                app.model.assist.catalogue = crate::link::assist::Catalogue::Loaded(
                    ["llama3", "qwen2", "qwen2.5"].map(str::to_owned).into(),
                );
                app.press_key(cx, KeyName::Char('a'), CTRL);
                app.type_text(cx, "qwen");
            },
            check: |app| {
                want(
                    app.view.assist.model_combo.shown() == [1, 2],
                    "the filtered catalogue should show suggestion keys 1 and 2",
                )?;
                let mut tree = a11y::Tree::new(a11y::id("PurgeWindow"));
                tree.begin();
                let focus = app.build_tree(&mut tree, "Purge", 1.0);
                let tree = tree.end(focus);
                let key = a11y::item_id(a11y::id("AssistModelList"), 2);
                want(
                    tree.nodes.iter().any(|(id, node)| {
                        *id == key
                            && node.role() == accesskit::Role::ListBoxOption
                            && node.label() == Some("qwen2.5")
                            && node.supports_action(accesskit::Action::Click)
                    }),
                    "the second displayed option is exposed by suggestion key 2",
                )?;
                Ok("the filtered grouped list exposes its second option to automation".into())
            },
            settle: 350,
            early: false,
        },
        Step {
            name: "assist-model-choice-by-automation",
            act: |app, cx| {
                app.event(
                    cx,
                    Event::Action(accesskit::ActionRequest {
                        action: accesskit::Action::Click,
                        target_tree: accesskit::TreeId::ROOT,
                        target_node: a11y::item_id(a11y::id("AssistModelList"), 2),
                        data: None,
                    }),
                );
                let popup_open = app.view.assist.model_combo.is_open();
                app.note = if popup_open {
                    "the UIA choice left the model popup open".into()
                } else {
                    field_input::choice_history(app, cx)
                        .err()
                        .unwrap_or_default()
                };
                app.view.assist.model_combo.close();
                app.view.assist.model_combo.set_text("qwen2.5");
                app.model.assist.catalogue = crate::link::assist::Catalogue::Loaded(
                    ["llama3", "qwen2.5"].map(str::to_owned).into(),
                );
            },
            check: |app| {
                want(
                    app.note.is_empty(),
                    format!(
                        "UIA model choice should round-trip through Undo and Redo: {}",
                        app.note
                    ),
                )?;
                focus_is(app, id("AssistModelBox"))?;
                Ok("UIA chose qwen2.5 by suggestion key".into())
            },
            settle: 350,
            early: false,
        },
        Step {
            name: "assist-timeout-approval",
            act: |app, cx| {
                address(app, cx, "http://127.0.0.1:11435");
                app.click(cx, id("AssistLoadModels"));
            },
            check: |app| {
                want(
                    label_of(app, "AssistDestination").contains("127.0.0.1:11435"),
                    "the edited destination is shown",
                )?;
                Ok("timeout scenario awaits approval".into())
            },
            settle: 450,
            early: false,
        },
        Step {
            name: "assist-models-failed",
            act: assist_click::<4>,
            check: |app| {
                use crate::link::assist::Catalogue;
                want(
                    matches!(&app.model.assist.catalogue, Catalogue::Failed(message) if message.contains("timed out")),
                    "timeout is shown",
                )?;
                Ok(label_of(app, "AssistCatalogueState"))
            },
            settle: 650,
            early: true,
        },
        Step {
            name: "assist-empty-approval",
            act: |app, cx| {
                address(app, cx, "http://127.0.0.1:11436");
                app.click(cx, id("AssistLoadModels"));
            },
            check: |app| {
                want(
                    label_of(app, "AssistDestination").contains("127.0.0.1:11436"),
                    "the edited destination is shown",
                )?;
                Ok("empty-list scenario awaits approval".into())
            },
            settle: 450,
            early: false,
        },
        Step {
            name: "assist-models-empty",
            act: assist_click::<4>,
            check: |app| {
                use crate::link::assist::Catalogue;
                want(
                    matches!(&app.model.assist.catalogue, Catalogue::Loaded(models) if models.is_empty()),
                    "empty catalogue has its own state",
                )?;
                Ok(label_of(app, "AssistCatalogueState"))
            },
            settle: 650,
            early: true,
        },
        Step {
            name: "assist-save-and-use",
            act: |app, cx| {
                address(app, cx, "http://127.0.0.1:11434");
                app.press_key(cx, KeyName::Enter, NONE);
            },
            check: |app| {
                let a = &app.model.assist;
                let endpoint = a
                    .ready()
                    .and_then(|r| r.endpoint)
                    .ok_or("service not ready")?;
                want(
                    a.editor.is_none()
                        && a.settings.mode() == AssistMode::Local
                        && endpoint.model == "qwen2.5"
                        && a.settings.endpoints().len() == 1,
                    "one save made the service active",
                )?;
                has(app, "AssistActiveService")?;
                Ok("saved and activated Ollama in one step".into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "assist-saved-service-context-reveal",
            act: |app, cx| {
                if let Some(row) = context_copy::service_row(app) {
                    context_copy::reveal(app, cx, Id("AssistServiceMenu", row.1));
                }
            },
            check: |app| {
                let row = context_copy::service_row(app).ok_or("no saved service row")?;
                want(
                    app.ctl(row).is_some_and(|c| c.rect.h > 0.0),
                    "service row is offscreen",
                )?;
                Ok("saved service is visible".into())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "assist-saved-service-context-menu",
            act: |app, cx| {
                app.note = context_copy::service_menu(app, cx)
                    .err()
                    .unwrap_or_default()
            },
            check: |app| {
                want(app.note.is_empty(), &app.note)?;
                Ok("pointer, Menu and Shift+F10 opened the saved service actions".into())
            },
            settle: 250,
            early: false,
        },
        Step {
            name: "assist-saved-service-menu-ownership",
            act: |app, cx| {
                app.note = context_copy::service_menu_ownership(app, cx)
                    .err()
                    .unwrap_or_default();
            },
            check: |app| {
                want(app.note.is_empty(), &app.note)?;
                Ok("saving, scan sharing and a same-ID reset invalidated menu actions".into())
            },
            settle: 250,
            early: false,
        },
        page_step("assist-service-show-use", |app, cx| {
            app.model.assist.settings.set_mode(AssistMode::Off);
            cx.request_redraw_all();
        }),
        Step {
            name: "assist-saved-service-menu-from-use",
            act: |app, cx| {
                app.note = context_copy::service_menu_from_use(app, cx)
                    .err()
                    .unwrap_or_default();
            },
            check: |app| {
                want(app.note.is_empty(), &app.note)?;
                want(!app.model.assist.saving, "Use's save did not finish")?;
                Ok("Escape returned focus to Use, and Use started its change".into())
            },
            settle: 250,
            early: false,
        },
        page_step("assist-service-show-use-again", |app, cx| {
            app.model.assist.settings.set_mode(AssistMode::Off);
            cx.request_redraw_all();
        }),
        Step {
            name: "assist-saved-service-use-refuses-reset",
            act: |app, cx| {
                app.note = context_copy::service_use_after_reset(app, cx)
                    .err()
                    .unwrap_or_default();
                app.model.assist.settings.set_mode(AssistMode::Local);
            },
            check: |app| {
                want(app.note.is_empty(), &app.note)?;
                Ok("Use refused a same-ID reset since the paint".into())
            },
            settle: 250,
            early: false,
        },
        to_programs("assist-programs"),
        Step {
            name: "assist-scan",
            act: |app, cx| {
                select_found(app, cx, "7-zip");
            },
            check: |app| selected_alone(app, "7-Zip"),
            settle: 700,
            early: false,
        },
        Step {
            name: "assist-program-needs-scan",
            act: |app, _| {
                app.focus.focus(id("AssistProgramScan"));
                app.focus.key_used();
            },
            check: |app| {
                has(app, "AskTitle")?;
                has(app, "AssistProgramScan")?;
                want(
                    app.hc && label_of(app, "AskLine").contains("needs a leftover scan"),
                    "scan prerequisite",
                )?;
                Ok("no inventory data can be shared from Programs".into())
            },
            settle: 420,
            early: false,
        },
        Step {
            name: "assist-program-scan-review",
            act: |app, cx| app.press_key(cx, KeyName::Enter, NONE),
            check: |app| {
                want(
                    label_of(app, "DialogTitle").contains("Scan for leftovers from 7-Zip")
                        && label_of(app, "DialogText").contains("removes nothing")
                        && label_of(app, "DialogText").contains("tick the items")
                        && label_of(app, "DialogPrimaryButton") == "Start scan",
                    "the scan review names the program and explains when cleanup happens",
                )?;
                want(
                    app.ctl(id("DialogPrimaryButton"))
                        .is_some_and(|c| c.disabled)
                        && app.model.flow.leftovers.scan().is_none()
                        && outbox_count(app) == 0,
                    "scan awaits acknowledgement; nothing has started or been shared",
                )?;
                Ok("the read-only scan awaits acknowledgement".into())
            },
            settle: 550,
            early: false,
        },
        Step {
            name: "assist-program-scan-cancel",
            act: |app, cx| app.press_key(cx, KeyName::Escape, NONE),
            check: |app| {
                want(
                    app.model.flow.force.is_none(),
                    "Escape dismisses the scan review",
                )?;
                selected_alone(app, "7-Zip")
            },
            settle: 350,
            early: false,
        },
        Step {
            name: "assist-scan-uninstall",
            act: |app, cx| {
                app.activate(cx, id("DUninstallButton"));
            },
            check: uninstall_asked,
            settle: 2500,
            early: false,
        },
        Step {
            name: "assist-scan-confirm",
            act: end_the_other_session,
            check: |app| confirming(app, "7-Zip"),
            settle: 2500,
            early: false,
        },
        Step {
            name: "assist-scan-run",
            act: |app, cx| {
                app.click(cx, id("ConfirmUninstallButton"));
            },
            check: |app| {
                want(
                    find_button(app).is_some(),
                    "Find leftovers offered for the sample",
                )?;
                Ok("sample uninstall finished".into())
            },
            settle: 7000,
            early: true,
        },
        Step {
            name: "assist-scan-ready",
            act: |app, cx| {
                if let Some(control) = find_button(app) {
                    app.click(cx, control);
                }
            },
            check: |app| {
                reviewing(app)?;
                want(
                    app.model.flow.leftovers.program_name().starts_with("7-Zip"),
                    "7-Zip's new scan is shown",
                )?;
                has(app, "AssistantToggle")?;
                Ok(format!(
                    "{} ticked",
                    app.model.flow.leftovers.selected_count()
                ))
            },
            settle: 4600,
            early: true,
        },
        Step {
            name: "assist-program-current-scan",
            act: |app, cx| {
                app.go(Page::Programs);
                app.focus.focus(id("AskWriteButton"));
                cx.request_redraw_all();
            },
            check: |app| {
                has(app, "AskWriteButton")?;
                want(
                    label_of(app, "AskLine").contains("Open scan of 7-Zip"),
                    "matches the exact open scan",
                )?;
                Ok("Programs finds 7-Zip's open review".into())
            },
            settle: 520,
            early: false,
        },
        Step {
            name: "assist-program-inline",
            act: |app, cx| app.press_key(cx, KeyName::Enter, NONE),
            check: |app| {
                has(app, "AssistPromptField")?;
                has(app, "AssistSendButton")?;
                Ok("program composer opens inline".into())
            },
            settle: 420,
            early: false,
        },
        Step {
            name: "assistant-program-prompt-undo-and-ime",
            act: field_input::prompt,
            check: field_input::checked,
            settle: 200,
            early: false,
        },
        Step {
            name: "assist-program-edit-menu-open",
            act: |app, cx| {
                app.focus.focus(id("AssistPromptField"));
                app.type_text(cx, "draft before review");
                app.press_key(cx, KeyName::F(10), SHIFT);
            },
            check: |app| {
                want(
                    app.view.assist.prompts[0].field.menu_open(),
                    "the program composer's edit menu did not open",
                )?;
                ime_focus_is(app, id("AssistPromptField"), true)?;
                Ok(
                    "the program composer holds keyboard and IME focus with its edit menu open"
                        .into(),
                )
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "assist-program-edit-menu-escape",
            act: |app, cx| app.press_key(cx, KeyName::Escape, NONE),
            check: |app| {
                focus_is(app, id("AssistPromptField"))?;
                let a = &app.model.assist;
                want(
                    !app.view.assist.prompts[0].field.menu_open()
                        && app.model.page == Page::Programs
                        && a.dialog.is_none()
                        && !a.program_preview
                        && outbox_count(app) == 0
                        && question_field(app) == "draft before review",
                    "Escape should close only the edit menu and preserve the unsent draft",
                )?;
                Ok(
                    "Escape closed the menu; focus and the unsent draft stayed in the composer"
                        .into(),
                )
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "assist-program-request",
            act: |app, cx| {
                let control = id("AssistPromptField");
                app.focus.focus(control);
                app.press_key(cx, KeyName::Char('a'), CTRL);
                let (first, second) = PROGRAM_QUESTION.split_once('\n').unwrap();
                app.type_text(cx, first);
                app.press_key(cx, KeyName::Enter, SHIFT);
                app.type_text(cx, second);
                review_with_ctrl_enter(app, cx, control);
            },
            check: |app| {
                preview(app)?;
                if let Some(error) = app.script_review_shortcut_error {
                    return Err(error.into());
                }
                want(
                    outbox_count(app) == 0,
                    "the program request is still unsent",
                )?;
                Ok("Ctrl+Enter reviews the inline Programs question".into())
            },
            settle: 850,
            early: true,
        },
        Step {
            name: "assist-program-multiline-exact-preview",
            act: |app, cx| {
                app.click(cx, id("AssistViewBody"));
            },
            check: |app| {
                preview(app)?;
                want(
                    app.view.assist.show_exact,
                    "the exact request is still hidden",
                )?;
                let text = label_of(app, "AssistPreviewText");
                let question = format!("BEGIN QUESTION\n{PROGRAM_QUESTION}\nEND QUESTION");
                want(
                    text.contains(&question),
                    "the exact request lost the typed line break",
                )?;
                Ok("the exact request body has both question lines".into())
            },
            settle: 350,
            early: false,
        },
        Step {
            name: "assist-program-copy-request-failure",
            act: field_input::copy_failure::<false>,
            check: field_input::copy_failed::<false>,
            settle: 250,
            early: false,
        },
        Step {
            name: "assist-program-multiline-copy",
            act: |app, cx| {
                app.script_clipboard_ok = true;
                app.script_copied_body = None;
                app.click(cx, id("AssistCopyBody"));
            },
            check: |app| {
                want(
                    app.ctl(id("AssistCopyFailed")).is_none(),
                    "retry clears the failure",
                )?;
                let Some(copied) = &app.script_copied_body else {
                    return Err("Copy did not hand the text to the clipboard writer".into());
                };
                let question = format!("BEGIN QUESTION\n{PROGRAM_QUESTION}\nEND QUESTION");
                want(
                    copied == &label_of(app, "AssistPreviewText") && copied.contains(&question),
                    "Copy should hand the clipboard the exact multiline body",
                )?;
                Ok(
                    "the clipboard writer received the preview's bytes, including the line break"
                        .into(),
                )
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "assist-program-back-to-edit",
            act: |app, cx| app.press_key(cx, KeyName::Escape, NONE),
            check: |app| {
                want(
                    app.model.assist.dialog.is_none() && outbox_count(app) == 0,
                    "Escape sends nothing",
                )?;
                Ok("request remains a draft".into())
            },
            settle: 330,
            early: false,
        },
        Step {
            name: "assist-return-to-leftovers",
            act: |app, _| app.go(Page::Leftovers),
            check: |app| {
                reviewing(app)?;
                Ok("same review after cancelling the program question".into())
            },
            settle: 350,
            early: false,
        },
        Step {
            name: "assist-item-entry",
            act: |app, cx| {
                if app.ctl(id("AssistEvidenceTab")).is_some() {
                    app.activate(cx, id("AssistEvidenceTab"));
                }
                if let Some(crate::ui::Key::Candidate(candidate)) = app
                    .ctls
                    .iter()
                    .find(|c| c.id.0 == "ItemTick" && c.role == Role::Check(Some(true)))
                    .and_then(|c| c.key.as_ref())
                    .cloned()
                {
                    let req = app.model.flow.leftovers.select(candidate);
                    app.model.flow.ltake(req);
                    app.pump(cx);
                }
                app.focus.focus(id("DAskButton"));
                app.focus.key_used();
            },
            check: |app| {
                has(app, "DAskButton")?;
                Ok(label_of(app, "AssistItemHeading"))
            },
            settle: 560,
            early: false,
        },
        Step {
            name: "assist-item-inline",
            act: |app, cx| app.press_key(cx, KeyName::Enter, NONE),
            check: |app| {
                has(app, "AssistItemQuestion")?;
                want(
                    label_of(app, "AssistItemScope").contains("shares this scan"),
                    "item membership and scan scope",
                )?;
                Ok("item question is beside the evidence".into())
            },
            settle: 950,
            early: true,
        },
        Step {
            name: "assist-ime-focus-item-question",
            act: |app, _| {
                app.focus.focus(id("AssistItemQuestion"));
            },
            check: |app| {
                ime_focus_is(app, id("AssistItemQuestion"), true)?;
                Ok("IME is enabled for the inline item question".into())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "assistant-item-prompt-undo",
            act: field_input::item_prompt,
            check: field_input::checked,
            settle: 200,
            early: false,
        },
        Step {
            name: "assist-item-approval",
            act: |app, cx| {
                app.focus.focus(id("AssistItemQuestion"));
                app.type_text(cx, "what is this?");
                app.press_key(cx, KeyName::Enter, SHIFT);
                app.type_text(cx, "can i keep it?");
                app.press_key(cx, KeyName::Enter, NONE);
            },
            check: |app| {
                preview(app)?;
                want(
                    label_of(app, "AssistPreviewQuestion")
                        .ends_with("what is this?\ncan i keep it?"),
                    "the item question keeps both lines in the preview",
                )?;
                Ok("item question awaits review".into())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "assist-item-approval-cancel",
            act: |app, cx| app.press_key(cx, KeyName::Escape, NONE),
            check: |app| {
                want(
                    app.model.assist.dialog.is_none() && outbox_count(app) == 0,
                    "cancel leaves nothing sent",
                )?;
                Ok("item draft and review retained".into())
            },
            settle: 340,
            early: false,
        },
        Step {
            name: "assist-pane",
            act: |app, cx| {
                if app.model.assist.open {
                    app.activate(cx, id("AssistResultsTab"));
                } else {
                    assist_click::<2>(app, cx);
                }
            },
            check: |app| {
                has(app, "AssistantPane")?;
                want(
                    label_of(app, "AssistPrivacyChip") == "On this PC",
                    "local privacy chip",
                )?;
                Ok("local assistant pane".into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "assist-composer-hover",
            act: |app, cx| {
                let prompt = id("AssistPromptField");
                let review = id("AssistSendButton");
                app.note.clear();
                if let Some(rect) = app.ctl(review).map(|c| c.rect) {
                    app.event(
                        cx,
                        Event::PointerMove {
                            x: rect.cx(),
                            y: rect.cy(),
                        },
                    );
                }
                if app.hover != Some(review) {
                    app.note = "the pointer did not start on Review request".into();
                    return;
                }
                app.view.list.hot = Some(0);
                if let Some(rect) = app.ctl(prompt).map(|c| c.rect) {
                    app.event(
                        cx,
                        Event::PointerMove {
                            x: rect.cx(),
                            y: rect.cy(),
                        },
                    );
                }
            },
            check: |app| {
                want(app.note.is_empty(), &app.note)?;
                want(
                    app.hover == Some(id("AssistPromptField")) && app.view.list.hot.is_none(),
                    format!("the composer should own hover, got {:?}", app.hover),
                )?;
                Ok(
                    "moving into the composer cleared Review request and the stale list hover"
                        .into(),
                )
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "assist-composer-nonreview-enter",
            act: |app, cx| {
                let control = id("AssistPromptField");
                let selection = std::mem::take(app.model.programs.sel_mut());
                let a = &app.model.assist;
                let before = a.pane.state(&a.settings);
                app.note.clear();
                for (label, mods) in [
                    ("Alt", ALT),
                    (
                        "Ctrl+Shift",
                        mdshared_ui::keys::Mods {
                            shift: true,
                            ..CTRL
                        },
                    ),
                ] {
                    app.focus.focus(control);
                    app.press_key(cx, KeyName::Enter, mods);
                    let a = &app.model.assist;
                    if a.dialog.is_some()
                        || a.pane.state(&a.settings) != before
                        || !app.focus.is_focused(control)
                        || *app.model.programs.sel() != Default::default()
                    {
                        app.note =
                            format!("{label}+Enter leaked from the composer or started review");
                        break;
                    }
                }
                *app.model.programs.sel_mut() = selection;
            },
            check: |app| {
                want(app.note.is_empty(), &app.note)?;
                ime_focus_is(app, id("AssistPromptField"), true)?;
                Ok("modified Enter kept the Leftovers composer focused and Programs selection intact".into())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "assist-review-preview",
            act: assist_click::<3>,
            check: preview,
            settle: 1550,
            early: false,
        },
        Step {
            name: "assist-exact-body",
            act: |app, cx| {
                app.click(cx, id("AssistViewBody"));
            },
            check: preview,
            settle: 500,
            early: false,
        },
        Step {
            name: "assist-long-request",
            act: |app, _| {
                if let Some(crate::link::assist::Dialog::Preview { body, .. }) =
                    &mut app.model.assist.dialog
                {
                    let record = r#"{"kind":"file","location":"Example App\\Cache","reason":"Sample wrapped request text"}"#;
                    let records = vec![record; 360].join(",");
                    let fixture =
                        format!(r#"{{"schema":"purge.agent-view/1","items":[{records}]}}"#);
                    app.note = std::mem::replace(body, fixture);
                }
            },
            check: |app| {
                preview(app)?;
                let shown = label_of(app, "AssistPreviewText");
                want(
                    shown.len() > 16 * 1024 && !shown.contains('\n'),
                    "the exact request is a single line above the windowed-wrap threshold",
                )?;
                Ok("the long fixture is shown byte for byte".into())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "assist-long-request-scrolled",
            act: |app, cx| {
                let v = &app.view.assist;
                let (area, height) = (v.modal_area, v.modal_height);
                app.view.assist.modal.jump_to(480.0, height, area.h);
                cx.request_redraw_all();
            },
            check: |app| {
                let v = &app.view.assist;
                want(v.modal.target() > 400.0, "the long request cannot scroll")?;
                let shown = app.ctl(id("AssistPreviewText")).ok_or("no request text")?;
                want(
                    shown.rect.h + 1.0 >= v.modal_area.h && shown.label.len() > 16 * 1024,
                    "the long line does not fill the scrolled viewport",
                )?;
                Ok("the long request wraps through the scrolled viewport".into())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "assist-select-wrapped-request",
            act: |app, cx| {
                if let Err(error) = context_copy::drag_across_wrap(app, cx) {
                    app.script_copied_body = None;
                    println!("     (wrapped selection: {error})");
                }
            },
            check: |app| {
                want(
                    app.script_copied_body.is_some(),
                    "drag and Shift did not select a wrapped source range",
                )?;
                Ok("selection survived redraw".into())
            },
            settle: 250,
            early: false,
        },
        Step {
            name: "assist-copy-wrapped-request",
            act: |app, cx| {
                let expected = app.script_copied_body.take();
                app.press_key(cx, KeyName::Char('c'), CTRL);
                if app.script_copied_body != expected {
                    app.script_copied_body = None;
                }
            },
            check: |app| {
                let text = app.view.assist.body.selected_text();
                want(
                    !text.is_empty() && app.script_copied_body.as_deref() == Some(text),
                    "wrapped selection did not copy an exact substring",
                )?;
                Ok(format!("copied {} source bytes across a wrap", text.len()))
            },
            settle: 250,
            early: false,
        },
        Step {
            name: "assist-selection-edge-scroll",
            act: context_copy::drag_to_edge,
            check: |app| {
                want(
                    app.view.assist.body_drag
                        && app.view.assist.modal.target() > 520.0
                        && app.view.assist.body.has_selection(),
                    "holding a selection at the bottom did not extend and scroll it",
                )?;
                Ok("a stationary drag scrolled the body".into())
            },
            settle: 250,
            early: false,
        },
        Step {
            name: "assist-selection-focus-loss",
            act: context_copy::leave_drag,
            check: |app| {
                want(
                    !app.view.assist.body_drag
                        && app.script_copied_body.as_deref()
                            == Some(app.view.assist.body.selected_text()),
                    "selection moved after the window lost focus",
                )?;
                Ok("focus loss ended the drag".into())
            },
            settle: 250,
            early: false,
        },
        Step {
            name: "assist-reading-boundaries-and-menu",
            act: |app, cx| {
                if let Err(error) = context_copy::reading_boundaries(app, cx) {
                    app.script_copied_body = Some(error);
                } else {
                    app.script_copied_body = None;
                }
            },
            check: |app| {
                if let Some(error) = &app.script_copied_body {
                    return Err(error.clone());
                }
                Ok("reading shortcuts and the text menu respected selection boundaries".into())
            },
            settle: 250,
            early: false,
        },
        Step {
            name: "assist-restore-request-preview",
            act: |app, cx| {
                if let Some(crate::link::assist::Dialog::Preview { body, .. }) =
                    &mut app.model.assist.dialog
                {
                    *body = std::mem::take(&mut app.note);
                }
                app.view.assist.modal.jump_to(0.0, 0.0, 0.0);
                cx.request_redraw_all();
            },
            check: preview,
            settle: 500,
            early: false,
        },
        Step {
            name: "assist-review-send",
            act: |app, cx| {
                if let Some(crate::link::assist::Dialog::Preview { body, .. }) =
                    &app.model.assist.dialog
                {
                    app.note.clone_from(body);
                }
                assist_click::<4>(app, cx);
            },
            check: |app| {
                let entries = app
                    .model
                    .assist
                    .outbox
                    .as_ref()
                    .ok_or("no outbox")?
                    .entries()
                    .map_err(|e| e.to_string())?;
                want(
                    entries.len() == 1 && entries[0].body == app.note,
                    "outbox equals the preview byte for byte",
                )?;
                let a = &app.model.assist;
                let cards = a.pane.cards();
                want(
                    a.results.len() == 1
                        && a.results[0].cards == (0..cards.len())
                        && a.results[0].attempt.get() == entries[0].attempt.as_ref(),
                    "the opinion and warning share one attributed request and history attempt",
                )?;
                want(
                    cards
                        .iter()
                        .any(|c| matches!(c, Card::Opinion { settled: true, .. })),
                    "the broker settled the opinion",
                )?;
                want(
                    cards.iter().any(|c| {
                        matches!(
                            c,
                            Card::Warning {
                                state: WarningState::Unticked,
                                ..
                            }
                        )
                    }),
                    "a tick was removed by the warning",
                )?;
                Ok("review settled; exact request saved; one warning unticked".into())
            },
            settle: 3200,
            early: false,
        },
        Step {
            name: "assist-reveal-tick-again",
            act: |app, _| {
                if let Some(control) = app
                    .ctls
                    .iter()
                    .find(|c| c.id.0 == "AssistRetick")
                    .map(|c| c.id)
                {
                    app.focus.focus(control);
                    app.focus.key_used();
                }
            },
            check: |app| {
                let area = app.view.assist.cards_area;
                want(
                    app.ctls.iter().any(|c| {
                        c.id.0 == "AssistRetick"
                            && c.rect.h >= BUTTON_H - 1.0
                            && c.rect.y >= area.y
                            && c.rect.bottom() <= area.bottom() + 1.0
                    }),
                    "keyboard focus reveals the whole action inside the Assistant's scroll area",
                )?;
                Ok("keyboard reveals the warning action".into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "assist-tick-again",
            act: |app, cx| app.press_key(cx, KeyName::Enter, NONE),
            check: |app| {
                let item = app
                    .model
                    .assist
                    .pane
                    .cards()
                    .iter()
                    .find_map(|c| match c {
                        Card::Warning {
                            id,
                            state: WarningState::TickedAgain,
                            ..
                        } => app.model.flow.leftovers.item(id),
                        _ => None,
                    })
                    .ok_or("no restored warning")?;
                want(item.checked, "the original tick was restored")?;
                want(
                    app.model.flow.leftovers.unticked_reasons(item).is_empty(),
                    "the restored tick has no unticked reason",
                )?;
                Ok("original tick restored".into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "assist-look-preview",
            act: assist_click::<5>,
            check: preview,
            settle: 1550,
            early: false,
        },
        Step {
            name: "assist-look-send",
            act: assist_click::<4>,
            check: |app| {
                let a = &app.model.assist;
                want(
                    a.probe_lines
                        .values()
                        .any(|l| l == "Refused: still used by Mozilla Thunderbird"),
                    "the local verdict names the other program",
                )?;
                let (id, _) = a
                    .pane
                    .marks()
                    .iter()
                    .find(|(_, m)| m.suggested)
                    .ok_or("no suggested candidate")?;
                let row = app
                    .model
                    .flow
                    .leftovers
                    .item(id)
                    .ok_or("suggestion not in refreshed list")?;
                want(
                    !row.checked && row.wire_band == purge_model::Band::Likely,
                    "the new item is Likely and unticked",
                )?;
                want(
                    app.model.flow.leftovers.unticked_reasons(row).first()
                        == Some(&ltext::ASSISTANT_SUGGESTION_UNTICKED),
                    "the new item explains why the Assistant suggestion starts unticked",
                )?;
                Ok("one Likely and unticked with a reason, one refused".into())
            },
            settle: 3300,
            early: true,
        },
        Step {
            name: "assist-older-result-evidence",
            act: |app, cx| {
                if let Some(control) = app
                    .ctls
                    .iter()
                    .find(|c| c.id.0 == "AssistOpinionItem" && c.id.1 < 3072)
                    .map(|c| c.id)
                {
                    app.focus.focus(control);
                    app.focus.key_used();
                    app.press_key(cx, KeyName::Enter, NONE);
                }
            },
            check: |app| {
                let a = &app.model.assist;
                want(
                    a.evidence_tab
                        && a.evidence_return.is_some()
                        && app.model.flow.leftovers.selected().is_some(),
                    "a link from the older request opens exact evidence",
                )?;
                Ok("older request opens its evidence".into())
            },
            settle: 550,
            early: false,
        },
        Step {
            name: "assist-return-to-result",
            act: |app, cx| app.activate(cx, id("AssistResultsTab")),
            check: |app| {
                want(
                    app.model.assist.open
                        && !app.model.assist.evidence_tab
                        && app
                            .focus
                            .focused()
                            .is_some_and(|id| id.0 == "AssistOpinionItem"),
                    "return from evidence restores focus to the request link",
                )?;
                Ok("focus returns to the older request".into())
            },
            settle: 550,
            early: false,
        },
        Step {
            name: "assist-question",
            act: |app, cx| {
                app.click(cx, id("AssistPromptField"));
                app.press_key(cx, KeyName::Char('a'), CTRL);
                app.type_text(cx, QUESTION);
                review_with_ctrl_enter(app, cx, id("AssistPromptField"));
            },
            check: |app| {
                if let Some(error) = app.script_review_shortcut_error {
                    return Err(error.into());
                }
                want(
                    question_field(app) == QUESTION,
                    "preview keeps the typed question",
                )?;
                preview(app)
            },
            settle: 1550,
            early: false,
        },
        Step {
            name: "assist-dont-send",
            act: assist_click::<6>,
            check: |app| {
                want(
                    app.model.assist.dialog.is_none() && outbox_count(app) == 2,
                    "declining a preview neither sends nor records a request",
                )?;
                want(
                    question_field(app) == QUESTION,
                    "Don't send keeps the typed question",
                )?;
                Ok("question kept; outbox still has two requests".into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "assist-open-unarmed-preview",
            act: |app, cx| {
                app.click(cx, id("AssistPromptField"));
                app.press_key(cx, KeyName::Enter, NONE);
            },
            check: preview,
            settle: 100,
            early: false,
        },
        Step {
            name: "assist-preview-not-armed",
            act: |app, cx| {
                if !app
                    .ctl(id("DialogPrimaryButton"))
                    .is_some_and(|button| button.disabled)
                {
                    app.note = "approval was already armed or missing".into();
                }
                app.activate(cx, id("DialogPrimaryButton"));
            },
            check: |app| {
                preview(app)?;
                want(
                    app.note != "approval was already armed or missing"
                        && outbox_count(app) == 2
                        && question_field(app) == QUESTION,
                    "an early Send leaves the question and outbox as they were",
                )?;
                Ok("Send is disabled and the outbox is unchanged".into())
            },
            settle: 100,
            early: false,
        },
        Step {
            name: "assist-offline-preview",
            act: nothing,
            check: preview,
            settle: 700,
            early: false,
        },
        Step {
            name: "assist-offline",
            act: assist_click::<4>,
            check: |app| {
                let a = &app.model.assist;
                want(
                    matches!(
                        a.pane.state(&a.settings),
                        PaneState::Failed(FailReason::Offline { .. })
                    ),
                    a.pane.state_text(&a.settings),
                )?;
                want(
                    app.model.flow.leftovers.phase() == LeftoversPhase::Review,
                    "the scan stays available",
                )?;
                want(
                    question_field(app) == QUESTION,
                    "an offline request keeps its draft",
                )?;
                Ok(a.pane.state_text(&a.settings))
            },
            settle: 850,
            early: false,
        },
        Step {
            name: "assist-failure-retry",
            act: |app, cx| {
                app.view
                    .assist
                    .prompt(crate::screens::assist::PROMPT)
                    .field
                    .set_text("another draft");
                app.activate(cx, Id("AssistRetry", 3));
            },
            check: |app| {
                want(
                    question_field(app) == QUESTION
                        && app.model.assist.dialog.is_none()
                        && outbox_count(app) == 3,
                    "Edit and retry restores the original question without dispatch",
                )?;
                focus_is(app, id("AssistPromptField"))?;
                Ok("original question restored for a fresh preview".into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "assist-result-history",
            act: |app, cx| app.activate(cx, Id("AssistResultHistory", 3)),
            check: |app| {
                let a = &app.model.assist;
                let entry = a
                    .entry
                    .and_then(|n| a.entries.get(n))
                    .ok_or("no linked attempt")?;
                want(
                    entry.outcome == Some(purge_assist::Delivery::Offline)
                        && entry.body.contains(QUESTION),
                    "result opens the exact failed attempt",
                )?;
                has(app, "OutboxUtc")?;
                Ok("linked history shows the failed attempt and its exact UTC time".into())
            },
            settle: 900,
            early: true,
        },
        Step {
            name: "assist-result-history-close",
            act: assist_click::<6>,
            check: |app| {
                want(app.model.assist.dialog.is_none(), "history entry dismissed")?;
                Ok("returned to review".into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "assist-outbox",
            act: assist_click::<7>,
            check: |app| {
                has(app, "OutboxList")?;
                want(
                    app.model.assist.entries.len() == 3,
                    "three attempted requests recorded",
                )?;
                let outcomes = app.model.assist.entries.iter().map(|entry| entry.outcome);
                want(
                    outcomes.eq([
                        Some(purge_assist::Delivery::Offline),
                        Some(purge_assist::Delivery::Answered),
                        Some(purge_assist::Delivery::Answered),
                    ]),
                    "the request history keeps each attempt's outcome",
                )?;
                Ok("three entries".into())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "assist-outbox-entry",
            act: |app, cx| {
                app.click(cx, Id("OutboxEntry", 3));
            },
            check: |app| {
                let shown = app
                    .ctl(id("AssistPreviewText"))
                    .ok_or("no body for the outbox entry")?;
                want(
                    shown.label == app.note,
                    "the oldest entry matches the original preview",
                )?;
                Ok(format!("{} matching bytes", shown.label.len()))
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "assist-outbox-copy-failure",
            act: field_input::copy_failure::<false>,
            check: field_input::copy_failed::<false>,
            settle: 250,
            early: false,
        },
        Step {
            name: "assist-outbox-repeated-copy-failure",
            act: field_input::copy_failure::<false>,
            check: |app| {
                field_input::live_copy_warning(app, "Still could not copy.")?;
                Ok("the repeated failure changes the live status".into())
            },
            settle: 250,
            early: false,
        },
        Step {
            name: "assist-outbox-clear-copy-warning",
            act: |app, cx| {
                app.script_clipboard_ok = true;
                app.activate(cx, id("ClearOutboxButton"));
            },
            check: |app| {
                want(
                    matches!(
                        app.model.assist.dialog,
                        Some(crate::link::assist::Dialog::ClearOutbox)
                    ),
                    "Clear outbox confirmation opened from the entry",
                )?;
                want(
                    app.ctl(id("AssistCopyFailed")).is_none()
                        && app.view.assist.copy_warning.is_none(),
                    "copy warning leaked into Clear outbox",
                )?;
                Ok("Clear outbox has no stale warning".into())
            },
            settle: 250,
            early: false,
        },
        Step {
            name: "assist-outbox-cancel-clear",
            act: |app, cx| app.press_key(cx, KeyName::Escape, NONE),
            check: |app| {
                has(app, "OutboxList")?;
                Ok("request history kept".into())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "assist-online-settings",
            act: |app, cx| {
                assist_click::<6>(app, cx);
                app.click(cx, id("NavSettings"));
            },
            check: |app| {
                has_id(
                    app,
                    crate::screens::section_id(crate::screens::ASSISTANT_SECTION),
                )?;
                Ok("Settings".into())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "assist-off-before-consent",
            act: assist_click::<0>,
            check: |app| {
                has(app, "AssistModeOff")?;
                Ok("mode controls".into())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "assist-disable",
            act: assist_click::<8>,
            check: |app| {
                want(
                    app.model.assist.settings.mode() == AssistMode::Off,
                    "Off before requesting consent",
                )?;
                Ok("Off".into())
            },
            settle: 350,
            early: false,
        },
        Step {
            name: "assist-normal-provider-picker",
            act: |app, cx| {
                contrast(app, cx, false);
                app.click(cx, id("AssistServiceBox"));
            },
            check: |app| {
                want(!app.hc, "normal palette")?;
                has(app, "AssistPickerQuery")?;
                Ok("provider picker in the normal palette".into())
            },
            settle: 320,
            early: false,
        },
        Step {
            name: "assist-online-provider-filter",
            act: |app, cx| {
                app.type_text(cx, "openai");
            },
            check: |app| {
                has_id(app, Id("AssistProvider", 3))?;
                Ok("OpenAI appears in the filtered list".into())
            },
            settle: 280,
            early: false,
        },
        Step {
            name: "assist-online-editor",
            act: |app, cx| {
                app.press_key(cx, KeyName::Tab, NONE);
                app.press_key(cx, KeyName::Enter, NONE);
            },
            check: |app| {
                has(app, "AssistKeyField")?;
                want(
                    app.model.assist.settings.mode() == AssistMode::Off,
                    "draft leaves mode Off",
                )?;
                Ok("compatible service draft; no credentials entered".into())
            },
            settle: 360,
            early: false,
        },
        Step {
            name: "assist-ime-focus-key",
            act: |app, _| {
                app.focus.focus(id("AssistKeyField"));
            },
            check: |app| {
                ime_focus_is(app, id("AssistKeyField"), true)?;
                Ok("IME is enabled while the masked credential field has focus".into())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "assist-address-clears-draft-key",
            act: |app, cx| {
                app.click(cx, id("AssistKeyField"));
                app.type_text(cx, "sample-key-fixture");
                app.click(cx, id("AssistAddressField"));
                app.press_key(cx, KeyName::End, NONE);
                app.type_text(cx, "/alternate");
            },
            check: |app| {
                ime_focus_is(app, id("AssistAddressField"), true)?;
                want(
                    app.view.assist.text(crate::screens::assist::KEY).is_empty()
                        && app.model.assist.message.as_deref()
                            == Some(purge_ui_model::assist::text::DRAFT_KEY_CLEARED),
                    "changing the address clears the key and explains why",
                )?;
                Ok("draft key cleared".into())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "assist-address-undo-keeps-key-cleared",
            act: |app, cx| app.press_key(cx, KeyName::Char('z'), CTRL),
            check: |app| {
                want(
                    app.view.assist.text(crate::screens::assist::ADDRESS)
                        == "https://api.openai.com/v1"
                        && app.view.assist.text(crate::screens::assist::KEY).is_empty(),
                    "undo restores the address and leaves the key empty",
                )?;
                Ok("address restored by Undo".into())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "assist-model-driven-settings-exit-clears-key",
            act: |app, cx| {
                app.click(cx, id("AssistKeyField"));
                app.type_text(cx, "sample-key-fixture");
                if !app.view.assist.text(crate::screens::assist::KEY).is_empty() {
                    app.note = "typed draft key".into();
                }
                app.model.page = Page::Programs;
                app.pump(cx);
                app.go(Page::Settings);
                app.model.assist.scroll_to_settings = true;
                app.view.assist.reveal_settings = false;
            },
            check: |app| {
                want(
                    app.note == "typed draft key"
                        && app.view.assist.text(crate::screens::assist::KEY).is_empty(),
                    "model navigation clears a typed key before Settings returns",
                )?;
                Ok("draft key cleared on model navigation".into())
            },
            settle: 420,
            early: false,
        },
        Step {
            name: "assist-discovery-consent",
            act: |app, cx| app.activate(cx, id("AssistLoadModels")),
            check: |app| {
                want(
                    label_of(app, "AssistTestPreview").contains("empty (0 bytes)"),
                    "empty model-list body disclosed",
                )?;
                want(
                    label_of(app, "AssistDestination").contains("https://api.openai.com/v1"),
                    "draft destination disclosed",
                )?;
                want(outbox_count(app) == 3, "no request yet")?;
                Ok("online discovery requires a separate approval".into())
            },
            settle: 420,
            early: false,
        },
        Step {
            name: "assist-discovery-cancel",
            act: |app, cx| app.press_key(cx, KeyName::Escape, NONE),
            check: |app| {
                want(
                    app.model.assist.editor.is_some() && outbox_count(app) == 3,
                    "draft stays open",
                )?;
                Ok("catalogue request cancelled".into())
            },
            settle: 260,
            early: false,
        },
        Step {
            name: "assist-online-consent",
            act: |app, _| {
                app.focus.focus(id("AssistModelBox"));
                app.focus.key_used();
            },
            check: |app| {
                has(app, "AssistModelBox")?;
                Ok("model ID reachable by keyboard in the online editor".into())
            },
            settle: 360,
            early: false,
        },
        Step {
            name: "assist-online-approval",
            act: |app, cx| {
                app.type_text(cx, "sample-model");
                app.press_key(cx, KeyName::Enter, NONE);
            },
            check: |app| {
                want(
                    label_of(app, "AssistDestination").contains("https://api.openai.com/v1")
                        && app.model.assist.settings.mode() == AssistMode::Off,
                    "active mode still Off",
                )?;
                Ok("save requires consent for the online destination".into())
            },
            settle: 450,
            early: false,
        },
        Step {
            name: "assist-online-cancel",
            act: |app, cx| app.press_key(cx, KeyName::Escape, NONE),
            check: |app| {
                let a = &app.model.assist;
                want(
                    a.dialog.is_none()
                        && a.editor.is_some()
                        && a.settings.endpoints().len() == 1
                        && a.settings.mode() == AssistMode::Off,
                    "cancellation keeps old record and unsaved draft",
                )?;
                Ok("previous configuration intact".into())
            },
            settle: 270,
            early: false,
        },
        Step {
            name: "assist-online-reapprove",
            act: |app, cx| app.activate(cx, id("AssistUse")),
            check: |app| {
                has(app, "DialogPrimaryButton")?;
                Ok("asks again after cancellation".into())
            },
            settle: 450,
            early: false,
        },
        Step {
            name: "assist-online-save",
            act: assist_click::<4>,
            check: |app| {
                let a = &app.model.assist;
                want(
                    a.ready()
                        .is_some_and(|r| r.reach == purge_ui_model::assist::Reach::Online)
                        && a.editor.is_none()
                        && outbox_count(app) == 3,
                    "service activated with no sends",
                )?;
                Ok("consent saved and service active".into())
            },
            settle: 350,
            early: false,
        },
        Step {
            name: "assist-cli-picker",
            act: |app, cx| {
                app.activate(cx, id("AssistServiceBox"));
                app.type_text(cx, "Codex");
            },
            check: |app| {
                has_id(app, Id("AssistProvider", 13))?;
                Ok("Codex fixture provider is available".into())
            },
            settle: 350,
            early: false,
        },
        Step {
            name: "assist-cli-editor",
            act: |app, cx| app.activate(cx, Id("AssistProvider", 13)),
            check: |app| {
                has(app, "AssistCheckCli")?;
                Ok("Codex model override is ready for discovery".into())
            },
            settle: 350,
            early: false,
        },
        Step {
            name: "assist-cli-model-approval",
            act: |app, cx| {
                address(app, cx, r"c:\sample\codex.exe");
                app.activate(cx, id("AssistCheckCli"));
            },
            check: |app| {
                let program = label_of(app, "AssistDestination");
                let preview = label_of(app, "AssistTestPreview");
                let count = outbox_count(app);
                want(
                    program.contains(r"c:\sample\codex.exe")
                        && preview.contains("debug models --bundled")
                        && count == 3,
                    format!(
                        "expected an unapproved CLI preview, saw {program:?}, {preview:?} and {count} history entries"
                    ),
                )?;
                Ok("sample CLI discovery awaits approval".into())
            },
            settle: 450,
            early: false,
        },
        Step {
            name: "assist-cli-models-loaded",
            act: assist_click::<4>,
            check: |app| {
                want(
                    app.view.assist.model_combo.suggestions() == ["fake-model", "fake-model-large"]
                        && label_of(app, "AssistCatalogueState").contains("type any model ID"),
                    "the CLI list reaches the editable combo",
                )?;
                let entries = app.model.assist.outbox.as_ref().unwrap().entries().unwrap();
                want(
                    entries.len() == 4 && entries[0].kind == "models" && entries[0].body.is_empty(),
                    "Request history records discovery with an empty body",
                )?;
                Ok("fake CLI models shown and discovery recorded".into())
            },
            settle: 650,
            early: true,
        },
        Step {
            name: "assist-cli-model-choice-and-manual-id",
            act: |app, cx| {
                let area = app.view.assist.model_area;
                let arrow = app.view.assist.model_combo.arrow_rect(area);
                app.click_at(cx, arrow.cx(), arrow.cy());
                app.press_key(cx, KeyName::Down, NONE);
                app.press_key(cx, KeyName::Enter, NONE);
                if app
                    .view
                    .assist
                    .text(crate::screens::assist::MODEL)
                    .starts_with("fake-model")
                {
                    app.press_key(cx, KeyName::Char('a'), CTRL);
                    app.type_text(cx, "custom-codex-model");
                }
            },
            check: |app| {
                want(
                    app.view.assist.text(crate::screens::assist::MODEL) == "custom-codex-model",
                    "a suggested model can be picked and replaced with a typed ID",
                )?;
                Ok("the dropdown and free typing both work".into())
            },
            settle: 350,
            early: false,
        },
        Step {
            name: "assist-cli-cancel-editor",
            act: |app, cx| app.activate(cx, id("AssistEditorCancel")),
            check: |app| {
                want(
                    app.model.assist.editor.is_none(),
                    "sample CLI draft is closed",
                )?;
                Ok("active service unchanged".into())
            },
            settle: 350,
            early: false,
        },
        Step {
            name: "assist-answer-preview",
            act: |app, cx| {
                app.activate(cx, id("AssistReturn"));
            },
            check: |app| {
                want(
                    app.model.flow.leftovers.phase() == LeftoversPhase::Review,
                    "the saved scan remains available after setup",
                )?;
                Ok("returned to the same scan".into())
            },
            settle: 550,
            early: false,
        },
        Step {
            name: "assist-explain-item",
            act: context_copy::explain_item,
            check: preview,
            settle: 1600,
            early: false,
        },
        Step {
            name: "assist-explanation-received",
            act: assist_click::<4>,
            check: |app| {
                let a = &app.model.assist;
                want(
                    a.results.last().is_some_and(|r| {
                        r.cards
                            .clone()
                            .any(|i| matches!(a.pane.cards().get(i), Some(Card::Answer { .. })))
                    }),
                    "the explanation reached its own answer card",
                )?;
                Ok("answer grouped with its request".into())
            },
            settle: 2000,
            early: false,
        },
        Step {
            name: "assist-second-answer-preview",
            act: context_copy::explain_item,
            check: preview,
            settle: 1600,
            early: false,
        },
        Step {
            name: "assist-second-answer-received",
            act: assist_click::<4>,
            check: |app| {
                let cards = app.model.assist.pane.cards();
                want(
                    cards
                        .iter()
                        .filter(|card| matches!(card, Card::Answer { .. }))
                        .count()
                        >= 2,
                    "the fixture did not receive two distinct answer cards",
                )?;
                Ok("two answers are available to switch between".into())
            },
            settle: 2000,
            early: false,
        },
        Step {
            name: "assist-read-full-answer",
            act: |app, cx| {
                if let Some(control) = app
                    .ctls
                    .iter()
                    .rev()
                    .find(|c| c.id.0 == "AssistReadAnswer")
                    .map(|c| c.id)
                {
                    app.activate(cx, control);
                }
            },
            check: |app| {
                want(
                    label_of(app, "AssistFullAnswer").contains("while the program was installed")
                        && label_of(app, "AssistAnswerLabel").contains("unchecked by Purge"),
                    "full answer includes the closing sentence and an unchecked label",
                )?;
                has(app, "AssistCopyAnswer")?;
                Ok("full answer and its copy action are available".into())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "assist-copy-answer-failure",
            act: field_input::copy_failure::<true>,
            check: field_input::copy_failed::<true>,
            settle: 250,
            early: false,
        },
        Step {
            name: "assist-copy-answer-retry",
            act: |app, cx| {
                app.script_clipboard_ok = true;
                app.click(cx, id("AssistCopyAnswer"));
            },
            check: |app| {
                want(
                    app.ctl(id("AssistCopyFailed")).is_none(),
                    "retry clears the failure",
                )?;
                want(
                    app.script_copied_body.as_deref() == Some(&label_of(app, "AssistFullAnswer")),
                    "the clipboard writer received the full answer",
                )?;
                Ok("the retry copied the full answer".into())
            },
            settle: 250,
            early: false,
        },
        Step {
            name: "assist-copy-answer-selection",
            act: |app, cx| {
                app.note = context_copy::select_answer(app, cx)
                    .err()
                    .unwrap_or_default();
            },
            check: |app| {
                want(app.note.is_empty(), &app.note)?;
                Ok("copied the selected answer text by key and menu".into())
            },
            settle: 250,
            early: false,
        },
        Step {
            name: "assist-selection-clipboard-failure",
            act: |app, cx| {
                app.script_copied_body = None;
                app.script_clipboard_ok = false;
                app.press_key(cx, KeyName::Char('c'), CTRL);
                app.script_clipboard_ok = true;
            },
            check: |app| {
                want(
                    app.script_copied_body.is_none() && app.ctl(id("AssistCopyFailed")).is_some(),
                    "a failed selection copy had no warning or wrote to the clipboard",
                )?;
                Ok("selection copy failure was reported".into())
            },
            settle: 250,
            early: false,
        },
        Step {
            name: "assist-selection-clears-on-other-answer",
            act: |app, cx| {
                app.note = context_copy::other_answer(app, cx)
                    .err()
                    .unwrap_or_default();
            },
            check: |app| {
                want(app.note.is_empty(), &app.note)?;
                want(
                    app.view.assist.body_area.is_some() && !app.view.assist.body.has_selection(),
                    "selection carried over to the next answer",
                )?;
                Ok("the next answer opened with no selection".into())
            },
            settle: 250,
            early: false,
        },
        Step {
            name: "assist-answer-close",
            act: assist_click::<6>,
            check: |app| {
                want(
                    app.model.assist.dialog.is_none(),
                    "the Answer Close button did not dismiss the dialog",
                )?;
                Ok("the Answer Close button returned to the cards".into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "assist-answer-reopen-before-scan-change",
            act: |app, cx| {
                if let Some(control) = app.ctls.iter().find(|c| c.id.0 == "AssistReadAnswer") {
                    app.activate(cx, control.id);
                }
            },
            check: |app| {
                want(
                    matches!(
                        app.model.assist.dialog,
                        Some(crate::link::assist::Dialog::Answer { .. })
                    ) && app.view.assist.body_area.is_some(),
                    "no answer to invalidate on a scan change",
                )?;
                Ok("the answer is open again".into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "assist-answer-scan-change",
            act: |app, cx| {
                app.note = context_copy::answer_scan_changed(app, cx)
                    .err()
                    .unwrap_or_default();
            },
            check: |app| {
                want(app.note.is_empty(), &app.note)?;
                want(app.model.assist.dialog.is_none(), "full answer closed")?;
                Ok("changing scan closed the old answer and blocked a stale copy".into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "assist-typed-item-retry-preview",
            act: |app, _| {
                let a = &mut app.model.assist;
                if let Some(item) = app.model.flow.leftovers.selected().copied() {
                    a.requests.extend(a.pane.ask_item_question(
                        &item,
                        "Path: why keep this?",
                        &a.settings,
                    ));
                }
            },
            check: |app| {
                preview(app)?;
                let Some(crate::link::assist::Dialog::Preview { summary, .. }) =
                    &app.model.assist.dialog
                else {
                    return Err("No item question preview".into());
                };
                want(
                    summary.question.as_deref().is_some_and(|question| {
                        question.starts_with("About item ")
                            && question.ends_with(": Path: why keep this?")
                    }),
                    "the approved question includes the shared item ID and the user's exact wording",
                )?;
                Ok("item scope is included in the approved question".into())
            },
            settle: 1550,
            early: false,
        },
        Step {
            name: "assist-typed-item-offline",
            act: assist_click::<4>,
            check: |app| {
                want(
                    matches!(
                        app.model.assist.results.last().map(|r| &r.stage),
                        Some(crate::link::assist::RequestStage::Failed(
                            FailReason::Offline { .. }
                        ))
                    ),
                    "the item question ran through the sample provider",
                )?;
                Ok("item question remains available after delivery failure".into())
            },
            settle: 850,
            early: false,
        },
        Step {
            name: "assist-typed-item-retry",
            act: |app, cx| {
                app.activate(cx, Id("AssistRetry", app.model.assist.results.len() as u32));
            },
            check: |app| {
                use purge_ui_model::assist::Task;
                let a = &app.model.assist;
                let source = a.results.last().and_then(|r| r.retry.as_ref());
                let Some(Task::Ask {
                    item: Some(item), ..
                }) = source
                else {
                    return Err("No item target for retry".into());
                };
                want(
                    a.evidence_tab
                        && a.item_question == Some(*item)
                        && app.model.flow.leftovers.selected() == Some(item)
                        && app.view.assist.text(crate::screens::assist::ITEM_PROMPT)
                            == "Path: why keep this?"
                        && a.dialog.is_none(),
                    "retry restores the exact item and unprefixed draft",
                )?;
                Ok("item and original question restored for editing".into())
            },
            settle: 600,
            early: false,
        },
    ]
}

fn assist_service_conflict_steps() -> Vec<Step> {
    use crate::link::assist::{ServiceSave, ServiceSaveError};
    use purge_ui_model::assist::{AssistSettings, Preset, text};

    fn stale_result(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, mut latest: AssistSettings) {
        latest.advance_revision();
        let (tx, result) = std::sync::mpsc::channel();
        tx.send(Err(ServiceSaveError::Stale(Box::new(latest))))
            .ok()
            .unwrap();
        let a = &mut app.model.assist;
        a.saving = true;
        a.service_save = Some(ServiceSave {
            generation: a.editor_generation,
            close_editor: true,
            reset: false,
            result,
        });
        app.pump(cx);
    }

    fn visible_label(app: &PurgeApp, control: &'static str, label: &str) -> Result<(), String> {
        let c = app
            .ctl(id(control))
            .ok_or_else(|| format!("no control {control}"))?;
        want(
            c.rect.w > 0.0 && c.rect.h > 0.0 && c.label == label,
            format!("{control} should show {label}, got {}", c.label),
        )
    }

    vec![
        Step {
            name: "assist-service-conflict-reapply",
            act: |app, cx| {
                app.go(Page::Settings);
                let settings = &mut app.model.assist.settings;
                let id = settings.add_preset(Preset::Ollama);
                settings.set_name(id, "Draft Ollama");
                settings.set_model(id, "draft-model");
                app.edit_saved_service(id, false);

                let mut latest = app.model.assist.settings.clone();
                latest.set_name(id, "Saved Ollama");
                latest.set_model(id, "saved-model");
                stale_result(app, cx, latest);
            },
            check: |app| {
                let a = &app.model.assist;
                want(
                    !a.saving && a.service_save.is_none() && a.editor.is_some(),
                    "stale worker result should leave the editor open",
                )?;
                want(
                    app.view.assist.text(crate::screens::assist::NAME) == "Draft Ollama"
                        && app.view.assist.text(crate::screens::assist::MODEL) == "draft-model",
                    "draft name and model should stay in the fields",
                )?;
                visible_label(app, "AssistDraftNotice", text::DRAFT_SETTINGS_CHANGED)?;
                visible_label(
                    app,
                    "AssistStoredService",
                    "Saved service: Saved Ollama · http://127.0.0.1:11434 · saved-model · On this PC · Ready",
                )?;
                visible_label(app, "AssistUse", "Reapply and use")?;
                visible_label(app, "AssistEditorCancel", "Discard")?;
                want(
                    app.ctl(id("Toast")).is_some_and(|c| {
                        matches!(c.role, Role::Live) && c.label == text::DRAFT_SETTINGS_CHANGED
                    }),
                    "the current editor's conflict must be announced by a live toast",
                )?;
                Ok("stale worker result keeps the draft and shows the saved values, Reapply and use, and Discard".into())
            },
            settle: 450,
            early: false,
        },
        Step {
            name: "assist-service-conflict-save-as-new",
            act: |app, cx| {
                if let Some(editor) = &app.model.assist.editor {
                    let mut latest = app.model.assist.settings.clone();
                    latest.remove_endpoint(editor.original.id);
                    stale_result(app, cx, latest);
                }
            },
            check: |app| {
                visible_label(app, "AssistDraftNotice", text::DRAFT_SERVICE_REMOVED)?;
                want(
                    app.ctl(id("AssistStoredService")).is_none(),
                    "a removed service has no stored values",
                )?;
                visible_label(app, "AssistUse", "Save as new")?;
                visible_label(app, "AssistEditorCancel", "Discard")?;
                Ok("a removed service offers Save as new and Discard".into())
            },
            settle: 450,
            early: false,
        },
        Step {
            name: "assist-service-conflict-discard",
            act: |app, cx| {
                app.click(cx, id("AssistEditorCancel"));
            },
            check: |app| {
                want(
                    app.model.assist.editor.is_none(),
                    "Discard should close the draft",
                )?;
                has(app, "AssistServiceBox")?;
                Ok("Discard returns to saved services".into())
            },
            settle: 350,
            early: false,
        },
    ]
}

// ---- Programs step 3 (docs/DESIGN_1_0.md, "Programs and scan intake"; mockup rev 4) ----------------

/// Back to the plain Apps list: Programs, no search, no filter, nothing ticked, the List view.
fn plain_programs(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
    app.press_key(cx, KeyName::Char('1'), CTRL);
    app.view.menu = None;
    app.view.footprint = false;
    app.view.search.clear();
    app.model.programs.clear_filters();
    app.model.programs.with_sel(|s| s.clear());
    app.view.list.jump_top();
}

/// The control's label, or "" when the last frame declared none.
fn said(app: &PurgeApp, i: Id) -> String {
    app.ctl(i).map(|c| c.label.clone()).unwrap_or_default()
}

/// A file dragged over the window and dropped, as the host sends it (TK-13).
fn drop_files(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, paths: &[&str]) {
    for p in paths {
        app.event(cx, Event::FileHovered(std::path::PathBuf::from(p)));
    }
    for p in paths {
        app.event(cx, Event::FileDropped(std::path::PathBuf::from(p)));
    }
}

fn programs_step3_steps() -> Vec<Step> {
    use crate::view::{MenuKind, ProgramsModal};
    use purge_ui_model::programs::ChipTone;
    vec![
        Step {
            name: "p3-header",
            act: plain_programs,
            check: |app| {
                // The statistics: apps and size, quarantine (a link to History), reclaimable.
                let summary = said(app, id("Summary"));
                want(
                    summary.contains(" apps \u{b7} ") && summary.contains("in quarantine"),
                    format!("the statistics say {summary:?}"),
                )?;
                let q = app.ctl(id("StatQuarantine")).ok_or("no StatQuarantine")?;
                want(q.role == Role::Link, "the quarantine statistic is a link")?;
                // Nothing ticked: "Uninstall", disabled, and no selection link.
                let u = app.ctl(id("UninstallButton")).ok_or("no UninstallButton")?;
                want(
                    u.label == "Uninstall" && u.disabled,
                    format!(
                        "Uninstall with nothing ticked: {:?} {}",
                        u.label, u.disabled
                    ),
                )?;
                want(app.ctl(id("SelectionLink")).is_none(), "no selection link")?;
                let more = app.ctl(crate::screens::MORE).ok_or("no More")?;
                want(more.label == "More commands", "More is named")?;
                Ok(summary)
            },
            settle: 900,
            early: false,
        },
        Step {
            name: "p3-tab-counts-are-the-lists",
            act: |app, _| {
                // Each tab's count is what its list shows (UI_TODO 3).
                let mut out = Vec::new();
                for t in Tab::ALL {
                    let count = app.model.programs.count(t);
                    app.model.programs.set_tab(t);
                    out.push(format!(
                        "{}:{}={}",
                        t.title(),
                        count,
                        app.model.programs.rows.len()
                    ));
                }
                app.model.programs.set_tab(Tab::Apps);
                app.note = out.join(" ");
            },
            check: |app| {
                let bad: Vec<&str> = app
                    .note
                    .split(' ')
                    .filter(|p| {
                        let (_, nums) = p.split_once(':').unwrap_or_default();
                        let (a, b) = nums.split_once('=').unwrap_or_default();
                        a != b
                    })
                    .collect();
                want(bad.is_empty(), format!("counts and lists differ: {bad:?}"))?;
                // The tab's name is its title alone (the count is its description, TK-10).
                want(said(app, id("TabApps")) == "Apps", "the tab is named Apps")?;
                Ok(app.note.clone())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "p3-needs-attention",
            act: plain_programs,
            check: |app| {
                let label = said(app, id("AttnLabel"));
                want(
                    label.starts_with("Needs attention \u{b7} "),
                    format!("the group's label is {label:?}"),
                )?;
                let names: Vec<String> = app
                    .ctls
                    .iter()
                    .filter(|c| c.id.0 == "RemovedName")
                    .map(|c| c.label.clone())
                    .collect();
                want(
                    names.iter().any(|n| n == "Notion") && names.iter().any(|n| n == "Slack"),
                    format!("the removed rows: {names:?}"),
                )?;
                want(
                    app.ctls
                        .iter()
                        .any(|c| c.id.0 == "RemovedDismiss" && c.label == "Dismiss Slack"),
                    "Slack's Dismiss is named",
                )?;
                let all = said(app, id("AllAppsLabel"));
                want(
                    all.starts_with("All apps \u{b7} "),
                    format!("the list's label is {all:?}"),
                )?;
                Ok(format!("{label}; {}", names.join(", ")))
            },
            settle: 900,
            early: false,
        },
        Step {
            name: "p3-needs-attention-plain-list-only",
            act: |app, cx| retype_search(app, cx, "a"),
            check: |app| {
                want(
                    app.ctl(id("AttnLabel")).is_none(),
                    "no group while a search is on",
                )?;
                // The tab's count is the list's own predicate under a search too (UI_TODO 3).
                let pr = &app.model.programs;
                want(
                    pr.count(Tab::Apps) == pr.rows.len(),
                    format!(
                        "Apps says {} for {} rows",
                        pr.count(Tab::Apps),
                        pr.rows.len()
                    ),
                )?;
                let all = said(app, id("AllAppsLabel"));
                want(all.contains(" of "), format!("the list's label is {all:?}"))?;
                Ok(all)
            },
            settle: 600,
            early: false,
        },
        page_step("p3-reset-filter-before-selecting", plain_programs),
        Step {
            name: "p3-hidden-by-filter",
            act: |app, cx| {
                click_row_adding(app, cx, 0);
                click_row_adding(app, cx, 1);
                let pr = &app.model.programs;
                let first = pr.all[pr.rows[0]].name.clone();
                retype_search(app, cx, &first);
                refocus(app, cx);
            },
            check: |app| {
                let pr = &app.model.programs;
                want(
                    pr.page.ticked().len() == 2 && pr.page.hidden_count() == 1,
                    format!(
                        "ticked {} hidden {}",
                        pr.page.ticked().len(),
                        pr.page.hidden_count()
                    ),
                )?;
                let link = said(app, id("SelectionLink"));
                want(
                    link == "2 selected \u{b7} 1 hidden by filter",
                    format!("the link says {link:?}"),
                )?;
                let u = said(app, id("UninstallButton"));
                want(u == "Uninstall 2", format!("Uninstall says {u:?}"))?;
                Ok(link)
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "p3-selected-programs",
            act: |app, cx| {
                app.click(cx, id("SelectionLink"));
            },
            check: |app| {
                want(
                    matches!(app.view.pmodal, Some(ProgramsModal::Selected)),
                    "the dialog is open",
                )?;
                want(
                    said(app, id("DialogTitle")) == "Selected programs",
                    "its title",
                )?;
                want(
                    app.focus.focused() == Some(id("SelectedBack")),
                    format!("the keyboard is on Back, is on {:?}", app.focus.focused()),
                )?;
                let ticks = app.ctls.iter().filter(|c| c.id.0 == "SelectedTick").count();
                let hidden = app
                    .ctls
                    .iter()
                    .filter(|c| c.id.0 == "SelectedHidden")
                    .count();
                want(
                    ticks == 2 && hidden == 1,
                    format!("{ticks} rows, {hidden} hidden"),
                )?;
                // Nothing behind it is hit (a modal page).
                want(
                    app.ctls.iter().any(|c| c.id == id("TabApps") && !c.modal),
                    "the page is still drawn behind",
                )?;
                Ok(format!("{ticks} named, {hidden} hidden by filter"))
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "p3-selected-untick-recounts",
            act: |app, cx| {
                // Untick the hidden one: every count follows.
                let k = app
                    .ctls
                    .iter()
                    .find(|c| c.id.0 == "SelectedHidden")
                    .map(|c| c.id.1)
                    .unwrap_or(0);
                app.click(cx, Id("SelectedTick", k));
                app.press_key(cx, KeyName::Escape, NONE);
            },
            check: |app| {
                let pr = &app.model.programs;
                want(app.view.pmodal.is_none(), "Esc closed the dialog")?;
                want(
                    pr.page.ticked().len() == 1 && pr.page.hidden_count() == 0,
                    "one ticked, none hidden",
                )?;
                let link = said(app, id("SelectionLink"));
                want(link == "1 selected", format!("the link says {link:?}"))?;
                want(said(app, id("UninstallButton")) == "Uninstall", "Uninstall")?;
                want(
                    app.focus.focused() == Some(id("SelectionLink")),
                    format!("the keyboard is back, on {:?}", app.focus.focused()),
                )?;
                Ok(link)
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "p3-filter-menu",
            act: |app, cx| {
                plain_programs(app, cx);
                app.click(cx, crate::screens::FILTER);
                let rows: Vec<(String, bool, bool)> = app
                    .view
                    .menu
                    .as_ref()
                    .map(|m| {
                        m.menu
                            .items
                            .iter()
                            .map(|i| (i.label.clone(), i.checked, i.enabled))
                            .collect()
                    })
                    .unwrap_or_default();
                app.note = format!("{rows:?}");
                app.press_key(cx, KeyName::Escape, NONE);
                menu_pick(app, cx, crate::screens::FILTER, "32-bit only");
            },
            check: |app| {
                want(
                    app.note
                        .contains("(\"Would leave leftovers\", false, true)")
                        && app.note.contains("(\"Clear all\", false, false)"),
                    format!("the menu: {}", app.note),
                )?;
                let pr = &app.model.programs;
                want(pr.view.filters.only_32, "32-bit only is on")?;
                want(
                    said(app, crate::screens::FILTER) == "Filter \u{b7} 1",
                    "Filter says how many",
                )?;
                want(
                    app.ctl(id("AttnLabel")).is_none(),
                    "no group under a filter",
                )?;
                let again = menu_row_enabled_ref(app, "Clear all");
                Ok(format!("{} rows; Clear all {again}", pr.rows.len()))
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "p3-filter-clear-all",
            act: |app, cx| {
                menu_pick(app, cx, crate::screens::FILTER, "Clear all");
            },
            check: |app| {
                want(app.model.programs.view.filters.count() == 0, "no filter on")?;
                want(app.view.menu.is_none(), "the menu closed")?;
                Ok("cleared".to_string())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "p3-empty-state",
            act: |app, cx| {
                retype_search(app, cx, "zzzz");
            },
            check: |app| {
                want(
                    said(app, id("NoMatchText")) == "No matching programs",
                    "No matching programs",
                )?;
                has(app, "ClearFiltersButton")?;
                Ok(said(app, id("NoMatchHint")))
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "p3-clear-filters",
            act: |app, cx| {
                refocus(app, cx);
                app.click(cx, id("ClearFiltersButton"));
            },
            check: |app| {
                let pr = &app.model.programs;
                want(
                    pr.query.is_empty() && pr.tab == Tab::Apps,
                    "back to Apps, no search",
                )?;
                want(!pr.rows.is_empty(), "the rows are back")?;
                Ok(format!("{} rows", pr.rows.len()))
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "p3-rows",
            act: plain_programs,
            check: |app| {
                let l = &app.view.list;
                want(l.row_h == 44.0, format!("rows are {} high", l.row_h))?;
                let cols: Vec<f32> = (0..app.view.table.columns().len())
                    .map(|k| {
                        app.view
                            .table
                            .cell(mdshared_ui::gfx::Rect::new(0.0, 0.0, 0.0, 44.0), k)
                            .w
                    })
                    .collect();
                want(
                    cols.len() == 6
                        && cols[0] == 38.0
                        && cols[1] == 36.0
                        && cols[3] == 104.0
                        && cols[4] == 148.0
                        && cols[5] == 96.0,
                    format!("the columns are {cols:?}"),
                )?;
                let pr = &app.model.programs;
                let fox = pr
                    .all
                    .iter()
                    .find(|p| p.name.starts_with("Mozilla Firefox"))
                    .ok_or("no Firefox")?;
                want(
                    fox.chip.text == "~2.1 GB profile" && fox.chip.tone == ChipTone::Warn,
                    format!("Firefox's chip is {:?}", fox.chip),
                )?;
                let bars: Vec<f32> = pr.rows.iter().map(|i| pr.all[*i].bar).collect();
                let top = bars.iter().copied().fold(0.0, f32::max);
                want(
                    (top - 1.0).abs() < 0.001,
                    format!("the largest bar is {top}"),
                )?;
                Ok(format!("{} rows; chip {:?}", pr.rows.len(), fox.chip.text))
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "p3-tick-all",
            act: |app, cx| {
                app.click(cx, crate::screens::TICK_ALL);
                app.note = app.model.programs.sel().len().to_string();
                app.click(cx, crate::screens::TICK_ALL);
            },
            check: |app| {
                let pr = &app.model.programs;
                want(
                    app.note == pr.rows.len().to_string(),
                    format!("the tick ticked {} of {}", app.note, pr.rows.len()),
                )?;
                want(pr.sel().is_empty(), "a second click unticks them")?;
                let t = app.ctl(crate::screens::TICK_ALL).ok_or("no tick")?;
                want(
                    t.label == "Select all in this list" && t.role == Role::Check(Some(false)),
                    format!("{:?} {:?}", t.label, t.role),
                )?;
                Ok(format!("{} ticked then none", app.note))
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "p3-row-tick-by-automation",
            act: |app, cx| {
                // The row's tick node ("Select <name>") toggles that row alone (UI_TODO 24).
                app.note.clear();
                let pr = &app.model.programs;
                let name = &pr.all[pr.rows[2]].name;
                let Some((_, node)) = program_identity::nodes(app, name) else {
                    app.note = format!("no tick for {name}");
                    return;
                };
                for _ in 0..2 {
                    app.event(
                        cx,
                        Event::Action(accesskit::ActionRequest {
                            action: accesskit::Action::Click,
                            target_tree: accesskit::TreeId::ROOT,
                            target_node: node,
                            data: None,
                        }),
                    );
                    app.note.push_str(&format!(
                        "{:?}",
                        app.model.programs.sel().iter().collect::<Vec<_>>()
                    ));
                }
            },
            check: |app| {
                want(app.note == "[2][]", format!("toggled twice: {}", app.note))?;
                Ok(app.note.clone())
            },
            settle: 400,
            early: false,
        },
        page_step("p3-filter-to-docker", |app, cx| {
            app.note.clear();
            retype_search(app, cx, "docker");
            refocus(app, cx);
        }),
        Step {
            name: "p3-details",
            act: |app, cx| click_row(app, cx, 0),
            check: |app| {
                let name = said(app, id("DName"));
                let pr = &app.model.programs;
                want(
                    name == "Docker Desktop",
                    format!(
                        "the pane shows {name:?} (query {:?}, tab {:?}, filters {}, rows {}, ticked {:?}, current {:?})",
                        pr.query,
                        pr.tab,
                        pr.view.filters.count(),
                        pr.rows.len(),
                        pr.sel().iter().collect::<Vec<_>>(),
                        pr.current()
                    ),
                )?;
                want(
                    said(app, id("DetailsCard")) == format!("Details of {name}"),
                    "the pane is named",
                )?;
                want(
                    said(app, id("DBasis")) == "from its record \u{b7} estimate",
                    "the basis",
                )?;
                let first = said(app, Id("DExpects", 0));
                want(
                    first.starts_with("Expected: Uninstaller removes program files, "),
                    format!("the first line says {first:?}"),
                )?;
                let second = said(app, Id("DExpects", 1));
                want(
                    second == "May stay: WSL disk image stays in AppData\\Local, 5.8 GB",
                    format!("the second line says {second:?}"),
                )?;
                let size = said(app, id("DSize"));
                want(
                    size.ends_with(" \u{b7} 64-bit"),
                    format!("Size says {size:?}"),
                )?;
                has(app, "DFolderButton")?;
                has(app, "DMoreButton")?;
                Ok(first)
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "p3-detail-more-menu",
            act: |app, cx| {
                app.click(cx, crate::screens::DMORE);
                app.note = app
                    .view
                    .menu
                    .as_ref()
                    .filter(|m| m.kind == MenuKind::DetailMore)
                    .map(|m| {
                        m.menu
                            .items
                            .iter()
                            .map(|i| format!("{}|{}", i.label, i.icon))
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .unwrap_or_default();
                app.press_key(cx, KeyName::Escape, NONE);
            },
            check: |app| {
                let want_rows = format!(
                    "Look up on the web|{}, Copy uninstall command|{}, Force remove\u{2026}|{}",
                    mdshared_ui::glyph::GLOBE,
                    mdshared_ui::glyph::COPY,
                    mdshared_ui::glyph::WARN
                );
                want(app.note == want_rows, format!("the menu: {}", app.note))?;
                want(app.view.menu.is_none(), "Esc closed it")?;
                want(
                    app.focus.focused() == Some(crate::screens::DMORE),
                    "the keyboard is back on More",
                )?;
                Ok("three glyph rows".to_string())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "p3-footprint",
            act: |app, cx| {
                app.view.search.clear();
                app.model.programs.set_query("");
                app.click(cx, Id(crate::screens::VIEW_CHOICE, 2));
            },
            check: |app| {
                want(app.view.footprint, "the Footprint shows")?;
                let tiles: Vec<&str> = app
                    .ctls
                    .iter()
                    .filter(|c| c.id.0 == crate::screens::TILE)
                    .map(|c| c.label.as_str())
                    .collect();
                want(tiles.len() >= 3, format!("{} tiles", tiles.len()))?;
                want(
                    tiles.iter().all(|t| t.contains(", expected leftovers ")),
                    format!("the tiles' names: {tiles:?}"),
                )?;
                has(app, "FootprintLegend")?;
                want(
                    said(app, id("DWhereTitle")) == "Where it would be",
                    "the pane says where",
                )?;
                want(
                    said(app, Id("DWhere", 0)) == "AppData\\Local\\Docker\\wsl, 5.8 GB",
                    format!("the first place: {:?}", said(app, Id("DWhere", 0))),
                )?;
                Ok(format!("{} tiles; first {:?}", tiles.len(), tiles[0]))
            },
            settle: 900,
            early: false,
        },
        // The owner's preview findings (UI_TODO "User findings 2026-12-04" 9 to 11) are seen on
        // the dark Footprint: the hatched tiles' top edge and corners, and the legend under the
        // map whole inside its card, above the status strip.
        Step {
            name: "p3-footprint-dark",
            act: |app, cx| app.set_theme(cx, ThemeChoice::Dark),
            check: |app| {
                want(app.view.footprint && app.pal.dark, "the dark Footprint")?;
                let map = app.ctl(id("Footprint")).ok_or("no map")?.rect;
                let legend = app.ctl(id("FootprintLegend")).ok_or("no legend")?.rect;
                let strip = app.ctl(id("StatusLeft")).map(|c| c.rect.y);
                want(
                    legend.y >= map.bottom() && legend.bottom() <= map.bottom() + 8.0 + 30.0,
                    format!("the legend {legend:?} lies in its row under the map {map:?}"),
                )?;
                if let Some(top) = strip {
                    want(
                        legend.bottom() < top,
                        format!("the legend {legend:?} ends above the strip at {top}"),
                    )?;
                }
                want(
                    app.view.tiles.iter().any(|t| t.has_room()),
                    "the tiles are laid out",
                )?;
                Ok(format!("legend {legend:?}"))
            },
            settle: 900,
            early: false,
        },
        Step {
            name: "p3-footprint-light-again",
            act: |app, cx| app.set_theme(cx, ThemeChoice::Light),
            check: |app| want(!app.pal.dark, "Light again").map(|_| "Light".to_string()),
            settle: 400,
            early: false,
        },
        Step {
            name: "p3-footprint-tile-inspects",
            act: |app, cx| {
                app.note = format!("{:?}", app.model.programs.sel().iter().collect::<Vec<_>>());
                app.click(cx, Id(crate::screens::TILE, 0));
            },
            check: |app| {
                let pr = &app.model.programs;
                let first = app
                    .ctls
                    .iter()
                    .find(|c| c.id == Id(crate::screens::TILE, 0))
                    .ok_or("no tile")?;
                want(
                    first.role == Role::Item(true),
                    "the tile is the inspected one",
                )?;
                want(
                    format!("{:?}", pr.sel().iter().collect::<Vec<_>>()) == app.note,
                    "a tile ticks nothing",
                )?;
                Ok(said(app, id("DName")))
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "p3-footprint-arrows",
            act: |app, cx| {
                app.focus.focus(Id(crate::screens::TILE, 0));
                app.press_key(cx, KeyName::Right, NONE);
                app.note = format!("{:?}", app.focus.focused());
                app.press_key(cx, KeyName::Enter, NONE);
            },
            check: |app| {
                want(
                    app.note != format!("{:?}", Some(Id(crate::screens::TILE, 0))),
                    format!("Right moved the keyboard: {}", app.note),
                )?;
                let on = app.focus.focused().ok_or("nothing focused")?;
                let c = app.ctl(on).ok_or("no control")?;
                want(
                    c.role == Role::Item(true) || c.id == crate::screens::TILE_REST,
                    format!("Enter inspected it: {:?}", c.role),
                )?;
                Ok(app.note.clone())
            },
            settle: 600,
            early: false,
        },
        // Fix round 2: a tile too small for its words says them on keyboard focus, as an
        // icon-only control does (WCAG 1.4.13; the "N smaller programs" tile too).
        Step {
            name: "p3-footprint-small-tile-says-itself",
            act: |app, cx| {
                app.event(cx, Event::PointerMove { x: 2.0, y: 300.0 });
                // A tile with room that showed no words (`treemap::draw_tile` said so).
                let small = app
                    .view
                    .tiles
                    .iter()
                    .zip(&app.view.tiles_labelled)
                    .find(|(t, labelled)| t.has_room() && !**labelled)
                    .map(|(t, _)| crate::screens::tile_id(t));
                app.note = format!("{small:?}");
                if let Some(tid) = small {
                    app.focus.focus(tid);
                    app.focus.key_used();
                }
            },
            check: |app| {
                want(app.note != "None", "no tile too small for its words")?;
                let on = app.focus.focused().ok_or("nothing focused")?;
                let c = app.ctl(on).ok_or("no control")?;
                let tip = app.ctl(crate::screens::PAGE_TIP).ok_or_else(|| {
                    format!("no label beside the ringed small tile {:?}", c.label)
                })?;
                want(
                    !tip.label.is_empty()
                        && (on == crate::screens::TILE_REST || tip.label.contains(" \u{b7} ")),
                    format!("the label says {:?} for {:?}", tip.label, c.label),
                )?;
                Ok(tip.label.clone())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "p3-footprint-to-list",
            act: |app, cx| {
                app.click(cx, Id(crate::screens::VIEW_CHOICE, 1));
            },
            check: |app| {
                want(!app.view.footprint, "the list again")?;
                has(app, "AllAppsLabel").map(|()| "the list".to_string())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "p3-drop-overlay",
            act: |app, cx| {
                plain_programs(app, cx);
                app.event(
                    cx,
                    Event::FileHovered(std::path::PathBuf::from(crate::app::SAMPLE_LINK)),
                );
                app.note = format!(
                    "{} {:?}",
                    app.view.file_hover.is_hovering(),
                    app.view.drag_target
                );
            },
            // The drag stays over the window until this step's screenshot: the overlay (its
            // dashed frame, the emblem, the chip to the path and the Esc keycap) is in the shot,
            // to compare with the mockup's `.dropveil`. The next step cancels it.
            check: |app| {
                let want_note = format!(
                    "true {:?}",
                    Some((
                        "Process Explorer.lnk".to_string(),
                        Some(crate::app::SAMPLE_EXE.to_string())
                    ))
                );
                want(
                    app.note == want_note,
                    format!("the overlay named {}", app.note),
                )?;
                want(
                    app.view.file_hover.is_hovering() && app.view.pmodal.is_none(),
                    "the overlay is still up, nothing opened",
                )?;
                Ok("the overlay names the shortcut and its target".to_string())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "p3-drop-overlay-esc",
            act: |app, cx| {
                app.press_key(cx, KeyName::Escape, NONE);
                // The drag goes on after Escape: its drop lands nowhere.
                app.event(
                    cx,
                    Event::FileDropped(std::path::PathBuf::from(crate::app::SAMPLE_LINK)),
                );
            },
            check: |app| {
                want(!app.view.file_hover.is_hovering(), "Esc cancelled it")?;
                want(
                    app.view.pmodal.is_none() && app.view.dropped.is_empty(),
                    "nothing opened, the drop after Esc was not taken",
                )?;
                Ok("named and resolved, never run".to_string())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "p3-drop-sheet",
            act: |app, cx| {
                app.press_key(cx, KeyName::Char('3'), CTRL);
                drop_files(app, cx, &[crate::app::SAMPLE_LINK]);
            },
            check: |app| {
                want(
                    app.model.page == Page::Programs,
                    "the drop goes to Programs",
                )?;
                let p = app.drop_plan().ok_or("no sheet")?;
                want(
                    said(app, id("DialogTitle")) == "Review dropped shortcut",
                    "its heading",
                )?;
                want(
                    said(app, Id("SheetFact", 1))
                        == format!("Resolves to: {}", crate::app::SAMPLE_EXE),
                    format!("{:?}", said(app, Id("SheetFact", 1))),
                )?;
                want(
                    said(app, Id("SheetFact", 2))
                        == "Match: Portable program \u{b7} no registered uninstaller",
                    format!("{:?}", said(app, Id("SheetFact", 2))),
                )?;
                want(
                    p.folder.as_deref() == Some(r"D:\Portable\ProcessExplorer"),
                    "the folder to scan",
                )?;
                want(
                    enabled(app, "SheetPrimary"),
                    "Review scan target is offered",
                )?;
                want(
                    app.focus.focused() == Some(id("SheetCancel")),
                    format!("the keyboard is on Cancel, is on {:?}", app.focus.focused()),
                )?;
                want(app.model.flow.force.is_none(), "nothing opened yet")?;
                Ok(said(app, Id("SheetFact", 3)))
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "p3-drop-review-target",
            act: |app, cx| {
                app.click(cx, id("SheetPrimary"));
            },
            check: |app| {
                want(app.view.pmodal.is_none(), "the sheet closed")?;
                want(app.model.force_folder_open(), "the folder review is open")?;
                want(
                    app.view.force_path.text() == r"D:\Portable\ProcessExplorer",
                    format!("its field holds {:?}", app.view.force_path.text()),
                )?;
                want(
                    !app.model.flow.page.is_busy(),
                    "nothing runs before its box",
                )?;
                Ok("the forced review waits for its box".to_string())
            },
            settle: 800,
            early: false,
        },
        Step {
            name: "p3-drop-a-link",
            act: |app, cx| {
                app.press_key(cx, KeyName::Escape, NONE);
                drop_files(app, cx, &["https://example.com/"]);
            },
            check: |app| {
                let p = app.drop_plan().ok_or("no sheet")?;
                want(!p.can_continue(), "nothing goes on from a link")?;
                want(!enabled(app, "SheetPrimary"), "Review scan target waits")?;
                let why = said(app, id("SheetProblem"));
                want(
                    why.starts_with("This is a web link."),
                    format!("explained in place: {why:?}"),
                )?;
                want(app.model.flow.force.is_none(), "nothing opened")?;
                Ok(why)
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "p3-drop-two-items",
            act: |app, cx| {
                app.press_key(cx, KeyName::Escape, NONE);
                drop_files(app, cx, &[crate::app::SAMPLE_LINK, crate::app::SAMPLE_EXE]);
            },
            check: |app| {
                let p = app.drop_plan().ok_or("no sheet")?;
                want(!p.can_continue(), "two items: nothing goes on")?;
                let why = said(app, id("SheetProblem"));
                want(
                    why == "2 items were dropped. Drop one program, folder or shortcut at a time.",
                    format!("explained in place: {why:?}"),
                )?;
                Ok(why)
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "p3-drop-esc",
            act: |app, cx| app.press_key(cx, KeyName::Escape, NONE),
            check: |app| {
                want(
                    app.view.pmodal.is_none() && app.model.flow.force.is_none(),
                    "Esc cancelled the sheet; nothing open",
                )?;
                Ok("cancelled".to_string())
            },
            settle: 400,
            early: false,
        },
        // Fix round 1: the mockup's hover labels (`title`), on hover; an icon-only control's on
        // keyboard focus too; Esc dismisses it (WCAG 1.4.13).
        Step {
            name: "p3-tip-on-hover",
            act: |app, cx| {
                plain_programs(app, cx);
                if let Some(r) = app.ctl(id("StatQuarantine")).map(|c| c.rect) {
                    app.event(
                        cx,
                        Event::PointerMove {
                            x: r.cx(),
                            y: r.cy(),
                        },
                    );
                }
            },
            check: |app| {
                let tip = app
                    .ctl(crate::screens::PAGE_TIP)
                    .ok_or("no label beside the quarantine statistic")?;
                want(
                    tip.label == "Open quarantine storage in History",
                    format!("the label says {:?}", tip.label),
                )?;
                Ok(tip.label.clone())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "p3-tip-on-focus",
            act: |app, cx| {
                // The pointer off every control with a label, the keyboard on More.
                app.event(cx, Event::PointerMove { x: 2.0, y: 300.0 });
                app.focus.focus(crate::screens::MORE);
                app.focus.key_used();
            },
            check: |app| {
                let tip = app
                    .ctl(crate::screens::PAGE_TIP)
                    .ok_or("no label beside the ringed More")?;
                want(
                    tip.label == "More: Force remove a folder\u{2026}, Refresh, Record now",
                    format!("the label says {:?}", tip.label),
                )?;
                Ok(tip.label.clone())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "p3-tip-esc",
            act: |app, cx| app.press_key(cx, KeyName::Escape, NONE),
            check: |app| {
                want(
                    app.ctl(crate::screens::PAGE_TIP).is_none(),
                    "Esc left More's label",
                )?;
                want(
                    app.focus.ring_visible(crate::screens::MORE) && app.view.menu.is_none(),
                    "the ring stays on More; nothing opened",
                )?;
                Ok("dismissed".to_string())
            },
            settle: 400,
            early: false,
        },
        // Fix round 2: the header's quarantine link and reclaimable figure say their tooltip
        // as their accessible description too (the keyboard and a screen reader get it).
        Step {
            name: "p3-stat-descriptions",
            act: |app, cx| {
                plain_programs(app, cx);
                let mut tree = a11y::Tree::new(a11y::id("PurgeWindow"));
                tree.begin();
                let focus = app.build_tree(&mut tree, "Purge", 1.0);
                let u = tree.end(focus);
                let said = |c: crate::ui::Id| {
                    let n = a11y::id(&c.author());
                    u.nodes
                        .iter()
                        .find(|(i, _)| *i == n)
                        .map(|(_, x)| x.description().unwrap_or_default().to_string())
                };
                let q = said(id("StatQuarantine"));
                let r = said(crate::screens::STAT_RECLAIMABLE);
                app.note = format!("{q:?}|{r:?}");
            },
            check: |app| {
                let (q, r) = app.note.split_once('|').unwrap_or_default();
                want(
                    q == format!("{:?}", Some("Open quarantine storage in History")),
                    format!("the quarantine link's description: {q}"),
                )?;
                let tip =
                    crate::screens::stat_description(&app.model, crate::screens::STAT_RECLAIMABLE)
                        .map(str::to_string);
                // The reclaimable figure is left out at 900 or narrower; shown, it says its tip.
                let shown = app.ctl(crate::screens::STAT_RECLAIMABLE).is_some();
                want(
                    !shown || (tip.is_some() && r == format!("{tip:?}")),
                    format!("the reclaimable figure's description: {r} (its tip {tip:?})"),
                )?;
                Ok(app.note.clone())
            },
            settle: 400,
            early: false,
        },
        // Type-ahead inspects the row it finds and leaves the ticks alone, as the arrows do.
        Step {
            name: "p3-typeahead-keeps-ticks",
            act: |app, cx| {
                plain_programs(app, cx);
                click_row_adding(app, cx, 0);
                click_row_adding(app, cx, 1);
                let pr = &app.model.programs;
                let n = pr.rows.len();
                let target = (2..n)
                    .find(|&i| {
                        let c = pr.all[pr.rows[i]].name.chars().next();
                        (0..i).all(|j| pr.all[pr.rows[j]].name.chars().next() != c)
                    })
                    .unwrap_or(n - 1);
                let name = pr.all[pr.rows[target]].name.clone();
                app.note = name.clone();
                app.focus.focus(crate::screens::LIST_ID);
                let c = name.chars().next().unwrap_or('a');
                app.press_key(cx, KeyName::Char(c.to_ascii_lowercase()), NONE);
            },
            check: |app| {
                let pr = &app.model.programs;
                want(
                    pr.page.ticked().len() == 2,
                    format!("{} ticked after typing", pr.page.ticked().len()),
                )?;
                let shown = said(app, id("DName"));
                want(
                    shown == app.note,
                    format!("the pane shows {shown:?}, typed for {:?}", app.note),
                )?;
                Ok(shown)
            },
            settle: 600,
            early: false,
        },
        // The details pane's Uninstall acts on the program it shows; Uninstall N on the ticks.
        Step {
            name: "p3-pane-uninstall-is-the-shown-one",
            act: |app, cx| {
                plain_programs(app, cx);
                click_row_adding(app, cx, 0);
                app.focus.focus(crate::screens::LIST_ID);
                app.press_key(cx, KeyName::Down, NONE);
            },
            check: |app| {
                let pr = &app.model.programs;
                let first = pr.all[pr.rows[0]].name.clone();
                let second = pr.all[pr.rows[1]].name.clone();
                let shown = pr
                    .page
                    .shown_target()
                    .map(|t| t.program_name)
                    .unwrap_or_default();
                let ticked: Vec<String> = pr
                    .page
                    .uninstall_targets()
                    .into_iter()
                    .map(|t| t.program_name)
                    .collect();
                want(
                    shown == second,
                    format!("the pane's Uninstall acts on {shown:?}"),
                )?;
                want(
                    ticked == [first.clone()],
                    format!("Uninstall 1 acts on {ticked:?}"),
                )?;
                want(
                    said(app, id("DUninstallButton")) == "Uninstall",
                    "the pane's button says Uninstall",
                )?;
                Ok(format!("pane {second}, header {first}"))
            },
            settle: 600,
            early: false,
        },
        // A reader hears a row's size, expected leftovers and install date.
        Step {
            name: "p3-row-says-its-columns",
            act: plain_programs,
            check: |app| {
                let pr = &app.model.programs;
                let g = pr
                    .rows
                    .iter()
                    .map(|i| &pr.all[*i])
                    .find(|g| !g.size.is_empty())
                    .ok_or("no measured row")?;
                want(
                    g.accessible.starts_with(&format!("{}, ", g.name))
                        && g.accessible
                            .contains(&format!(", {}, expected leftovers ", g.size)),
                    format!("the row says {:?}", g.accessible),
                )?;
                want(
                    g.installed.is_empty()
                        || g.accessible
                            .ends_with(&format!(", installed {}", g.installed)),
                    format!("the row says {:?}", g.accessible),
                )?;
                Ok(g.accessible.clone())
            },
            settle: 300,
            early: false,
        },
        // "Selected programs" with every row ticked scrolls: each row is declared, End reaches
        // the last and brings it into view.
        Step {
            name: "p3-selected-scrolls-tick-all",
            act: |app, cx| {
                plain_programs(app, cx);
                app.focus.focus(crate::screens::LIST_ID);
                app.press_key(cx, KeyName::Char('a'), CTRL);
            },
            check: |app| {
                let n = app.model.programs.page.ticked().len();
                want(n > 9, format!("{n} ticked"))?;
                has(app, "SelectionLink").map(|()| format!("{n} ticked"))
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "p3-selected-scrolls-open",
            act: |app, cx| {
                app.click(cx, id("SelectionLink"));
            },
            check: |app| {
                want(
                    matches!(app.view.pmodal, Some(ProgramsModal::Selected)),
                    "the dialog is open",
                )?;
                Ok("open".to_string())
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "p3-selected-scrolls",
            act: |app, cx| {
                app.focus.focus(Id("SelectedTick", 0));
                app.focus.key_used();
                app.press_key(cx, KeyName::End, NONE);
            },
            check: |app| {
                let n = app.model.programs.page.ticked().len();
                let ticks = app.ctls.iter().filter(|c| c.id.0 == "SelectedTick").count();
                want(n > 9 && ticks == n, format!("{ticks} rows of {n} ticked"))?;
                let last = Id("SelectedTick", n as u32 - 1);
                want(
                    app.focus.focused() == Some(last),
                    format!("End went to {:?}", app.focus.focused()),
                )?;
                let r = app.ctl(last).map(|c| c.rect).unwrap_or_default();
                let area = app.view.pdialog_area;
                want(
                    r.h > 20.0 && r.y >= area.y - 0.5 && r.bottom() <= area.bottom() + 0.5,
                    format!("the last row {r:?} shows in {area:?}"),
                )?;
                Ok(format!("{n} rows; the last in view"))
            },
            settle: 900,
            early: false,
        },
        Step {
            name: "p3-selected-scrolls-close",
            act: |app, cx| {
                app.press_key(cx, KeyName::Escape, NONE);
                plain_programs(app, cx);
            },
            check: |app| {
                want(app.view.pmodal.is_none(), "closed")?;
                Ok("closed".to_string())
            },
            settle: 400,
            early: false,
        },
        // A list of programs to inspect: the arrows move the keyboard and choose nothing; Enter
        // inspects and closes.
        Step {
            name: "p3-list-dialog-open",
            act: |app, _cx| {
                let pr = &app.model.programs;
                let ids: Vec<purge_model::ProgramId> = pr
                    .rows
                    .iter()
                    .take(14)
                    .map(|i| pr.all[*i].id.clone())
                    .collect();
                app.open_modal(ProgramsModal::Programs {
                    title: "14 smaller programs".to_string(),
                    ids,
                });
            },
            check: |app| {
                let rows = app.ctls.iter().filter(|c| c.id.0 == "ListItem").count();
                want(rows == 14, format!("{rows} rows declared"))?;
                Ok(format!("{rows} rows"))
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "p3-list-dialog-arrows",
            act: |app, cx| {
                app.focus.focus(Id("ListItem", 0));
                app.focus.key_used();
                app.press_key(cx, KeyName::Down, NONE);
                app.press_key(cx, KeyName::PageDown, NONE);
            },
            check: |app| {
                want(
                    matches!(app.view.pmodal, Some(ProgramsModal::Programs { .. })),
                    "the arrows left the dialog open",
                )?;
                let on = app.focus.focused().ok_or("nothing focused")?;
                want(
                    on.0 == "ListItem" && on.1 > 1,
                    format!("Down then Page Down went to {on:?}"),
                )?;
                let r = app.ctl(on).map(|c| c.rect).unwrap_or_default();
                want(r.h > 20.0, format!("the row {r:?} is in view"))?;
                Ok(format!("{on:?}"))
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "p3-list-dialog-enter",
            act: |app, cx| {
                let on = app.focus.focused();
                app.note = on
                    .and_then(|i| app.ctl(i))
                    .map(|c| c.label.split(", ").next().unwrap_or("").to_string())
                    .unwrap_or_default();
                app.press_key(cx, KeyName::Enter, NONE);
            },
            check: |app| {
                want(app.view.pmodal.is_none(), "Enter closed the list")?;
                let shown = said(app, id("DName"));
                want(
                    shown == app.note,
                    format!("the pane shows {shown:?}, chose {:?}", app.note),
                )?;
                Ok(shown)
            },
            settle: 600,
            early: false,
        },
        // UI_TODO 14 at every size (the compact walk runs it at 1080 x 700): the pane's body
        // scrolls to its end, where the last command line shows whole.
        page_step("p3-filter-before-reading-command", |app, cx| {
            plain_programs(app, cx);
            retype_search(app, cx, "docker");
            refocus(app, cx);
        }),
        Step {
            name: "p3-last-command-line-open",
            act: |app, cx| {
                click_row(app, cx, 0);
                app.view.commands_open = false;
            },
            check: |app| has(app, "Commands.Expander").map(|()| said(app, id("DName"))),
            settle: 600,
            early: false,
        },
        // The click and the wheel are two steps: the pane measures its content when it draws,
        // so a wheel sent before a frame has drawn the open expander scrolls against the closed
        // pane's height (at 1080 x 700 the closed pane fits, and the wheel did nothing). A user's
        // wheel comes frames after the click.
        Step {
            name: "p3-last-command-line-expand",
            act: |app, cx| {
                app.click(cx, id("Commands.Expander"));
            },
            check: |app| {
                want(app.view.commands_open, "the commands are open")?;
                has(app, "DKey").map(|()| "Commands and registry key open".to_string())
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "p3-last-command-line",
            act: |app, cx| {
                let a = app.view.details_area;
                app.event(
                    cx,
                    Event::PointerMove {
                        x: a.cx(),
                        y: a.cy(),
                    },
                );
                for _ in 0..40 {
                    app.event(
                        cx,
                        Event::Wheel {
                            dx: 0.0,
                            dy: -120.0,
                            precise: false,
                        },
                    );
                }
            },
            check: |app| {
                want(app.view.commands_open, "the commands are open")?;
                let a = app.view.details_area;
                let k = app.ctl(id("DKey")).ok_or("no registry key")?.rect;
                want(
                    k.h > 20.0 && k.y >= a.y - 0.5 && k.bottom() <= a.bottom() + 0.5,
                    format!("the last command line {k:?} shows whole in {a:?}"),
                )?;
                Ok(said(app, id("DKey")))
            },
            settle: 900,
            early: false,
        },
        // Back to the plain list for the steps after these.
        Step {
            name: "p3-done",
            act: |app, cx| {
                // The expander's default.
                app.view.commands_open = true;
                plain_programs(app, cx);
            },
            check: |app| {
                want(
                    app.model.programs.query.is_empty() && app.view.pmodal.is_none(),
                    "the plain list",
                )?;
                Ok("plain".to_string())
            },
            settle: 400,
            early: false,
        },
    ]
}

/// Whether the open menu's row `label` is enabled (the menu stays open).
fn menu_row_enabled_ref(app: &PurgeApp, label: &str) -> bool {
    app.view
        .menu
        .as_ref()
        .is_some_and(|m| m.menu.items.iter().any(|i| i.label == label && i.enabled))
}

// ---- Uninstall step 4 (1.0 UI plan step 4): the queue, the review's new parts ----------------------

/// Whether the rectangles of controls `ids` overlap one another (two pieces drawn on top of
/// each other); the ones not declared are left out.
fn overlapping(app: &PurgeApp, ids: &[Id]) -> Option<(Id, Id)> {
    let rects: Vec<(Id, mdshared_ui::gfx::Rect)> = ids
        .iter()
        .filter_map(|i| app.ctl(*i).map(|c| (*i, c.rect)))
        .collect();
    for (k, (a, ra)) in rects.iter().enumerate() {
        for (b, rb) in &rects[k + 1..] {
            let x = ra.right().min(rb.right()) - ra.x.max(rb.x);
            let y = ra.bottom().min(rb.bottom()) - ra.y.max(rb.y);
            if x > 0.5 && y > 0.5 {
                return Some((*a, *b));
            }
        }
    }
    None
}

/// The command card's line under the bar: the route and the Run step's own line, both whole
/// (the step's line names the security prompt's code and what to do), inside the card and not
/// on each other; and while the prompt is up nothing says it runs (no "is running", no moving
/// bar).
fn command_line_whole(app: &PurgeApp) -> Result<(), String> {
    use purge_ui_model::pipeline::{StepState, UninstallStep};
    let c = app.model.flow.page.controller();
    let rect = |n| app.ctl(id(n)).map(|c| c.rect);
    let (Some(well), Some(route)) = (rect("CommandText"), rect("RouteDetailText")) else {
        return Err("no command or route line".into());
    };
    let (left, right) = (well.x - 12.5, well.right() + 12.5);
    want(
        route.x >= left && route.right() <= right,
        format!("the route line {route:?} runs past the card ({left}..{right})"),
    )?;
    if let Some(detail) = c.detail_of(UninstallStep::Run).filter(|d| !d.is_empty()) {
        let Some(line) = app.ctl(id("RunStateText")) else {
            return Err(format!("the Run step's line {detail:?} is not shown"));
        };
        want(
            line.label == detail && !line.label.contains('…'),
            format!("the Run step's line reads {:?}, not {detail:?}", line.label),
        )?;
        want(
            line.rect.x >= left && line.rect.right() <= right,
            format!("the Run step's line {:?} runs past the card", line.rect),
        )?;
        if let Some((a, b)) = overlapping(app, &[id("RouteDetailText"), id("RunStateText")]) {
            return Err(format!("{} overlaps {}", a.author(), b.author()));
        }
    }
    if c.awaiting_prompt() {
        let title = label_of(app, "CommandTitle");
        want(
            title == "Command Purge will run",
            format!("the prompt is up, yet the card says {title:?}"),
        )?;
        want(
            app.ctl(id("StepProgress")).is_none(),
            "the prompt is up, yet the bar moves",
        )?;
    } else if c.state_of(UninstallStep::Run) == StepState::Active {
        has(app, "StepProgress")?;
    }
    Ok(())
}

/// The footer's pieces: none overlaps another, and all are inside the window.
fn footer_whole(app: &PurgeApp) -> Result<String, String> {
    let ids = [
        id("FooterCount"),
        id("FooterDetail"),
        id("FooterHint"),
        id("SkipReviewButton"),
        id("MoveButton"),
    ];
    if let Some((a, b)) = overlapping(app, &ids) {
        return Err(format!("{} overlaps {}", a.author(), b.author()));
    }
    let w = app.view.drawn_size.0;
    for i in ids {
        if let Some(c) = app.ctl(i) {
            want(
                c.rect.right() <= w + 0.5 && c.rect.w > 0.0,
                format!("{} is at {:?}", i.author(), c.rect),
            )?;
        }
    }
    // The box and its whole label (one target, audit 27) do not overlap the summary or the hint.
    let mut targets = app.ctls.iter().filter(|c| c.id == id("DeleteAfterBox"));
    let target = targets.next().ok_or("missing delete checkbox")?;
    want(
        targets.next().is_none() && target.focusable && target.rect.w > 160.0,
        "the box and its label are one target",
    )?;
    let b = target.rect;
    for i in [id("FooterCount"), id("FooterHint"), id("MoveButton")] {
        if let Some(c) = app.ctl(i) {
            let x = b.right().min(c.rect.right()) - b.x.max(c.rect.x);
            let y = b.bottom().min(c.rect.bottom()) - b.y.max(c.rect.y);
            want(
                x <= 0.5 || y <= 0.5,
                format!("the delete box overlaps {}", i.author()),
            )?;
        }
    }
    Ok(format!(
        "{} | {}",
        label_of(app, "FooterCount"),
        label_of(app, "FooterHint")
    ))
}

fn uninstall_step4_steps() -> Vec<Step> {
    vec![
        // The Programs page drawn first: the clicks after this aim at the rows it drew.
        page_step("u4-programs", |app, cx| {
            plain_programs(app, cx);
            app.model.flow.leftovers.set_show_weak(false);
        }),
        Step {
            name: "u4-batch-start",
            act: |app, cx| {
                click_row(app, cx, 4);
                click_row_adding(app, cx, 5);
                click_row_adding(app, cx, 6);
            },
            check: |app| {
                want(
                    app.model.programs.sel().len() == 3,
                    format!("{} selected", app.model.programs.sel().len()),
                )?;
                Ok("three programs ticked".to_string())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "u4-batch-open",
            act: |app, cx| {
                app.click(cx, id("UninstallButton"));
            },
            check: |app| {
                let f = &app.model.flow;
                want(
                    f.confirm.is_some() || f.takeover.is_some() || f.page.is_busy(),
                    format!(
                        "no record, confirmation or takeover question; {} selected, toast {:?}",
                        app.model.programs.sel().len(),
                        app.view.toast.as_ref().map(|t| t.text.clone())
                    ),
                )?;
                Ok(format!("{} programs", f.page.queue().count()))
            },
            settle: 2500,
            early: false,
        },
        Step {
            name: "u4-batch-confirm",
            act: |app, cx| {
                if app.model.flow.takeover.is_some() {
                    app.click(cx, id("TakeoverEndButton"));
                }
                // A walk that has not seen the first elevation's explanation yet (the sample's
                // administrator part asks nothing of Windows).
                if app.model.flow.elevation.showing().is_some() {
                    app.click(cx, id("DialogPrimaryButton"));
                }
            },
            check: |app| {
                want(app.model.flow.confirm.is_some(), "the confirmation is open")?;
                want(
                    app.model.flow.page.queue().count() == 3,
                    format!("{} queued", app.model.flow.page.queue().count()),
                )?;
                Ok("three queued".to_string())
            },
            settle: 4000,
            early: false,
        },
        Step {
            name: "u4-batch-runs",
            act: |app, cx| {
                app.click(cx, id("ConfirmUninstallButton"));
            },
            check: |app| {
                want(app.model.flow.page.is_busy(), "running")?;
                for name in [
                    "PauseQueueButton",
                    "CancelRemainingButton",
                    "QueueList",
                    "SafetyNet",
                    "StepperHost",
                ] {
                    has(app, name)?;
                }
                let sub = label_of(app, "SubtitleText");
                want(
                    sub.starts_with("1 of 3 in the queue"),
                    format!("the subtitle says {sub:?}"),
                )?;
                let rows: Vec<String> = (1..=3)
                    .map(|k| label_of_id(app, Id("QueueRow", k)))
                    .collect();
                want(
                    rows[0].contains(", Now, ")
                        && rows[1].contains(", Queued, ")
                        && rows[2].contains(", Queued, "),
                    format!("the queue says {rows:?}"),
                )?;
                // Six steps that never overlap, wrapped or not (TK-20 at the compact width).
                let steps: Vec<Id> = (1..=6).map(|k| Id("Step", k)).collect();
                if let Some((a, b)) = overlapping(app, &steps) {
                    return Err(format!("{} overlaps {}", a.author(), b.author()));
                }
                // The signer's chip stays inside the command card, beside its title (a long
                // signer is cut short in the chip, never past the card at 1080 wide).
                let rect = |n| app.ctl(id(n)).map(|c| c.rect);
                let (Some(chip), Some(cmd), Some(title)) = (
                    rect("SignerText"),
                    rect("CommandText"),
                    rect("CommandTitle"),
                ) else {
                    return Err("no signer chip, command or command title".into());
                };
                want(
                    chip.right() <= cmd.right() + 12.5 && chip.x >= title.x,
                    format!("the signer chip {chip:?} runs past the command well {cmd:?}"),
                )?;
                // The header's subtitle and actions never overlap (the subtitle takes a line of
                // its own under the title rather than being cut).
                let head = [
                    id("SubtitleText"),
                    id("PauseQueueButton"),
                    id("CancelRemainingButton"),
                    id("ProgramNameText"),
                ];
                if let Some((a, b)) = overlapping(app, &head) {
                    return Err(format!("{} overlaps {}", a.author(), b.author()));
                }
                command_line_whole(app)?;
                Ok(rows.join(" | "))
            },
            settle: 1500,
            early: false,
        },
        // The run's log by keyboard: a click puts the keyboard on it, End goes to its last line,
        // and every line is in the tree, in view or not.
        Step {
            name: "u4-log-end",
            act: |app, cx| {
                app.click(cx, id("RunLog"));
                app.press_key(cx, KeyName::End, NONE);
            },
            check: |app| {
                want(
                    app.focus.focused() == Some(id("RunLog")),
                    "the keyboard is on the log",
                )?;
                let n = app.model.flow.page.controller().log().len();
                let lines = app.ctls.iter().filter(|c| c.id.0 == "RunLogLine").count();
                want(
                    n > 0 && lines == n,
                    format!("{lines} of the log's {n} lines are in the tree"),
                )?;
                let feed = &app.view.run.feed;
                want(feed.is_stuck(), "End goes to the last line")?;
                let last = app
                    .ctl(Id("RunLogLine", n as u32))
                    .map_or(0.0, |c| c.rect.h);
                want(last > 0.0, "the last line is in view")?;
                let overflows = feed.content() > f64::from(feed.view()) + 0.5;
                Ok(format!("{n} lines, taller than the well: {overflows}"))
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "u4-log-home",
            act: |app, cx| {
                app.press_key(cx, KeyName::Home, NONE);
            },
            check: |app| {
                want(
                    app.focus.focused() == Some(id("RunLog")),
                    "the keyboard is on the log",
                )?;
                want(
                    app.view.run.feed.scroll() == 0.0,
                    format!("Home leaves the log at {}", app.view.run.feed.scroll()),
                )?;
                let first = app.ctl(Id("RunLogLine", 1)).map_or(0.0, |c| c.rect.h);
                want(first > 0.0, "Home brings the first line into view")?;
                Ok(label_of_id(app, Id("RunLogLine", 1)))
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "u4-batch-pause",
            act: |app, cx| {
                app.click(cx, id("PauseQueueButton"));
            },
            check: |app| {
                want(app.model.flow.page.queue_paused(), "the queue is paused")?;
                want(
                    label_of(app, "PauseQueueButton") == "Resume queue",
                    "the button says Resume queue",
                )?;
                let row = label_of_id(app, Id("QueueRow", 2));
                want(
                    row.contains(", Paused, "),
                    format!("the next row says {row:?}"),
                )?;
                Ok(row)
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "u4-batch-cancel-asks",
            act: |app, cx| {
                app.click(cx, id("CancelRemainingButton"));
            },
            check: |app| {
                let Some(crate::view::Ask::CancelRemaining(names)) = &app.view.ask else {
                    return Err("the question is not open".to_string());
                };
                want(names.len() == 2, format!("it names {names:?}"))?;
                let body = label_of(app, "DialogText");
                want(
                    names.iter().all(|n| body.contains(n.as_str()))
                        && body.starts_with("The current uninstall will finish."),
                    format!("the question says {body:?}"),
                )?;
                want(
                    app.focus.focused() == Some(id("AskCancelButton")),
                    "the keyboard starts on Cancel",
                )?;
                Ok(body)
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "u4-batch-cancelled",
            act: |app, cx| {
                app.click(cx, id("AskOkButton"));
            },
            check: |app| {
                want(app.view.ask.is_none(), "the question closed")?;
                let q = app.model.flow.page.queue();
                want(
                    q.rest().is_empty(),
                    "the queue keeps programs after this one",
                )?;
                want(q.current().is_some(), "the current one is dropped too")?;
                want(
                    app.ctl(id("CancelRemainingButton")).is_none(),
                    "nothing left to cancel",
                )?;
                let sub = label_of(app, "SubtitleText");
                want(
                    sub.starts_with("Remaining queue cancelled"),
                    format!("the subtitle says {sub:?}"),
                )?;
                Ok(sub)
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "u4-run-ends",
            act: nothing,
            check: |app| {
                let page = &app.model.flow.page;
                let controller = page.controller();
                want(!page.is_busy(), "the run is still busy")?;
                want(
                    controller.is_asking() || controller.completed_outcome().is_some(),
                    "the run has yet to ask for leftovers or complete",
                )?;
                Ok(if controller.is_asking() {
                    "waits for Find leftovers".to_string()
                } else {
                    "scanned".to_string()
                })
            },
            settle: 6000,
            early: true,
        },
        Step {
            name: "u4-review-arrives",
            act: |app, cx| {
                // The settings walk left "Ask before looking for leftovers" on: the run ends at
                // the bar's Find leftovers.
                if app.model.flow.page.controller().is_asking()
                    && let Some(find) = app
                        .ctls
                        .iter()
                        .find(|c| c.id.0 == "BarButton" && c.label == "Find leftovers")
                        .map(|c| c.id)
                {
                    app.click(cx, find);
                }
            },
            check: |app| {
                reviewing(app)?;
                has(app, "ScanBarImage")?;
                want(
                    app.ctl(id("StepperHost")).is_none(),
                    "no stepper on the review (mockup rev 4)",
                )?;
                footer_whole(app)
            },
            settle: 9000,
            early: true,
        },
        Step {
            name: "u4-footer-two-prompts",
            act: |app, cx| {
                app.click(cx, id("DeleteAfterBox"));
                // The list at its top for the group box after this.
                let v = &mut app.view;
                v.left_scroll.jump_to(0.0, v.left_content, v.left_area.h);
            },
            check: |app| {
                let l = &app.model.flow.leftovers;
                if l.footer().delete_after_enabled {
                    want(l.delete_after(), "the box ticked")?;
                    want(
                        label_of(app, "FooterHint") == ltext::TWO_PROMPTS_HINT,
                        "the two-prompt warning shows",
                    )?;
                }
                footer_whole(app)
            },
            settle: 500,
            early: false,
        },
        delete_outline_step("u4-footer-focus-outline", id("DeleteAfterBox")),
        Step {
            name: "u4-tick-all-every-band",
            act: |app, cx| {
                let l = &mut app.model.flow.leftovers;
                l.set_delete_after(false);
                // A mixed group: its first Safe row only.
                let g = 0;
                for i in l.group_eligible(g) {
                    let c = l.items()[i].candidate_id;
                    l.set_checked(&c, false);
                }
                if let Some(&i) = l.group_eligible(g).first() {
                    let c = l.items()[i].candidate_id;
                    l.set_checked(&c, true);
                }
                app.click(cx, Id("GroupTick", 1));
            },
            check: |app| {
                let l = &app.model.flow.leftovers;
                let eligible = l.group_eligible(0);
                want(
                    eligible.iter().all(|&i| l.items()[i].checked),
                    "the box ticked every eligible row",
                )?;
                want(
                    eligible
                        .iter()
                        .any(|&i| l.items()[i].look != purge_ui_model::leftovers::Look::Safe),
                    "the group has a row that is not Safe",
                )?;
                want(
                    eligible.iter().any(|&i| l.items()[i].is_user_data()),
                    "the group box includes user-data rows",
                )?;
                want(
                    eligible.iter().any(|&i| l.items()[i].never_preselected()),
                    "the group box includes never-preselected suggestion rows",
                )?;
                let c = app.ctl(Id("GroupTick", 1)).ok_or("no group box")?;
                want(
                    c.role == Role::Check(Some(true)),
                    format!("expected checked group box, got {:?}", c.role),
                )?;
                want(
                    c.label.starts_with("Tick all eligible items in "),
                    format!("the box is named {:?}", c.label),
                )?;
                Ok(format!(
                    "{} ticked, Likely, user data and suggestions included",
                    eligible.len()
                ))
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "u4-weak-group-in-view",
            act: |app, cx| {
                // Weak matches hidden (Settings may show them from the start: "Hide weak
                // matches" in the header), then the list scrolled to the group that hides one,
                // as the user scrolls.
                if app.model.flow.leftovers.show_weak() {
                    app.click(cx, id("WeakButton"));
                }
                let l = &app.model.flow.leftovers;
                let Some(g) = (0..l.groups().len()).find(|&g| l.hidden_count(g) > 0) else {
                    return;
                };
                app.note = g.to_string();
                let mut y = 0.0;
                for row in l.rows() {
                    if let purge_ui_model::leftovers::LeftoversRow::Group { group, hidden } = row {
                        if group == g {
                            break;
                        }
                        let open = l.groups().get(group).is_some_and(|x| x.expanded);
                        y += 34.0 + if hidden > 0 && open { 32.0 } else { 0.0 };
                    } else {
                        y += 46.0;
                    }
                }
                let v = &mut app.view;
                v.left_scroll.jump_to(y, v.left_content, v.left_area.h);
            },
            check: |app| {
                let g: u32 = app
                    .note
                    .parse()
                    .map_err(|_| "no group hides a weak match")?;
                has_id(app, Id("GroupTick", g + 1))?;
                Ok(format!("group {}", g + 1))
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "u4-weak-revealed-first",
            act: |app, cx| {
                let g: u32 = app.note.parse().unwrap_or(0);
                let l = &app.model.flow.leftovers;
                app.note = format!("{g} {}", l.selected_count());
                app.click(cx, Id("GroupTick", g + 1));
            },
            check: |app| {
                let mut it = app.note.split(' ');
                let g: usize = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
                let before: usize = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
                let l = &app.model.flow.leftovers;
                want(l.weak_shown(g), "the group's weak matches show")?;
                want(
                    l.groups().get(g).is_some_and(|x| x.expanded),
                    "the group is open",
                )?;
                want(
                    l.selected_count() == before,
                    "the first click ticked something",
                )?;
                let toast = app.view.toast.as_ref().map(|t| t.text.clone());
                want(
                    toast
                        .as_deref()
                        .is_some_and(|t| t.starts_with("Weak match revealed")),
                    format!("the toast says {toast:?}"),
                )?;
                Ok(toast.unwrap_or_default())
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "u4-skip-asks",
            act: |app, cx| {
                app.click(cx, id("SkipReviewButton"));
            },
            check: |app| {
                want(
                    app.view.ask == Some(crate::view::Ask::SkipReview),
                    "the question is open",
                )?;
                want(
                    label_of(app, "DialogTitle") == ltext::SKIP_TITLE,
                    "it asks to skip",
                )?;
                Ok(ltext::SKIP_TITLE.to_string())
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "u4-skipped",
            act: |app, cx| {
                app.click(cx, id("AskOkButton"));
            },
            check: |app| {
                let l = &app.model.flow.leftovers;
                want(l.review_skipped(), "the review was not skipped")?;
                want(
                    label_of(app, "EmptyTitle") == ltext::SKIPPED_TITLE,
                    format!("the page says {:?}", label_of(app, "EmptyTitle")),
                )?;
                Ok(ltext::SKIPPED_TEXT.to_string())
            },
            settle: 800,
            early: false,
        },
        // Review F1: a batch goes on after a Skip and after a receipt. Three programs; the
        // first review is skipped and its card offers "Uninstall next"; the second is moved and
        // the receipt offers it too, and Done goes on with the queue.
        page_step("u4-next-programs", |app, cx| {
            plain_programs(app, cx);
        }),
        Step {
            name: "u4-next-pick",
            act: |app, cx| {
                click_row(app, cx, 4);
                click_row_adding(app, cx, 5);
                click_row_adding(app, cx, 6);
            },
            check: |app| {
                want(
                    app.model.programs.sel().len() == 3,
                    format!("{} selected", app.model.programs.sel().len()),
                )?;
                Ok("three programs ticked".to_string())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "u4-next-start",
            act: |app, cx| {
                app.click(cx, id("UninstallButton"));
            },
            check: |app| {
                let f = &app.model.flow;
                want(
                    f.confirm.is_some() || f.takeover.is_some() || f.elevation.showing().is_some(),
                    "no confirmation",
                )?;
                Ok(format!("{} programs", f.page.queue().count()))
            },
            settle: 2500,
            early: false,
        },
        Step {
            name: "u4-next-confirm",
            act: |app, cx| {
                if app.model.flow.takeover.is_some() {
                    app.click(cx, id("TakeoverEndButton"));
                }
                if app.model.flow.elevation.showing().is_some() {
                    app.click(cx, id("DialogPrimaryButton"));
                }
            },
            check: |app| {
                want(app.model.flow.confirm.is_some(), "the confirmation is open")?;
                want(
                    app.model.flow.page.queue().count() == 3,
                    format!("{} queued", app.model.flow.page.queue().count()),
                )?;
                Ok("three queued".to_string())
            },
            settle: 4000,
            early: false,
        },
        Step {
            name: "u4-next-first-runs",
            act: |app, cx| {
                app.click(cx, id("ConfirmUninstallButton"));
            },
            check: |app| {
                want(
                    app.model.flow.confirm.is_none(),
                    "the confirmation stayed open",
                )?;
                Ok("1 of 3".to_string())
            },
            settle: 6000,
            early: false,
        },
        Step {
            name: "u4-next-first-review",
            act: find_leftovers_if_asked,
            check: |app| {
                reviewing(app)?;
                // Review 2 F4: the next program waits while this review is live (starting it
                // would orphan the review); Skip stays.
                let next = app
                    .ctl(id("NextButton"))
                    .ok_or("no Next card on the review")?;
                want(
                    next.disabled,
                    "Uninstall next is enabled during a live review",
                )?;
                has(app, "SkipButton")?;
                Ok(label_of(app, "NextDetail"))
            },
            settle: 9000,
            early: true,
        },
        Step {
            name: "u4-next-skip-review-asks",
            act: |app, cx| {
                app.click(cx, id("SkipReviewButton"));
            },
            check: |app| {
                want(
                    app.view.ask == Some(crate::view::Ask::SkipReview),
                    "the question is open",
                )?;
                Ok(ltext::SKIP_TITLE.to_string())
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "u4-next-skip-review",
            act: |app, cx| {
                app.click(cx, id("AskOkButton"));
            },
            check: |app| {
                want(
                    app.model.flow.leftovers.review_skipped(),
                    "the review was not skipped",
                )?;
                // The skipped card keeps the way on: the Next card, with the primary.
                let next = app
                    .ctl(id("NextButton"))
                    .ok_or("no Uninstall next after Skip")?;
                want(!next.disabled, "Uninstall next is disabled")?;
                want(
                    app.ctl(id("GoPrograms")).is_some(),
                    "the skipped card lost Go to Programs",
                )?;
                Ok(next.label.clone())
            },
            settle: 800,
            early: false,
        },
        Step {
            name: "u4-next-second-runs",
            act: |app, cx| {
                app.note = app.model.flow.page.queue().position().to_string();
                app.click(cx, id("NextButton"));
            },
            check: |app| {
                let q = app.model.flow.page.queue();
                want(
                    q.position().to_string() != app.note,
                    format!("the queue stayed at {}", app.note),
                )?;
                want(
                    app.model.flow.confirm.is_some(),
                    "its confirmation is not open",
                )?;
                Ok(format!("{} of {}", q.position(), q.count()))
            },
            settle: 2500,
            early: false,
        },
        Step {
            name: "u4-next-second-confirmed",
            act: |app, cx| {
                app.click(cx, id("ConfirmUninstallButton"));
            },
            check: |app| {
                want(
                    app.model.flow.confirm.is_none(),
                    "the confirmation stayed open",
                )?;
                Ok(format!(
                    "{} of {}",
                    app.model.flow.page.queue().position(),
                    app.model.flow.page.queue().count()
                ))
            },
            settle: 1500,
            early: false,
        },
        Step {
            name: "u4-next-second-pause",
            act: |app, cx| {
                app.click(cx, id("PauseQueueButton"));
            },
            check: |app| {
                want(
                    app.model.flow.page.queue_paused(),
                    "the queue is not paused",
                )?;
                Ok("paused during the run".to_string())
            },
            settle: 4500,
            early: false,
        },
        Step {
            name: "u4-next-second-review",
            act: find_leftovers_if_asked,
            check: |app| {
                reviewing(app)?;
                Ok(label_of(app, "SubtitleText"))
            },
            settle: 9000,
            early: true,
        },
        Step {
            name: "u4-next-second-moved",
            act: |app, cx| {
                let l = &mut app.model.flow.leftovers;
                if l.selected_count() == 0
                    && let Some(i) = l.group_eligible(0).first().copied()
                {
                    let c = l.items()[i].candidate_id;
                    l.set_checked(&c, true);
                }
                app.click(cx, id("MoveButton"));
            },
            check: |app| {
                want(
                    app.model.flow.leftovers.phase() == LeftoversPhase::Result,
                    format!("moved, is {:?}", app.model.flow.leftovers.phase()),
                )?;
                // The receipt keeps the way on: the Next card above it, Done beside it.
                let next = app
                    .ctl(id("NextButton"))
                    .ok_or("no Uninstall next on the receipt")?;
                // Paused: Uninstall next waits, and the card holds Resume queue.
                want(next.disabled, "Uninstall next is enabled while paused")?;
                has(app, "ResumeQueueButton")?;
                has(app, "DoneButton")?;
                Ok(next.label.clone())
            },
            settle: 9000,
            early: true,
        },
        Step {
            name: "u4-next-resume-from-receipt",
            act: |app, cx| {
                app.click(cx, id("ResumeQueueButton"));
            },
            check: |app| {
                want(
                    !app.model.flow.page.queue_paused(),
                    "the queue is still paused",
                )?;
                let next = app.ctl(id("NextButton")).ok_or("no Uninstall next")?;
                want(!next.disabled, "Uninstall next is disabled after Resume")?;
                want(
                    app.ctl(id("ResumeQueueButton")).is_none(),
                    "Resume queue stayed",
                )?;
                Ok(next.label.clone())
            },
            settle: 500,
            early: false,
        },
        layout::undo_step("layout-undo-queued-pins-actions"),
        layout::undo_end_step("layout-undo-queued-end", true),
        Step {
            name: "u4-next-done-goes-on",
            act: |app, cx| {
                app.note = app.model.flow.page.queue().position().to_string();
                app.click(cx, id("DoneButton"));
            },
            check: |app| {
                let q = app.model.flow.page.queue();
                want(
                    q.position().to_string() != app.note,
                    format!("Done left the queue at {}", app.note),
                )?;
                want(
                    app.model.page == Page::Pipeline,
                    "Done left the Uninstall page",
                )?;
                want(
                    app.model.flow.confirm.is_some(),
                    "its confirmation is not open",
                )?;
                Ok(format!("{} of {}", q.position(), q.count()))
            },
            settle: 2500,
            early: false,
        },
        Step {
            name: "u4-next-third-confirmed",
            act: |app, cx| {
                app.click(cx, id("ConfirmUninstallButton"));
            },
            check: |app| {
                want(
                    app.model.flow.confirm.is_none(),
                    "the confirmation stayed open",
                )?;
                Ok(format!(
                    "{} of {}",
                    app.model.flow.page.queue().position(),
                    app.model.flow.page.queue().count()
                ))
            },
            settle: 6000,
            early: false,
        },
        Step {
            name: "u4-next-third-review",
            act: find_leftovers_if_asked,
            check: |app| {
                reviewing(app)?;
                want(
                    app.ctl(id("NextButton")).is_none(),
                    "a Next card with nothing after the last program",
                )?;
                Ok(label_of(app, "SubtitleText"))
            },
            settle: 9000,
            early: true,
        },
        Step {
            name: "u4-next-last-skipped-asks",
            act: |app, cx| {
                app.click(cx, id("SkipReviewButton"));
            },
            check: |app| {
                want(
                    app.view.ask == Some(crate::view::Ask::SkipReview),
                    "the question is open",
                )?;
                Ok(ltext::SKIP_TITLE.to_string())
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "u4-next-last-skipped",
            act: |app, cx| {
                app.click(cx, id("AskOkButton"));
            },
            check: |app| {
                want(
                    app.model.flow.leftovers.review_skipped(),
                    "the review was not skipped",
                )?;
                Ok("the batch is done".to_string())
            },
            settle: 800,
            early: false,
        },
    ]
}

/// The bar's Find leftovers when "Ask before looking for leftovers" is on (the settings walk
/// left it so): the run then ends at the bar.
fn find_leftovers_if_asked(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
    if app.model.flow.page.controller().is_asking()
        && let Some(find) = app
            .ctls
            .iter()
            .find(|c| c.id.0 == "BarButton" && c.label == "Find leftovers")
            .map(|c| c.id)
    {
        app.click(cx, find);
    }
}

// ---- UI step 6: the title row's search (TK-23, docs/DESIGN_1_0.md "Search") -------------------

/// The open search as the frame just drew it: the card inside the window and under the field,
/// and every text of it whole, measured with the painter that drew it and laid out by the
/// toolkit's layout: primary actions share a right edge, extra actions extend left, and cut
/// result text is recorded in full. The footer, headings and empty-state controls fit their
/// allotted space. Under a contrast theme the current row is outlined in the text
/// colour. Run by `paint` while the search is open in a scripted run.
pub(crate) fn search_frame(app: &PurgeApp, p: &mut Painter) -> Result<String, String> {
    let title = &app.view.title_search;
    let s = &title.widget;
    let field = title.area.ok_or("no search field")?;
    let card = s.card();
    let (w, h) = app.view.drawn_size;
    want(
        (card.w - 780.0).abs() <= 0.5,
        format!("search card width is {} DIP", card.w),
    )?;
    want(
        card.x >= 0.0 && card.right() <= w + 0.5 && card.bottom() <= h + 0.5,
        format!("the card {card:?} leaves the {w} x {h} window"),
    )?;
    want(
        card.y >= field.bottom() || card.bottom() <= field.y,
        format!("the card {card:?} covers the field {field:?}"),
    )?;
    let fits = |what: &str, text: &str, used: f32, room: f32| -> Result<(), String> {
        want(
            used <= room + 0.5,
            format!("{what} \"{text}\" needs {used:.1} DIP, has {room:.1}"),
        )
    };
    // The field's placeholder, left of the keycaps' room (the pill's icon and inset: 40 DIP).
    let room = s.field().trailing_rect(field).ok_or("no keycap room")?;
    if s.text().is_empty() {
        let ph = crate::search_bar::PLACEHOLDER;
        fits(
            "the placeholder",
            ph,
            p.measure(Face::Ui, 13.0, ph),
            room.x - field.x - 40.0,
        )?;
    }
    let list = s.list_rect();
    let n = s.results().len();
    let mut primary_edge = None;
    for i in 0..n {
        if let Some(primary) = s.action_rect_any(i, 0) {
            let edge = primary_edge.get_or_insert(primary.right());
            want(
                (primary.right() - *edge).abs() <= 0.5,
                "primary actions do not align",
            )?;
        }
    }
    let mut whole = 0;
    let mut cuts = 0;
    for i in s.visible() {
        let f = &s.results()[i];
        let r = s.row_rect(i).ok_or("a visible row has no place")?;
        if r.y < list.y - 0.5 || r.bottom() > list.bottom() + 0.5 {
            // Part way in view: cut by the list's edge, which scrolls, not by its width.
            continue;
        }
        let mut right = r.right();
        let shown = s.shown_actions(i);
        if shown > 0 {
            for (k, a) in f.actions.iter().enumerate().take(shown) {
                let b = s.action_rect(i, k).ok_or("a shown action has no place")?;
                let pad = if a.glyph.is_empty() { 20.0 } else { 38.0 };
                fits(
                    "an action",
                    &a.label,
                    p.measure(Face::Ui, 12.0, &a.label) + pad,
                    b.w,
                )?;
                want(
                    b.right() <= right + 0.5,
                    "extra search actions must extend to the left",
                )?;
                right = b.x;
            }
            if s.current_index() == Some(i)
                && let (Some(c), Some(edge)) = (s.keycap_rect(), primary_edge)
            {
                want(
                    edge < c.x && c.right() <= r.right(),
                    "no reserved space for Enter",
                )?;
            }
        } else if let Some(reason) = &f.disabled {
            let rw = p.measure(Face::Ui, 12.0, reason);
            fits("the reason", reason, rw, (r.w * 0.4).max(60.0))?;
        }
        if let Some((cut, title, detail)) = s.cut(i) {
            want(
                title == f.title && detail == f.detail,
                "a cut lost its original text",
            )?;
            cuts += usize::from(cut.title || cut.detail);
        }
        if let Some(hr) = s.heading_rect(i) {
            let label = s.group_label(f.group).unwrap_or("");
            let mut caps = 0.0;
            for c in label.chars().flat_map(char::to_uppercase) {
                caps += p.measure(Face::Semibold, 10.0, c.encode_utf8(&mut [0u8; 4])) + 0.8;
            }
            fits("the heading", label, caps, hr.w - 20.0)?;
        }
        whole += 1;
    }
    // The footer: the note at the right with its glyph, the keys left of it.
    if let Some(f) = s.footer() {
        let band = s.footer_rect();
        let note_w = p.measure(Face::Ui, 11.5, &f.note);
        fits("the footer's note", &f.note, note_w, band.w * 0.45)?;
        let glyph = if f.note_glyph.is_empty() { 0.0 } else { 18.0 };
        let note_x = band.right() - 12.0 - note_w - glyph;
        let mut x = band.x + 12.0;
        let mut words = Vec::new();
        for (k, what) in &f.keys {
            let mut caps = -4.0;
            for part in mdshared_ui::overlay::key_parts(k) {
                caps += (p.measure(Face::Ui, 12.0, part) + 14.0).max(24.0).round() + 4.0;
            }
            x += caps + 6.0 + p.measure(Face::Ui, 11.5, what) + 16.0;
            words.push(what.as_str());
        }
        let keys = words.join(" ");
        fits(
            "the footer's keys",
            &keys,
            x - 16.0 - band.x,
            note_x - 8.0 - band.x,
        )?;
    }
    if s.showing_empty() {
        let e = s.empty().ok_or("no empty state")?;
        fits(
            "the empty state",
            &e.text,
            p.measure(Face::Ui, 13.0, &e.text),
            card.w - 32.0,
        )?;
        for (k, (_, label)) in e.buttons.iter().enumerate() {
            let b = s
                .button_rect(k)
                .ok_or("an empty-state button has no place")?;
            want(
                b.x >= card.x && b.right() <= card.right(),
                format!("the button \"{label}\" leaves the card"),
            )?;
        }
    }
    // Contrast: the current row's frame is the text colour (`Search::set_high_contrast`).
    let current = s.current_index().and_then(|i| s.row_rect(i));
    if app.hc
        && let Some(r) = current
    {
        let px = (r.cx() * p.scale).floor() as usize;
        let py = (r.y * p.scale).floor() as usize;
        let at = (py * p.bmp.width as usize + px) * 4;
        let ink = p.bmp.pixels.get(at..at + 3).map(|b| [b[2], b[1], b[0]]);
        want(
            ink == Some(app.pal.text),
            format!("the current row's top edge is {ink:?}, not the text colour"),
        )?;
    }
    Ok(format!(
        "{whole} visible rows of {n}, {cuts} with cut text{}",
        if app.hc && current.is_some() {
            ", the current one outlined in the text colour"
        } else {
            ""
        }
    ))
}

/// The last frame's reading of the open search (`search_frame`).
fn search_drawn(app: &PurgeApp) -> Result<String, String> {
    app.search_frame_check
        .clone()
        .ok_or("no frame of the open search")?
}

/// Types `query` into the empty title-row search: Escape if it is open, Ctrl+K, each key.
fn search_for(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, query: &str) {
    if app.view.title_search.widget.is_open() {
        app.press_key(cx, KeyName::Escape, NONE);
        if app.view.title_search.widget.is_open() {
            app.press_key(cx, KeyName::Escape, NONE);
        }
    }
    app.press_key(cx, KeyName::Char('k'), CTRL);
    app.search_frame_check = None;
    app.type_text(cx, query);
}

/// Uses Down and Tab to reach the result and its action, ready for Enter.
fn focus_search_action(
    app: &mut PurgeApp,
    cx: &mut Cx<'_, ()>,
    query: &str,
    group: u8,
    action: &str,
) -> bool {
    search_for(app, cx, query);
    let widget = &app.view.title_search.widget;
    let Some((index, key)) = widget.results().iter().enumerate().find_map(|(i, row)| {
        (row.group == group)
            .then(|| row.actions.iter().position(|a| a.label == action))
            .flatten()
            .map(|key| (i, key))
    }) else {
        return false;
    };
    for _ in 0..widget.results().len() {
        if app.view.title_search.widget.current_index() == Some(index) {
            for _ in 0..key {
                app.press_key(cx, KeyName::Tab, NONE);
            }
            return app
                .view
                .title_search
                .widget
                .current()
                .is_some_and(|(_, k)| k == key);
        }
        app.press_key(cx, KeyName::Down, NONE);
    }
    false
}

fn run_search_action(
    app: &mut PurgeApp,
    cx: &mut Cx<'_, ()>,
    query: &str,
    group: u8,
    action: &str,
) {
    if focus_search_action(app, cx, query, group, action) {
        app.press_key(cx, KeyName::Enter, NONE);
    }
}

/// The groups of the shown results, in order, each with its count.
fn search_groups(app: &PurgeApp) -> Vec<(u8, usize)> {
    let mut out: Vec<(u8, usize)> = Vec::new();
    for r in app.view.title_search.widget.results() {
        match out.last_mut() {
            Some((g, n)) if *g == r.group => *n += 1,
            _ => out.push((r.group, 1)),
        }
    }
    out
}

/// The current result's row is inside the list's view.
fn search_current_shown(app: &PurgeApp) -> Result<usize, String> {
    let s = &app.view.title_search.widget;
    let i = s.current_index().ok_or("no current result")?;
    let r = s.row_rect(i).ok_or("the current result has no place")?;
    let l = s.list_rect();
    want(
        r.y >= l.y - 0.5 && r.bottom() <= l.bottom() + 0.5,
        format!("result {i} at {r:?} is outside the list {l:?}"),
    )?;
    Ok(i)
}

fn search_revealed_keepass(app: &PurgeApp) -> Result<(), String> {
    let pr = &app.model.programs;
    let current = pr.page.current().ok_or("no program selected")?;
    want(
        Some(current) == "HKLM|64|KeePassXC".parse().ok().as_ref(),
        "KeePassXC is not selected",
    )?;
    let row = pr.row_of(current).ok_or("KeePassXC is filtered out")?;
    let list = &app.view.list;
    let rect = list.rows().rect(list.area, row);
    want(
        pr.sel().cursor() == Some(row)
            && rect.y >= list.area.y - 0.5
            && rect.bottom() <= list.area.bottom() + 0.5,
        "KeePassXC's row is not selected and wholly in view",
    )?;
    let mut ticks: Vec<_> = pr.page.ticked().iter().map(ToString::to_string).collect();
    ticks.sort_unstable();
    want(
        ticks.len() == 2 && ticks.join("\n") == app.note,
        format!("Show in list changed the two ticks to {ticks:?}"),
    )
}

/// The walk's search steps (UI step 6), at the end of the walk so that what they open and run
/// changes nothing a later step relies on. The walk runs them at 1360 x 860 and at 1080 x 700;
/// each open search frame is checked for alignment, fit and recoverable cut text.
fn search_steps() -> Vec<Step> {
    vec![
        Step {
            name: "search-opens-with-suggestions",
            act: |app, cx| {
                app.press_key(cx, KeyName::Char('1'), CTRL);
                app.search_frame_check = None;
                app.click(cx, id("CommandField"));
            },
            check: |app| {
                let s = &app.view.title_search.widget;
                want(
                    s.is_open() && s.text().is_empty(),
                    "a click opened no empty search",
                )?;
                want(
                    app.focus.is_focused(crate::search_bar::FIELD),
                    "the field has no keyboard",
                )?;
                let recent = app.view.title_search.recent.len();
                let mut groups = Vec::new();
                if recent > 0 {
                    groups.push((5, recent));
                }
                groups.push((6, 3));
                want(
                    search_groups(app) == groups,
                    format!("groups {:?}, not {groups:?}", search_groups(app)),
                )?;
                let suggested: Vec<&str> = s
                    .results()
                    .iter()
                    .filter(|r| r.group == 6)
                    .map(|r| r.title.as_str())
                    .collect();
                want(
                    suggested
                        == [
                            "Scan a folder…",
                            "Review eligible items",
                            "Check for interrupted cleanups",
                        ],
                    format!("suggested {suggested:?}"),
                )?;
                Ok(format!(
                    "{recent} recent searches and 3 suggestions; {}",
                    search_drawn(app)?
                ))
            },
            settle: 1500,
            early: true,
        },
        Step {
            name: "search-typing-groups",
            act: |app, cx| search_for(app, cx, "o"),
            check: |app| {
                let groups = search_groups(app);
                let order: Vec<u8> = groups.iter().map(|g| g.0).collect();
                want(
                    order.windows(2).all(|w| w[0] < w[1]) && order.len() >= 3,
                    format!("groups out of order or too few: {groups:?}"),
                )?;
                want(
                    groups.iter().all(|g| g.1 <= 4),
                    format!("more than four rows in a group: {groups:?}"),
                )?;
                want(
                    app.view.title_search.widget.current_index() == Some(0),
                    "typing did not make the first result current",
                )?;
                Ok(format!("{groups:?}; {}", search_drawn(app)?))
            },
            settle: 1500,
            early: true,
        },
        Step {
            name: "search-up-wraps-to-the-last",
            act: |app, cx| {
                app.search_frame_check = None;
                app.press_key(cx, KeyName::Up, NONE);
            },
            check: |app| {
                let n = app.view.title_search.widget.results().len();
                let i = search_current_shown(app)?;
                want(i + 1 == n, format!("Up from the first went to {i} of {n}"))?;
                want(
                    app.focus.is_focused(crate::search_bar::FIELD),
                    "the field lost the keyboard",
                )?;
                Ok(format!("the last of {n}, in view; {}", search_drawn(app)?))
            },
            settle: 1500,
            early: true,
        },
        Step {
            name: "search-down-wraps-to-the-first",
            act: |app, cx| {
                app.search_frame_check = None;
                app.press_key(cx, KeyName::Down, NONE);
                app.press_key(cx, KeyName::PageDown, NONE);
                app.press_key(cx, KeyName::PageUp, NONE);
            },
            check: |app| {
                let i = search_current_shown(app)?;
                want(
                    i == 0,
                    format!("Down, Page Down, Page Up from the last ended on {i}"),
                )?;
                Ok(format!("the first, in view; {}", search_drawn(app)?))
            },
            settle: 1500,
            early: true,
        },
        Step {
            name: "search-tab-walks-actions",
            act: |app, cx| {
                // A program still installed and with an uninstaller: its row has four actions.
                let name = app
                    .model
                    .programs
                    .all
                    .iter()
                    .find(|p| {
                        !p.removed
                            && p.name.is_ascii()
                            && app.model.programs.page.no_uninstaller(&p.id).is_none()
                    })
                    .map(|p| p.name.to_lowercase())
                    .unwrap_or_default();
                search_for(app, cx, &name);
                let at = |app: &PurgeApp| app.view.title_search.widget.current().map(|c| c.1);
                let mut seen = vec![at(app)];
                for (key, mods) in [
                    (KeyName::Tab, NONE),
                    (KeyName::Tab, NONE),
                    (KeyName::Tab, SHIFT),
                    (KeyName::Right, NONE),
                    (KeyName::Left, NONE),
                    (KeyName::Escape, NONE),
                ] {
                    app.press_key(cx, key, mods);
                    seen.push(at(app));
                }
                app.note = format!("{name}|{seen:?}");
            },
            check: |app| {
                let s = &app.view.title_search.widget;
                let (name, seen) = app.note.split_once('|').ok_or("no note")?;
                let want_seen = format!(
                    "{:?}",
                    [
                        Some(0),
                        Some(1),
                        Some(2),
                        Some(1),
                        Some(0),
                        Some(1),
                        Some(0)
                    ]
                );
                want(
                    seen == want_seen,
                    format!("actions {seen}, not {want_seen}"),
                )?;
                want(
                    s.is_open() && s.text() == name,
                    "Escape in the actions closed or cleared the search",
                )?;
                let row = s.results().first().ok_or("no result")?;
                want(
                    row.group == 0 && row.actions.len() == 4,
                    format!(
                        "the first result is {} with {} actions",
                        row.title,
                        row.actions.len()
                    ),
                )?;
                Ok(format!(
                    "Tab, Shift+Tab, Right and Left walk {}'s actions, Escape returns to the field; {}",
                    row.title,
                    search_drawn(app)?
                ))
            },
            settle: 1500,
            early: true,
        },
        Step {
            name: "search-cut-result",
            act: |app, cx| search_for(app, cx, "{e7f8"),
            check: |app| {
                let s = &app.view.title_search.widget;
                want(
                    s.cut(0).is_some_and(|(cut, _, _)| cut.title || cut.detail),
                    "sample result fits without a cut",
                )?;
                search_drawn(app)
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "search-cut-tooltip",
            act: |app, cx| {
                if let Some(row) = app.view.title_search.widget.row_rect(0) {
                    app.event(
                        cx,
                        Event::PointerMove {
                            x: row.x + 50.0,
                            y: row.cy(),
                        },
                    );
                }
            },
            check: |app| {
                let title = &app.view.title_search;
                let want_tip = title
                    .widget
                    .cut_tooltip()
                    .ok_or("no hover tooltip candidate")?;
                let shown = title.cut_tip.shown().ok_or("the tooltip never opened")?;
                let (_, full_title, full_detail) =
                    title.widget.cut(0).ok_or("the row has no cut")?;
                want(
                    shown.key == want_tip.key
                        && shown.text == format!("{full_title}\n{full_detail}"),
                    "the tooltip lost the result's full text",
                )?;
                Ok("tooltip shows the complete title and detail".into())
            },
            settle: 900,
            early: false,
        },
        Step {
            name: "search-press-outside-closes",
            act: |app, cx| {
                // The empty title row left of the field: the list closes and the press is used
                // up (the window is not dragged).
                let field = app.view.title_search.area.unwrap_or_default();
                let x = (field.x - 40.0).max(110.0);
                let y = 24.0;
                app.event(cx, Event::PointerMove { x, y });
                let used = app.title_search_event(
                    cx,
                    &Event::Press {
                        x,
                        y,
                        button: Button::Left,
                        clicks: 1,
                    },
                );
                app.note = used.to_string();
                release_at(app, cx, x, y);
            },
            check: |app| {
                let s = &app.view.title_search.widget;
                want(
                    !s.is_open() && s.text().is_empty(),
                    "a press outside left the search open",
                )?;
                want(app.note == "true", "the press was passed to the title row")?;
                want(
                    app.view.title_search.cut_tip.shown().is_none(),
                    "the tooltip survived closing the search",
                )?;
                Ok("the press closed and cleared the search and was consumed".into())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "search-press-on-a-tab-runs-it",
            act: |app, cx| {
                // Settings is at the sidebar's foot, outside the search at either size.
                search_for(app, cx, "docker");
                app.click(cx, crate::screens::nav_id(Dest::Settings));
            },
            check: |app| {
                want(
                    !app.view.title_search.widget.is_open(),
                    "the search stayed open",
                )?;
                want(
                    app.model.page == Page::Settings,
                    format!("the press on Settings went to {:?}", app.model.page),
                )?;
                Ok("closed, and the press opened Settings".into())
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "search-enter-runs-a-command",
            act: |app, cx| {
                app.note = format!("{:?}", app.model.prefs.theme);
                search_for(app, cx, "theme: dark");
                app.press_key(cx, KeyName::Enter, NONE);
            },
            check: |app| {
                want(
                    !app.view.title_search.widget.is_open(),
                    "the command left the search open",
                )?;
                want(
                    app.model.prefs.theme == ThemeChoice::Dark && app.pal.dark,
                    format!("Theme: dark left {:?}", app.model.prefs.theme),
                )?;
                want(
                    app.view
                        .title_search
                        .recent
                        .first()
                        .is_some_and(|r| r == "theme: dark"),
                    "the search was not remembered",
                )?;
                Ok(format!(
                    "Theme: dark ran from the search (was {})",
                    app.note
                ))
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "search-opens-a-settings-row",
            act: |app, cx| {
                app.set_theme(cx, ThemeChoice::Bold);
                search_for(app, cx, "recent searches");
                app.press_key(cx, KeyName::Enter, NONE);
            },
            check: |app| {
                want(
                    app.model.page == Page::Settings,
                    format!("the settings row opened {:?}", app.model.page),
                )?;
                let row = app
                    .ctl(id("ClearRecentSearches"))
                    .ok_or("no Clear recent searches on the page")?
                    .rect;
                want(
                    app.view.page_area.contains(row.cx(), row.cy()),
                    format!("Clear recent searches at {row:?} is not in view"),
                )?;
                Ok("Settings scrolled to Privacy's Recent searches".into())
            },
            settle: 900,
            early: false,
        },
        Step {
            name: "search-reaches-every-palette-command",
            act: |app, cx| {
                use crate::search_bar::Target;
                use purge_ui_model::programs::strings;
                app.press_key(cx, KeyName::Char('k'), CTRL);
                let n = app.model.programs.page.ticked().len();
                let filters = app.model.programs.view.filters;
                let mark = |on| if on { " (on)" } else { "" };
                // Every entry the command palette had (its pages, the old pages' names and its
                // commands), by the title it had there.
                let titles = [
                    "Programs".to_string(),
                    "Uninstall".into(),
                    "History".into(),
                    "Settings".into(),
                    "Queue".into(),
                    "Leftovers".into(),
                    "History & undo".into(),
                    "Quarantine".into(),
                    format!("Uninstall the {n} selected…"),
                    "Filter the programs list".into(),
                    "Open install folder".into(),
                    "Search the web".into(),
                    "Refresh list".into(),
                    format!(
                        "Filter: {}{}",
                        strings::FILTER_PER_USER,
                        mark(filters.only_per_user)
                    ),
                    format!("Filter: {}{}", strings::FILTER_32, mark(filters.only_32)),
                    "Review leftovers".into(),
                    "Theme: light".into(),
                    "Theme: dark".into(),
                    "Theme: use Windows setting".into(),
                    "Theme: bold".into(),
                ];
                let mut missing = Vec::new();
                for t in &titles {
                    let title = &mut app.view.title_search;
                    title.widget.field_mut().field_mut().set_text(t);
                    title.update(&app.model);
                    let found = title.widget.results().iter().any(|r| {
                        r.title == *t
                            && matches!(
                                title.target(r.id),
                                Some(Target::Page(..) | Target::Command(_))
                            )
                    });
                    if !found {
                        missing.push(t.clone());
                    }
                }
                let title = &mut app.view.title_search;
                title.widget.field_mut().field_mut().set_text("");
                title.update(&app.model);
                app.press_key(cx, KeyName::Escape, NONE);
                app.note = format!("{} {missing:?}", titles.len());
            },
            check: |app| {
                want(
                    app.note == "20 []",
                    format!("palette entries not found: {}", app.note),
                )?;
                Ok("all 20 entries of the palette are search results".into())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "search-empty-state",
            act: |app, cx| search_for(app, cx, "photoshop elements 2025"),
            check: |app| {
                let s = &app.view.title_search.widget;
                want(
                    s.results().is_empty() && s.showing_empty(),
                    "no empty state for a query that matches nothing",
                )?;
                let e = s.empty().ok_or("no empty state")?;
                want(
                    e.text
                        .starts_with("Nothing matches “photoshop elements 2025”")
                        && e.buttons.len() == 2,
                    format!("the empty state says {:?}", e.text),
                )?;
                Ok(format!("{}; {}", e.text, search_drawn(app)?))
            },
            settle: 1500,
            early: true,
        },
        Step {
            name: "search-empty-clear-button",
            act: |app, cx| {
                if let Some(b) = app.view.title_search.widget.button_rect(1) {
                    app.click_at(cx, b.cx(), b.cy());
                }
            },
            check: |app| {
                let s = &app.view.title_search.widget;
                want(
                    s.is_open() && s.text().is_empty(),
                    "Clear did not empty the search",
                )?;
                want(
                    app.focus.is_focused(crate::search_bar::FIELD),
                    "Clear took the keyboard from the field",
                )?;
                Ok("Clear emptied the field and kept the list open".into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "search-escape-twice",
            act: |app, cx| {
                app.press_key(cx, KeyName::Escape, NONE);
                let s = &app.view.title_search.widget;
                let first = !s.is_open()
                    && s.text().is_empty()
                    && app.focus.is_focused(crate::search_bar::FIELD);
                app.press_key(cx, KeyName::Escape, NONE);
                app.note = first.to_string();
            },
            check: |app| {
                want(
                    app.note == "true",
                    "the first Escape did not close and clear with the field kept",
                )?;
                want(
                    app.focus.focused() == Some(crate::screens::nav_id(Dest::Settings)),
                    format!(
                        "the second Escape gave the keyboard to {:?}, not Settings",
                        app.focus.focused()
                    ),
                )?;
                Ok("Escape closed and cleared, then gave the keyboard back".into())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "search-high-contrast",
            act: |app, cx| {
                app.hc_forced = Some(true);
                app.event(cx, Event::Contrast(true));
                search_for(app, cx, "o");
            },
            check: |app| {
                want(app.hc, "the high-contrast palette is not in use")?;
                want(
                    app.view.title_search.widget.high_contrast(),
                    "the search draws without its contrast frames",
                )?;
                search_drawn(app)
            },
            settle: 1500,
            early: true,
        },
        Step {
            name: "search-high-contrast-empty",
            act: |app, cx| search_for(app, cx, "zzqx"),
            check: |app| {
                want(
                    app.view.title_search.widget.showing_empty(),
                    "no empty state in high contrast",
                )?;
                search_drawn(app)
            },
            settle: 1500,
            early: true,
        },
        Step {
            name: "search-contrast-off",
            act: |app, cx| {
                app.press_key(cx, KeyName::Escape, NONE);
                app.press_key(cx, KeyName::Escape, NONE);
                app.hc_forced = None;
                app.event(cx, Event::Contrast(false));
            },
            check: |app| {
                want(!app.hc, "contrast still on")?;
                want(
                    !app.view.title_search.widget.is_open(),
                    "the search is still open",
                )?;
                Ok("contrast off, the search closed".into())
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "search-show-in-list-reveals-with-two-ticks",
            act: |app, cx| {
                app.press_key(cx, KeyName::Char('1'), CTRL);
                let pr = &mut app.model.programs;
                let old: Vec<_> = pr.page.ticked().iter().cloned().collect();
                for id in old {
                    pr.untick(&id);
                }
                let ticks: Vec<_> = pr
                    .all
                    .iter()
                    .filter(|p| {
                        !p.removed
                            && matches!(p.name.as_str(), "Docker Desktop" | "PowerToys (Preview)")
                    })
                    .map(|p| p.id.clone())
                    .collect();
                let requests = pr.page.on_selection_changed(&ticks, &[]);
                pr.take(requests);
                pr.set_tab(Tab::Components);
                pr.set_query("docker");
                app.view.search.set_text("docker");
                let mut ids: Vec<_> = ticks.iter().map(ToString::to_string).collect();
                ids.sort_unstable();
                app.note = ids.join("\n");
                run_search_action(app, cx, "keepassxc", 0, "Show in list");
            },
            check: |app| {
                search_revealed_keepass(app)?;
                want(
                    app.model.programs.tab == Tab::Apps
                        && app.model.programs.query.is_empty()
                        && app.view.search.text().is_empty(),
                    "the obstructing tab and filter are still active",
                )?;
                Ok("revealed KeePassXC on Apps, cleared the obstructing filter and kept both ticks".into())
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "search-show-in-list-keeps-a-matching-filter",
            act: |app, cx| {
                retype_search(app, cx, "keepass");
                run_search_action(app, cx, "keepassxc", 0, "Show in list");
            },
            check: |app| {
                search_revealed_keepass(app)?;
                want(
                    app.model.programs.query == "keepass"
                        && app.view.search.text() == "keepass"
                        && !app.view.title_search.widget.is_open(),
                    "the matching filter was changed or the action did not run",
                )?;
                Ok("revealed KeePassXC and kept the Programs filter and both ticks".into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "search-open-folder-intent",
            act: |app, cx| {
                if let Some(link) = &mut app.link {
                    link.opened_folder = None;
                }
                run_search_action(app, cx, "keepassxc", 0, "Open folder");
            },
            check: |app| {
                let path = app
                    .link
                    .as_ref()
                    .and_then(|link| link.opened_folder.as_deref());
                want(
                    path == Some(r"C:\Program Files\KeePassXC\"),
                    format!("Open folder requested {path:?}"),
                )?;
                Ok(format!(
                    "Open folder requested {}",
                    path.unwrap_or_default()
                ))
            },
            settle: 1500,
            early: true,
        },
        Step {
            name: "search-uninstall-opens-a-single-program-confirmation",
            act: |app, cx| run_search_action(app, cx, "docker desktop", 0, "Uninstall…"),
            check: |app| {
                let title = confirming(app, "Docker Desktop")?;
                want(
                    app.model.flow.page.queue().count() == 1,
                    "search used the ticked batch",
                )?;
                Ok(title)
            },
            settle: 4500,
            early: true,
        },
        Step {
            name: "search-uninstall-cancelled",
            act: |app, cx| app.press_key(cx, KeyName::Escape, NONE),
            check: |app| {
                want(
                    !app.model.flow.dialog_open() && !app.model.flow.page.is_busy(),
                    "uninstall did not cancel",
                )?;
                Ok("closed the confirmation without starting the uninstaller".into())
            },
            settle: 500,
            early: true,
        },
        Step {
            name: "search-uninstall-reports-no-uninstaller",
            act: |app, cx| run_search_action(app, cx, "{e7f8", 0, "Uninstall…"),
            check: |app| {
                let toast = app.view.toast.as_ref().ok_or("no reason was reported")?;
                want(
                    toast.text == "No uninstaller is registered.",
                    toast.text.clone(),
                )?;
                want(
                    app.model.page == Page::Programs && !app.model.flow.dialog_open(),
                    "an uninstall opened",
                )?;
                Ok(toast.text.clone())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "search-scan-leftovers-offers-force-remove",
            act: |app, cx| {
                run_search_action(app, cx, "{e7f8", 0, "Scan leftovers");
            },
            check: |app| {
                want(
                    app.view.toast.is_none(),
                    "the earlier no-uninstaller toast was cleared",
                )?;
                let pr = &app.model.programs;
                let row = pr
                    .page
                    .current()
                    .and_then(|id| pr.page.row(id))
                    .ok_or("no inspected program")?;
                want(
                    row.name().starts_with("{E7F8"),
                    format!("inspected {:?}", row.name()),
                )?;
                force_open(
                    app,
                    &format!("Force remove {}?", row.name()),
                    "DialogCloseButton",
                )
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "search-forced-scan-cancelled",
            act: |app, cx| app.press_key(cx, KeyName::Escape, NONE),
            check: |app| {
                want(
                    !app.model.flow.dialog_open() && !app.model.flow.page.is_busy(),
                    "forced scan did not cancel",
                )?;
                Ok("closed the acknowledgement without scanning".into())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "search-put-back-asks-for-the-found-cleanup",
            act: |app, cx| {
                // Exercise the permission prompt and cancel before the restore reaches the broker.
                app.model.flow.elevation.explained = false;
                run_search_action(app, cx, "itunes", 2, "Put back…");
            },
            check: |app| {
                let history = &app.model.history.page;
                want(
                    app.model.page == Page::History
                        && history.selected().is_some_and(|s| s.name == "iTunes"),
                    "the iTunes cleanup is not selected",
                )?;
                let elevation = &app.model.flow.elevation;
                want(
                    elevation.showing() == Some(crate::link::Owner::History)
                        && !elevation.showing_read_only(),
                    "no restore permission prompt",
                )?;
                has(app, "DialogCloseButton")?;
                Ok("Put back all requested permission for the selected iTunes cleanup".into())
            },
            settle: 1000,
            early: true,
        },
        Step {
            name: "search-put-back-cancelled",
            act: |app, cx| app.press_key(cx, KeyName::Escape, NONE),
            check: |app| {
                want(
                    !app.model.flow.dialog_open() && app.model.history.page.prompt_declined(),
                    "restore permission was not declined",
                )?;
                Ok("closed the permission prompt without restoring".into())
            },
            settle: 300,
            early: true,
        },
        Step {
            name: "search-empty-scan-folder-opens-picker",
            act: |app, cx| {
                app.note.clear();
                search_for(app, cx, "photoshp");
                let search = &app.view.title_search.widget;
                if search.empty().is_some_and(|empty| {
                    empty
                        .buttons
                        .first()
                        .is_some_and(|(_, label)| label == "Scan a folder…")
                }) {
                    app.press_key(cx, KeyName::Tab, NONE);
                    app.press_key(cx, KeyName::Enter, NONE);
                }
            },
            check: |app| {
                want(
                    app.note == "intake folder picker",
                    "the search did not request the folder picker",
                )?;
                want(
                    !app.view.title_search.widget.is_open() && app.view.pmodal.is_none(),
                    "a search or intake sheet stayed open",
                )?;
                Ok("requested and cancelled the folder picker".into())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "search-empty-folder-picker-selection",
            act: |app, cx| {
                app.hc_forced = Some(true);
                app.event(cx, Event::Contrast(true));
                app.scripted_folder = Some(r"D:\Portable\ProcessExplorer".into());
                search_for(app, cx, "photoshp");
                app.press_key(cx, KeyName::Tab, NONE);
                app.press_key(cx, KeyName::Enter, NONE);
            },
            check: |app| {
                let plan = app
                    .drop_plan()
                    .ok_or("no intake sheet for the chosen folder")?;
                want(
                    app.hc && !app.view.title_search.widget.is_open(),
                    "the intake sheet owns focus in contrast",
                )?;
                want(
                    plan.folder.as_deref() == Some(r"D:\Portable\ProcessExplorer"),
                    "the selected folder reached the review",
                )?;
                want(!app.model.flow.page.is_busy(), "nothing scans until review")?;
                Ok("the chosen folder opened the normal intake sheet".into())
            },
            settle: 350,
            early: false,
        },
        page_step("search-close-folder-intake", |app, cx| {
            app.press_key(cx, KeyName::Escape, NONE);
            app.go(Page::History);
        }),
        Step {
            name: "search-enter-on-disabled-result-does-nothing",
            act: |app, cx| {
                search_for(app, cx, "export log");
                app.press_key(cx, KeyName::Enter, NONE);
            },
            check: |app| {
                let search = &app.view.title_search.widget;
                want(
                    search.is_open()
                        && search.text() == "export log"
                        && search.current_index() == Some(0)
                        && search.results().first().is_some_and(|row| {
                            row.title == "Export log…" && row.disabled.is_some()
                        }),
                    "Enter changed the search or the disabled result",
                )?;
                want(
                    app.model.page == Page::History && !app.model.flow.dialog_open(),
                    "Enter ran a disabled result",
                )?;
                Ok("Enter left the disabled Export log result on screen".into())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "search-busy-program-inert",
            act: |app, cx| {
                use purge_ui_model::pipeline::force::ForceTarget;
                let env = app.model.flow_env();
                // Leave the sample request pending at the model boundary, so a fast reply
                // cannot empty the busy state before the search has painted it.
                let _ = app.model.flow.page.begin_force(
                    ForceTarget::Folder {
                        path: r"D:\Portable\ProcessExplorer".parse().unwrap(),
                    },
                    env,
                );
                search_for(app, cx, "docker desktop");
                app.press_key(cx, KeyName::Enter, NONE);
            },
            check: |app| {
                let search = &app.view.title_search.widget;
                let reason = crate::model::STILL_RUNNING;
                want(
                    app.hc && app.model.flow.page.is_busy(),
                    "the sample scan is waiting in high contrast",
                )?;
                want(
                    search.is_open()
                        && search.results().first().is_some_and(|row| {
                            row.title == "Docker Desktop" && row.disabled.as_deref() == Some(reason)
                        }),
                    "the program row is disabled with the busy reason",
                )?;
                want(
                    app.model.page == Page::History && !app.model.flow.dialog_open(),
                    "Enter left the busy flow in place",
                )?;
                Ok("busy program cannot start an action".into())
            },
            settle: 350,
            early: false,
        },
    ]
}

pub(crate) fn prefs_notice_frame(app: &PurgeApp, p: &Painter) -> Result<String, String> {
    let notice = app
        .ctl(id("PrefsSaveNotice"))
        .ok_or("the notice was not drawn")?
        .rect;
    let (w, h) = app.view.drawn_size;
    let retry = app.ctl(id("PrefsRetry")).ok_or("Retry was not drawn")?.rect;
    want(
        notice.x > 0.0 && notice.right() < w && notice.bottom() < h,
        "notice leaves the page",
    )?;
    want(
        notice.contains(retry.x, retry.y)
            && retry.right() <= notice.right()
            && retry.bottom() <= notice.bottom(),
        "Retry leaves the notice",
    )?;
    want(
        !crate::screens::prefs_notice().is_closable(),
        "notice draws a close button",
    )?;
    let band_stops = app
        .ctls
        .iter()
        .filter(|c| {
            c.focusable
                && c.rect.h > 0.0
                && c.rect.w > 0.0
                && c.rect.right() > notice.x
                && c.rect.x < notice.right()
                && c.rect.bottom() > notice.y
                && c.rect.y < notice.bottom()
        })
        .map(|c| c.id)
        .collect::<Vec<_>>();
    want(
        band_stops == [id("PrefsRetry")],
        format!("unexpected focus stops in notice band: {band_stops:?}"),
    )?;
    // Sample the centre of the toolkit close glyph slot. It should be plain bar fill.
    use mdshared_ui::infobar::{CLOSE_SIZE, PAD};
    let x = ((notice.right() - PAD - CLOSE_SIZE / 2.0) * p.scale).floor() as usize;
    let y = ((notice.y + PAD + CLOSE_SIZE / 2.0) * p.scale).floor() as usize;
    let pixel = |x: usize, y: usize| {
        let at = (y * p.bmp.width as usize + x) * 4;
        p.bmp.pixels.get(at..at + 3)
    };
    let fill = pixel(x - 9, y);
    want(
        (y - 3..=y + 3).all(|y| (x - 3..=x + 3).all(|x| pixel(x, y) == fill)),
        "a glyph was painted in the notice close slot",
    )?;
    let ink = app.pal.page;
    for x in [notice.x - 5.0, notice.right() + 5.0] {
        let x = (x * p.scale).floor() as usize;
        let y = (notice.cy() * p.scale).floor() as usize;
        let at = (y * p.bmp.width as usize + x) * 4;
        want(
            p.bmp.pixels.get(at..at + 3) == Some(&[ink[2], ink[1], ink[0]]),
            format!(
                "unpainted notice margin on {:?} at {x}, {y}",
                app.model.page
            ),
        )?;
    }
    Ok(format!(
        "{:?} fits, with painted notice margins at {w} × {h}",
        app.model.page
    ))
}

fn prefs_notice_check(app: &PurgeApp) -> Result<String, String> {
    app.script_prefs_frame
        .clone()
        .ok_or("no notice frame was checked")?
}

fn prefs_notice_page(app: &mut PurgeApp, page: Page) {
    app.script_prefs_frame = None;
    app.note = format!("{page:?}");
    app.go(page);
}

fn prefs_notice_page_checked(app: &PurgeApp) -> Result<String, String> {
    want(
        app.note == format!("{:?}", app.model.page),
        "notice check is on the wrong page",
    )?;
    prefs_notice_check(app)
}

fn invoke_prefs_retry(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
    app.event(
        cx,
        Event::Action(accesskit::ActionRequest {
            action: accesskit::Action::Click,
            target_tree: accesskit::TreeId::ROOT,
            target_node: a11y::id("PrefsRetry"),
            data: None,
        }),
    );
}

fn prefs_retry_exposed(app: &PurgeApp) -> bool {
    let mut tree = a11y::Tree::new(a11y::id("PurgeWindow"));
    tree.begin();
    let focus = app.build_tree(&mut tree, "Purge", 1.0);
    tree.end(focus).nodes.iter().any(|(key, node)| {
        *key == a11y::id("PrefsRetry")
            && node.label() == Some("Retry")
            && node.supports_action(accesskit::Action::Click)
            && !node.is_hidden()
    })
}

fn prefs_tab_and_invoke(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
    app.focus
        .focus(crate::screens::nav_id(app.model.page.dest()));
    for _ in 0..app.ctls.len() {
        app.press_key(cx, KeyName::Tab, NONE);
        if app.focus.is_focused(id("PrefsRetry")) {
            break;
        }
    }
    if !app.focus.is_focused(id("PrefsRetry")) {
        app.note = "Tab did not reach Retry".into();
        return;
    }
    app.script_prefs_retry = Some(false);
    app.press_key(cx, KeyName::Enter, NONE);
    app.note = if app.script_prefs_retry.is_none() {
        String::new()
    } else {
        "Enter did not activate Retry".into()
    };
    app.script_prefs_retry = Some(false);
    invoke_prefs_retry(app, cx);
}

fn prefs_retry_checked(app: &PurgeApp) -> Result<String, String> {
    want(
        app.note.is_empty() && app.focus.is_focused(id("PrefsRetry")),
        &app.note,
    )?;
    want(
        prefs_retry_exposed(app) && app.script_prefs_retry.is_none(),
        "UIA could not invoke Retry",
    )?;
    want(
        app.view
            .toast
            .as_ref()
            .is_some_and(|t| t.text == "Still could not save your settings."),
        "another failed Retry gave no feedback",
    )?;
    Ok("Tab reached Retry, and Enter and UIA invoked it. The repeat failure showed a toast".into())
}

fn prefs_notice_steps() -> Vec<Step> {
    let mut steps = vec![Step {
        name: "prefs-notice-populated-frame",
        act: |app, cx| {
            app.go(Page::Programs);
            app.hc_forced = Some(false);
            app.set_backdrop(cx, false);
            app.set_theme(cx, ThemeChoice::Dark);
        },
        check: |app| {
            want(
                !app.view.prefs_save_failed
                    && app.model.page == Page::Programs
                    && app.ctl(LIST).is_some(),
                "ordinary Programs frame was not populated",
            )?;
            Ok("Programs drawn before the notice".into())
        },
        settle: 350,
        early: false,
    }];
    type NoticePage = (
        &'static str,
        &'static str,
        fn(&mut PurgeApp, &mut Cx<'_, ()>),
    );
    let pages: [NoticePage; 5] = [
        (
            "prefs-notice-programs",
            "prefs-retry-programs",
            |app, cx| {
                prefs_notice_page(app, Page::Programs);
                app.set_theme(cx, ThemeChoice::Light);
                app.prefs_save_result(cx, false);
            },
        ),
        (
            "prefs-notice-uninstall",
            "prefs-retry-uninstall",
            |app, _| prefs_notice_page(app, Page::Pipeline),
        ),
        (
            "prefs-notice-quarantine",
            "prefs-retry-quarantine",
            |app, _| prefs_notice_page(app, Page::Quarantine),
        ),
        ("prefs-notice-history", "prefs-retry-history", |app, _| {
            prefs_notice_page(app, Page::History)
        }),
        ("prefs-notice-settings", "prefs-retry-settings", |app, _| {
            prefs_notice_page(app, Page::Settings)
        }),
    ];
    for (page, retry, act) in pages {
        steps.push(Step {
            name: page,
            act,
            check: prefs_notice_page_checked,
            settle: 450,
            early: false,
        });
        steps.push(Step {
            name: retry,
            act: prefs_tab_and_invoke,
            check: prefs_retry_checked,
            settle: 350,
            early: false,
        });
    }
    steps.extend([
        Step {
            name: "prefs-notice-resize-and-theme",
            act: |app, cx| {
                app.script_prefs_size = Some(cx.size());
                app.script_prefs_frame = None;
                let mut size = cx.window().inner_size();
                size.width += 24;
                size.height += 24;
                let _ = cx.window().request_inner_size(size);
                app.set_theme(cx, ThemeChoice::Dark);
            },
            check: |app| {
                want(
                    app.script_prefs_size
                        .is_some_and(|size| size != app.view.drawn_size),
                    "the client did not resize",
                )?;
                prefs_notice_check(app)
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "prefs-notice-modal",
            act: |app, cx| {
                app.model.assist.dialog =
                    Some(crate::link::assist::Dialog::Shutdown(Default::default()));
                app.press_key(cx, KeyName::Tab, NONE);
            },
            check: |app| {
                want(
                    app.model.assist.shutdown_prompt()
                        && !prefs_retry_exposed(app)
                        && !app.focus.is_focused(id("PrefsRetry")),
                    "Retry was exposed inside the dialog",
                )?;
                Ok("dialog kept Retry out of its keyboard and automation scope".into())
            },
            settle: 350,
            early: false,
        },
        Step {
            name: "prefs-retry-behind-modal-refused",
            act: |app, cx| {
                app.script_prefs_retry = Some(true);
                invoke_prefs_retry(app, cx);
            },
            check: |app| {
                want(
                    app.view.prefs_save_failed && app.script_prefs_retry == Some(true),
                    "UIA invoked Retry behind the dialog",
                )?;
                Ok("UIA could not invoke Retry behind the dialog".into())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "prefs-retry-success-restores-focus",
            act: |app, cx| {
                app.press_key(cx, KeyName::Escape, NONE);
                app.focus.focus(id("PrefsRetry"));
                invoke_prefs_retry(app, cx);
            },
            check: |app| {
                want(
                    !app.view.prefs_save_failed && app.ctl(id("PrefsSaveNotice")).is_none(),
                    "saving did not clear the notice",
                )?;
                want(
                    app.focus.is_focused(crate::screens::nav_id(Dest::Settings)),
                    format!("focus after saving was {:?}", app.focus.focused()),
                )?;
                Ok("successful Retry cleared the notice and returned focus to Settings".into())
            },
            settle: 350,
            early: false,
        },
        Step {
            name: "prefs-close-surfaces-failure",
            act: |app, cx| {
                app.prefs_save_result(cx, false);
                app.script_prefs_retry = Some(false);
                app.script_prefs_exit = Some(false);
                app.event(cx, Event::CloseRequested);
            },
            check: |app| {
                want(
                    app.script_prefs_retry.is_none(),
                    "close did not retry the failed save",
                )?;
                want(
                    app.script_prefs_exit == Some(false) && app.view.prefs_save_failed,
                    "close hid the failure",
                )?;
                want(
                    app.focus.is_focused(id("PrefsRetry")),
                    "close failure did not focus Retry",
                )?;
                Ok("close retried and left the failure available".into())
            },
            settle: 350,
            early: false,
        },
        Step {
            name: "prefs-second-close-can-exit",
            act: |app, cx| {
                app.event(cx, Event::CloseRequested);
                app.note = (app.script_prefs_exit.take() == Some(true)).to_string();
            },
            check: |app| {
                want(app.note == "true", "a second close could not exit")?;
                Ok("a second close exited with the settings still applied for this session".into())
            },
            settle: 350,
            early: false,
        },
    ]);
    steps
}

fn sample_program_entries() -> Vec<purge_ui_model::programs::ProgramEntry> {
    use purge_client::{Answer, ClientEvent, Engine, SampleEngine, Sink};
    use purge_rpc::methods::{NoParams, StdioCall};
    use std::sync::{Arc, Mutex};

    let got: Arc<Mutex<Vec<ClientEvent>>> = Arc::default();
    let into = got.clone();
    let sink = Sink::from_fn(move |e| into.lock().unwrap().push(e));
    let engine = SampleEngine::new(sink);
    engine.request(StdioCall::ProgramsList(NoParams {}));
    let list = got
        .lock()
        .unwrap()
        .drain(..)
        .find_map(|e| match e {
            ClientEvent::Reply {
                result: Ok(Answer::Programs(l)),
                ..
            } => Some(l),
            _ => None,
        })
        .expect("the sample list");
    purge_ui_model::programs::ProgramEntry::from_list(&list.rows, &list.patches)
}

fn seed_removed_programs(
    app: &mut PurgeApp,
    entries: Vec<purge_ui_model::programs::ProgramEntry>,
    disappeared: Vec<purge_rpc::methods::ProgramRef>,
) {
    let mut pr = crate::model::Programs::new(
        crate::clock::programs(),
        purge_client::sample::sample_has_record,
    );
    let r = pr.page.on_list(Ok(entries));
    pr.take(r);
    let r = pr
        .page
        .on_changes(Some(purge_rpc::methods::InventoryChanges {
            disappeared,
            appeared: Vec::new(),
        }));
    pr.take(r);
    let r = pr.page.on_first_frame();
    pr.take(r);
    pr.loaded = true;
    app.model.programs = pr;
    app.view.search.clear();
    app.view.page_dirty = true;
}

fn fresh_removed_targets(
    entries: &[purge_ui_model::programs::ProgramEntry],
) -> (
    purge_rpc::methods::ProgramRef,
    purge_rpc::methods::ProgramRef,
) {
    let notion = purge_client::sample::sample_removed()[0].clone();
    let firefox = entries
        .iter()
        .find(|e| e.entry.display_name.contains("Firefox"))
        .map(|e| purge_rpc::methods::ProgramRef {
            program_id: e.entry.program_id.clone(),
            name: e.entry.display_name.clone(),
        })
        .expect("sample Firefox");
    (notion, firefox)
}

/// Removed-program ("Review leftovers") flow starting from a fresh pipeline state (`target().is_none()`):
/// idle baseline -> external review -> receipt -> Done -> second external review -> holder choice ->
/// Back to review -> Skip -> Go to Programs -> normal uninstall cancelled -> external review
/// overriding the incomplete uninstall.
fn removed_review_idle_steps() -> Vec<Step> {
    vec![
        Step {
            name: "removed-fresh-idle",
            act: |app, _| {
                app.model.flow.page = purge_ui_model::pipeline::UninstallPage::new();
                app.model
                    .flow
                    .page
                    .set_start_values(app.model.prefs.start_values(app.model.sample()));
                app.model.flow.leftovers =
                    purge_ui_model::leftovers::LeftoversModel::new(crate::flow::Flow::options());
                app.model.flow.external_shown = false;
                app.model.flow.forced_shown = None;
                app.model.flow.watch_shown = None;
                app.model.flow.confirm = None;
                app.model.flow.takeover = None;
                app.model.flow.force = None;
                app.view.ask = None;
                app.go(Page::Pipeline);
            },
            check: |app| {
                want(app.model.page == Page::Pipeline, "on Uninstall")?;
                want(
                    app.model.flow.page.target().is_none(),
                    "no uninstall target",
                )?;
                want(
                    label_of(app, "EmptyCard") == "No uninstall in progress",
                    format!("idle card is {:?}", label_of(app, "EmptyCard")),
                )?;
                has(app, "GoPrograms")?;
                want(
                    label_of(app, "StatusLeft") == "Nothing is running",
                    format!("status strip is {:?}", label_of(app, "StatusLeft")),
                )?;
                Ok("fresh Uninstall page shows idle card".into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "removed-fresh-review",
            act: |app, _| {
                let entries = sample_program_entries();
                let (notion, firefox) = fresh_removed_targets(&entries);
                seed_removed_programs(app, entries, vec![notion.clone(), firefox]);
                app.go(Page::Programs);
                let pr = &mut app.model.programs;
                let r = pr.page.check_removed(&notion.program_id);
                pr.take(r);
            },
            check: |app| {
                want(app.model.page == Page::Pipeline, "on Uninstall")?;
                want(
                    app.model.flow.page.target().is_none(),
                    "still no uninstall target",
                )?;
                let l = &app.model.flow.leftovers;
                want(
                    l.phase() == LeftoversPhase::Review,
                    format!("review phase is {:?}", l.phase()),
                )?;
                want(
                    app.ctl(id("EmptyCard")).is_none(),
                    "idle card must not show over external review",
                )?;
                want(
                    app.ctl(id("StepperHost")).is_none(),
                    "external review has no uninstall stepper",
                )?;
                want(
                    label_of(app, "LeftoversTitleText") == "Leftovers of Notion",
                    format!("title is {:?}", label_of(app, "LeftoversTitleText")),
                )?;
                want(
                    label_of(app, "SubtitleText").contains("External scan"),
                    format!("subtitle is {:?}", label_of(app, "SubtitleText")),
                )?;
                want(
                    label_of(app, "StatusLeft") == "Notion \u{b7} External scan",
                    format!("status strip is {:?}", label_of(app, "StatusLeft")),
                )?;
                let bars = bar_texts(app);
                want(
                    bars.iter().any(|b| {
                        b.starts_with("Removed outside Purge.")
                            && b.contains("This list comes from")
                    }),
                    format!("external bar missing: {bars:?}"),
                )?;
                for name in [
                    "MoveButton",
                    "VerdictText",
                    "ScanBarImage",
                    "SkipReviewButton",
                ] {
                    has(app, name)?;
                }
                Ok("external review drawn with no uninstall target".into())
            },
            settle: 4500,
            early: true,
        },
        Step {
            name: "removed-fresh-receipt",
            act: |app, cx| {
                app.click(cx, id("MoveButton"));
            },
            check: |app| {
                want(app.model.page == Page::Pipeline, "on Uninstall")?;
                want(
                    app.model.flow.page.target().is_none(),
                    "no uninstall target",
                )?;
                want(
                    app.model.flow.leftovers.phase() == LeftoversPhase::Result,
                    format!("phase is {:?}", app.model.flow.leftovers.phase()),
                )?;
                want(
                    app.ctl(id("EmptyCard")).is_none(),
                    "idle card must not show over receipt",
                )?;
                want(
                    label_of(app, "LeftoversTitleText") == "Uninstall",
                    format!("title is {:?}", label_of(app, "LeftoversTitleText")),
                )?;
                want(
                    label_of(app, "SubtitleText") == "Cleanup result \u{b7} Notion",
                    format!("subtitle is {:?}", label_of(app, "SubtitleText")),
                )?;
                for name in [
                    "ResultTitleText",
                    "DoneButton",
                    "UndoAllButton",
                    "OpenHistory",
                ] {
                    has(app, name)?;
                }
                Ok(label_of(app, "ResultTitleText"))
            },
            settle: 5000,
            early: true,
        },
        Step {
            name: "removed-fresh-done",
            act: |app, cx| {
                app.click(cx, id("DoneButton"));
            },
            check: |app| {
                want(
                    app.model.page == Page::Programs,
                    "Done returned to Programs",
                )?;
                want(app.model.flow.page.target().is_none(), "still no target")?;
                Ok("Done returned to Programs".into())
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "removed-fresh-second-review",
            act: |app, _| {
                let entries = sample_program_entries();
                let (_, firefox) = fresh_removed_targets(&entries);
                let pr = &mut app.model.programs;
                let r = pr.page.check_removed(&firefox.program_id);
                pr.take(r);
            },
            check: |app| {
                want(app.model.page == Page::Pipeline, "on Uninstall")?;
                want(
                    app.model.flow.page.target().is_none(),
                    "no uninstall target",
                )?;
                want(
                    app.model.flow.leftovers.phase() == LeftoversPhase::Review,
                    format!("phase is {:?}", app.model.flow.leftovers.phase()),
                )?;
                want(app.ctl(id("EmptyCard")).is_none(), "no idle card")?;
                want(app.ctl(id("StepperHost")).is_none(), "no stepper")?;
                want(
                    label_of(app, "LeftoversTitleText").starts_with("Leftovers of Mozilla Firefox"),
                    format!("title is {:?}", label_of(app, "LeftoversTitleText")),
                )?;
                let bars = bar_texts(app);
                want(
                    bars.iter().any(|b| b.starts_with("Removed outside Purge.")),
                    format!("external bar missing: {bars:?}"),
                )?;
                has(app, "MoveButton")?;
                Ok(label_of(app, "LeftoversTitleText"))
            },
            settle: 4500,
            early: true,
        },
        Step {
            name: "removed-fresh-holder-choice",
            act: |app, cx| {
                let held = crate::sample_broker::HELD_SAMPLE_ITEM.parse().unwrap();
                app.model.flow.leftovers.set_checked(&held, true);
                app.click(cx, id("MoveButton"));
            },
            check: |app| {
                want(
                    app.model.flow.page.target().is_none(),
                    "no uninstall target",
                )?;
                want(
                    app.model.flow.leftovers.locker_offers().is_some(),
                    "holder choice open",
                )?;
                want(app.ctl(id("EmptyCard")).is_none(), "no idle card")?;
                want(
                    label_of(app, "SubtitleText") == ltext::LOCKER_SUBTITLE,
                    format!("subtitle is {:?}", label_of(app, "SubtitleText")),
                )?;
                for name in [
                    "LockerTitleText",
                    "CloseLockersButton",
                    "RebootLockersButton",
                    "BackToReview",
                ] {
                    has(app, name)?;
                }
                Ok(label_of(app, "LockerTitleText"))
            },
            settle: 3000,
            early: true,
        },
        Step {
            name: "removed-fresh-back-to-review",
            act: |app, cx| {
                app.click(cx, id("BackToReview"));
            },
            check: |app| {
                want(
                    app.model.flow.page.target().is_none(),
                    "no uninstall target",
                )?;
                want(
                    app.model.flow.leftovers.phase() == LeftoversPhase::Review,
                    "returned to review",
                )?;
                want(app.ctl(id("EmptyCard")).is_none(), "no idle card")?;
                has(app, "MoveButton")?;
                has(app, "SkipReviewButton")?;
                Ok("Back to review kept external review".into())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "removed-fresh-skip-ask",
            act: |app, cx| {
                app.click(cx, id("SkipReviewButton"));
            },
            check: |app| {
                want(
                    app.view.ask == Some(crate::view::Ask::SkipReview),
                    "Skip confirmation open",
                )?;
                has(app, "AskOkButton")?;
                Ok(ltext::SKIP_TITLE.into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "removed-fresh-skipped",
            act: |app, cx| {
                app.click(cx, id("AskOkButton"));
            },
            check: |app| {
                want(
                    app.model.flow.page.target().is_none(),
                    "no uninstall target",
                )?;
                want(app.model.flow.leftovers.review_skipped(), "review skipped")?;
                want(
                    app.ctl(id("EmptyCard")).is_none(),
                    "skipped external review must not draw the idle card",
                )?;
                want(
                    label_of(app, "EmptyTitle") == ltext::SKIPPED_TITLE,
                    format!("EmptyTitle is {:?}", label_of(app, "EmptyTitle")),
                )?;
                want(
                    label_of(app, "StatusLeft") == app.model.flow.leftovers.subtitle(),
                    format!("StatusLeft is {:?}", label_of(app, "StatusLeft")),
                )?;
                has(app, "GoPrograms")?;
                Ok(ltext::SKIPPED_TITLE.into())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "removed-fresh-skip-to-programs",
            act: |app, cx| {
                app.click(cx, id("GoPrograms"));
            },
            check: |app| {
                want(app.model.page == Page::Programs, "on Programs")?;
                want(app.model.flow.page.target().is_none(), "still no target")?;
                Ok("Go to Programs returned to Programs".into())
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "removed-fresh-pick-normal",
            act: |app, cx| {
                plain_programs(app, cx);
                let pr = &app.model.programs;
                let row = pr
                    .rows
                    .iter()
                    .position(|&n| pr.all[n].quiet && !pr.all[n].removed)
                    .unwrap_or(0);
                click_row(app, cx, row);
            },
            check: |app| {
                want(app.model.page == Page::Programs, "on Programs")?;
                has(app, "DUninstallButton")?;
                Ok("selected normal uninstall target".into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "removed-fresh-then-normal-uninstall",
            act: |app, cx| {
                app.click(cx, id("DUninstallButton"));
            },
            check: |app| {
                want(
                    app.model.flow.confirm.is_some(),
                    format!("normal uninstall confirm opened: {:?}", bar_texts(app)),
                )?;
                want(app.model.page == Page::Pipeline, "on Uninstall")?;
                want(
                    !app.model.flow.showing_external(),
                    "normal uninstall cleared external_shown",
                )?;
                Ok("normal uninstall confirmation opened".into())
            },
            settle: 3500,
            early: true,
        },
        Step {
            name: "removed-fresh-normal-cancelled",
            act: |app, cx| {
                app.click(cx, id("ConfirmNotNowButton"));
            },
            check: |app| {
                want(app.model.page == Page::Pipeline, "on Uninstall")?;
                want(app.model.flow.page.target().is_some(), "has target")?;
                want(!app.model.flow.page.ready(), "not ready")?;
                want(!app.model.flow.page.is_busy(), "not busy")?;
                has(app, "StepperHost")?;
                has(app, "ProgramNameText")?;
                want(
                    app.ctl(id("LeftoversTitleText")).is_none(),
                    "cancelled uninstall stays on its run view",
                )?;
                Ok("cancelled normal uninstall drew run view".into())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "removed-after-cancelled-start",
            act: |app, _| {
                let entries = sample_program_entries();
                let (notion, _) = fresh_removed_targets(&entries);
                seed_removed_programs(app, entries, vec![notion.clone()]);
                app.go(Page::Programs);
                let pr = &mut app.model.programs;
                let r = pr.page.check_removed(&notion.program_id);
                pr.take(r);
            },
            check: |app| {
                want(
                    app.model.flow.takeover.is_some()
                        || (app.model.flow.external_shown
                            && app.model.flow.leftovers.phase() == LeftoversPhase::Review),
                    "takeover or external review appeared",
                )?;
                Ok("started external review after cancelled uninstall".into())
            },
            // Wait past ARM_DELAY so TakeoverEndButton is armed for the next step.
            settle: 900,
            early: false,
        },
        Step {
            name: "removed-after-cancelled-review",
            act: end_the_other_session,
            check: |app| {
                want(app.model.page == Page::Pipeline, "on Uninstall")?;
                want(
                    app.model.flow.page.target().is_some() && !app.model.flow.page.ready(),
                    "pipeline still has incomplete target",
                )?;
                want(
                    app.model.flow.leftovers.phase() == LeftoversPhase::Review,
                    format!("phase is {:?}", app.model.flow.leftovers.phase()),
                )?;
                want(app.ctl(id("EmptyCard")).is_none(), "no idle card")?;
                want(
                    app.ctl(id("StepperHost")).is_none(),
                    "external review must override incomplete uninstall stepper",
                )?;
                want(
                    label_of(app, "LeftoversTitleText") == "Leftovers of Notion",
                    format!("title is {:?}", label_of(app, "LeftoversTitleText")),
                )?;
                want(
                    label_of(app, "StatusLeft") == "Notion \u{b7} External scan",
                    format!("status strip is {:?}", label_of(app, "StatusLeft")),
                )?;
                let bars = bar_texts(app);
                want(
                    bars.iter().any(|b| b.starts_with("Removed outside Purge.")),
                    format!("external bar missing: {bars:?}"),
                )?;
                Ok("external review overrode incomplete uninstall".into())
            },
            settle: 4500,
            early: true,
        },
        Step {
            name: "removed-after-cancelled-skip-ask",
            act: |app, cx| {
                app.click(cx, id("SkipReviewButton"));
            },
            check: |app| {
                want(
                    app.view.ask == Some(crate::view::Ask::SkipReview),
                    "Skip confirmation open",
                )?;
                has(app, "AskOkButton")?;
                Ok(ltext::SKIP_TITLE.into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "removed-after-cancelled-skip-returns-to-run",
            act: |app, cx| {
                app.click(cx, id("AskOkButton"));
            },
            check: |app| {
                want(app.model.page == Page::Pipeline, "on Uninstall")?;
                want(
                    app.model.flow.page.target().is_some() && !app.model.flow.page.ready(),
                    "incomplete target still present",
                )?;
                want(app.model.flow.leftovers.review_skipped(), "review skipped")?;
                want(
                    !app.model.flow.showing_external(),
                    "ended external review yields to incomplete run",
                )?;
                has(app, "StepperHost")?;
                has(app, "ProgramNameText")?;
                want(
                    app.ctl(id("LeftoversTitleText")).is_none(),
                    "no stale leftovers header",
                )?;
                want(
                    app.ctl(id("EmptyTitle")).is_none(),
                    "must not stay trapped on the skipped end card",
                )?;
                let bars = bar_texts(app);
                want(
                    bars.iter().any(|b| b.starts_with("Uninstall cancelled.")),
                    format!("cancelled run bar missing: {bars:?}"),
                )?;
                want(
                    app.ctls
                        .iter()
                        .any(|c| c.id.0 == "BarButton" && c.label == "Start over"),
                    format!(
                        "Start over button missing: {:?}",
                        app.ctls
                            .iter()
                            .filter(|c| c.id.0 == "BarButton")
                            .map(|c| (c.id, &c.label))
                            .collect::<Vec<_>>()
                    ),
                )?;
                Ok("skipping external review returned to incomplete uninstall run".into())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "removed-bulk-seed",
            act: |app, _| {
                let entries = sample_program_entries();
                let (notion, _) = fresh_removed_targets(&entries);
                let mut disappeared = vec![notion];
                for k in 1..7 {
                    disappeared.push(purge_rpc::methods::ProgramRef {
                        program_id: format!("HKLM|64|BulkGone{k}").parse().expect("id"),
                        name: format!("Bulk App {k}"),
                    });
                }
                seed_removed_programs(app, entries, disappeared);
                app.go(Page::Programs);
                app.view.list.jump_top();
            },
            check: |app| {
                want(app.model.page == Page::Programs, "on Programs")?;
                has(app, "RemovedSelectAll")?;
                has(app, "RemovedClear")?;
                has(app, "RemovedDismissSelected")?;
                want(enabled(app, "RemovedSelectAll"), "Select all enabled")?;
                want(!enabled(app, "RemovedClear"), "Clear disabled when empty")?;
                want(
                    !enabled(app, "RemovedDismissSelected"),
                    "Dismiss selected disabled when empty",
                )?;
                want(
                    label_of(app, "RemovedDismissSelected") == "Dismiss selected",
                    format!("label is {:?}", label_of(app, "RemovedDismissSelected")),
                )?;
                want(
                    label_of(app, "AttnShowAll") == "Show all 8",
                    format!("Show all label is {:?}", label_of(app, "AttnShowAll")),
                )?;
                // One Tab stop per row: RemovedTick is clickable/UIA but not separately focusable.
                let ticks: Vec<_> = app
                    .ctls
                    .iter()
                    .filter(|c| c.id.0 == "RemovedTick")
                    .collect();
                want(
                    ticks.len() == 5,
                    format!("expected 5 ticks, got {}", ticks.len()),
                )?;
                want(
                    ticks.iter().all(|c| !c.focusable),
                    "RemovedTick must not add a second Tab stop",
                )?;
                // UIA: multiselectable RemovedList ListBox nesting tick and text under each row.
                let mut tree = mdshared_ui::a11y::Tree::new(mdshared_ui::a11y::id("PurgeWindow"));
                app.build_tree(&mut tree, "Purge", 1.0);
                let list_node = tree
                    .get_mut(mdshared_ui::a11y::id("RemovedList"))
                    .ok_or("RemovedList ListBox missing from a11y tree")?;
                want(
                    list_node.is_multiselectable(),
                    "RemovedList ListBox must be multiselectable",
                )?;
                let first_row = app
                    .ctls
                    .iter()
                    .find(|c| c.id.0 == "RemovedRow")
                    .ok_or("no RemovedRow")?;
                let row_node = tree
                    .get_mut(mdshared_ui::a11y::id(&first_row.id.author()))
                    .ok_or("RemovedRow missing from a11y tree")?;
                let row_children = row_node.children().to_vec();
                let tick_nid = mdshared_ui::a11y::id(&Id("RemovedTick", first_row.id.1).author());
                let name_nid = mdshared_ui::a11y::id(&Id("RemovedName", first_row.id.1).author());
                let line_nid = mdshared_ui::a11y::id(&Id("RemovedLine", first_row.id.1).author());
                want(
                    row_children.contains(&tick_nid)
                        && row_children.contains(&name_nid)
                        && row_children.contains(&line_nid),
                    format!("RemovedRow children missing tick/name/line: {row_children:?}"),
                )?;
                // Disabled Dismiss selected keeps its UIA description without a dead hover tooltip.
                let dismiss_node = tree
                    .get_mut(mdshared_ui::a11y::id("RemovedDismissSelected"))
                    .ok_or("RemovedDismissSelected missing from a11y tree")?;
                want(
                    dismiss_node.description()
                        == Some(purge_ui_model::programs::strings::removed::DISMISS_SELECTED_HINT),
                    format!("description was {:?}", dismiss_node.description()),
                )?;
                Ok("7 removed rows seeded with nested UIA ListBox and one Tab stop per row".into())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "removed-bulk-click-tick-and-uia",
            act: |app, cx| {
                let rows: Vec<Id> = app
                    .ctls
                    .iter()
                    .filter(|c| c.id.0 == "RemovedRow")
                    .map(|c| c.id)
                    .collect();
                let ticks: Vec<Id> = app
                    .ctls
                    .iter()
                    .filter(|c| c.id.0 == "RemovedTick")
                    .map(|c| c.id)
                    .collect();
                // Plain click on rows 0 and 2 toggles both.
                app.click(cx, rows[0]);
                app.click(cx, rows[2]);
                // Shift+click on tick 4 extends range from anchor 2 through 4 -> [0, 2, 3, 4].
                app.fake_mods = Some(SHIFT);
                app.click(cx, ticks[4]);
                app.fake_mods = None;
                // Plain click on tick 3 untoggles only row 3 -> [0, 2, 4].
                app.click(cx, ticks[3]);
                // UIA Click while Shift is held must ignore live mods (plain toggle only: add then remove row 1).
                let row1_node = mdshared_ui::a11y::id(&rows[1].author());
                let tick1_node = mdshared_ui::a11y::id(&ticks[1].author());
                app.fake_mods = Some(SHIFT);
                app.event(
                    cx,
                    Event::Action(accesskit::ActionRequest {
                        action: accesskit::Action::Click,
                        target_tree: accesskit::TreeId::ROOT,
                        target_node: row1_node,
                        data: None,
                    }),
                );
                app.event(
                    cx,
                    Event::Action(accesskit::ActionRequest {
                        action: accesskit::Action::Click,
                        target_tree: accesskit::TreeId::ROOT,
                        target_node: tick1_node,
                        data: None,
                    }),
                );
                app.fake_mods = None;
                // UIA Focus on row 2 updates the cursor.
                let row2_node = mdshared_ui::a11y::id(&rows[2].author());
                app.event(
                    cx,
                    Event::Action(accesskit::ActionRequest {
                        action: accesskit::Action::Focus,
                        target_tree: accesskit::TreeId::ROOT,
                        target_node: row2_node,
                        data: None,
                    }),
                );
            },
            check: |app| {
                let g = app
                    .model
                    .programs
                    .view
                    .removed
                    .as_ref()
                    .ok_or("no removed group")?;
                let sel: Vec<usize> = app.model.programs.removed_sel().iter().collect();
                want(
                    sel == vec![0, 2, 4] && g.selected_count == 3,
                    format!("sel={sel:?} count={}", g.selected_count),
                )?;
                want(
                    app.model.programs.removed_sel().cursor() == Some(2),
                    format!(
                        "UIA Focus cursor was {:?}",
                        app.model.programs.removed_sel().cursor()
                    ),
                )?;
                want(
                    label_of(app, "RemovedDismissSelected") == "Dismiss selected (3)",
                    format!("label is {:?}", label_of(app, "RemovedDismissSelected")),
                )?;
                Ok(
                    "row/tick click, Shift-tick range, UIA plain toggle and UIA Focus cursor"
                        .into(),
                )
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "removed-bulk-key-down",
            act: |app, cx| {
                let row0 = app
                    .ctls
                    .iter()
                    .find(|c| c.id.0 == "RemovedRow")
                    .expect("row 0")
                    .id;
                app.focus.focus(row0);
                app.press_key(cx, KeyName::Down, NONE);
            },
            check: |app| {
                let row1 = app
                    .ctls
                    .iter()
                    .filter(|c| c.id.0 == "RemovedRow")
                    .nth(1)
                    .ok_or("row 1")?
                    .id;
                want(
                    app.focus.focused() == Some(row1),
                    format!("focus after Down was {:?}", app.focus.focused()),
                )?;
                want(
                    app.model.programs.removed_sel().cursor() == Some(1),
                    "cursor moved to 1",
                )?;
                let sel: Vec<usize> = app.model.programs.removed_sel().iter().collect();
                want(
                    sel == vec![0, 2, 4],
                    format!("Down must not change selection: {sel:?}"),
                )?;
                Ok("Down moved focus and cursor to row 1 without changing selection".into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "removed-bulk-key-space",
            act: |app, cx| {
                app.press_key(cx, KeyName::Space, NONE);
            },
            check: |app| {
                let sel: Vec<usize> = app.model.programs.removed_sel().iter().collect();
                want(
                    sel == vec![0, 1, 2, 4],
                    format!("Space should toggle row 1 on: {sel:?}"),
                )?;
                want(
                    label_of(app, "RemovedDismissSelected") == "Dismiss selected (4)",
                    format!("label is {:?}", label_of(app, "RemovedDismissSelected")),
                )?;
                Ok("Space toggled row 1 on".into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "removed-bulk-key-ctrl-a",
            act: |app, cx| {
                app.press_key(cx, KeyName::Char('a'), CTRL);
            },
            check: |app| {
                let g = app
                    .model
                    .programs
                    .view
                    .removed
                    .as_ref()
                    .ok_or("no removed group")?;
                want(
                    g.selected_count == 5 && g.hidden_selected_count == 0,
                    format!(
                        "Ctrl+A selects shown rows only: selected={} hidden={}",
                        g.selected_count, g.hidden_selected_count
                    ),
                )?;
                want(
                    label_of(app, "RemovedDismissSelected") == "Dismiss selected (5)",
                    format!("label is {:?}", label_of(app, "RemovedDismissSelected")),
                )?;
                Ok("Ctrl+A selected the 5 shown rows only".into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "removed-bulk-select-all-hidden-and-focus",
            act: |app, cx| {
                app.focus.focus(id("RemovedSelectAll"));
                app.press_key(cx, KeyName::Space, NONE);
            },
            check: |app| {
                let g = app
                    .model
                    .programs
                    .view
                    .removed
                    .as_ref()
                    .ok_or("no removed group")?;
                want(
                    g.selected_count == 7 && g.hidden_selected_count == 2 && g.all_selected,
                    format!(
                        "Select all selected {} ({} hidden)",
                        g.selected_count, g.hidden_selected_count
                    ),
                )?;
                want(
                    label_of(app, "RemovedDismissSelected")
                        == "Dismiss selected (7 \u{b7} 2 hidden)",
                    format!("label is {:?}", label_of(app, "RemovedDismissSelected")),
                )?;
                want(
                    app.focus.focused() == Some(id("RemovedSelectAll")),
                    format!(
                        "focus must stay on Select all, got {:?}",
                        app.focus.focused()
                    ),
                )?;
                Ok("Select all selected all 7 (2 hidden) and kept focus on Select all".into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "removed-bulk-escape-when-hidden-preserves-selection",
            act: |app, cx| {
                app.click(cx, id("TabComponents"));
                app.press_key(cx, KeyName::Escape, NONE);
            },
            check: |app| {
                let g = app
                    .model
                    .programs
                    .view
                    .removed
                    .as_ref()
                    .ok_or("no removed group")?;
                want(
                    g.selected_count == 7,
                    format!(
                        "Escape while removed group is hidden must keep selection: {}",
                        g.selected_count
                    ),
                )?;
                Ok("Escape on Components preserved removed selection".into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "removed-bulk-escape-from-attn-ctl",
            act: |app, cx| {
                app.click(cx, id("TabApps"));
            },
            check: |app| {
                has(app, "AttnShowAll")?;
                Ok("returned to Apps with Needs attention visible".into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "removed-bulk-escape-clears",
            act: |app, cx| {
                app.focus.focus(id("AttnShowAll"));
                app.press_key(cx, KeyName::Escape, NONE);
            },
            check: |app| {
                let g = app
                    .model
                    .programs
                    .view
                    .removed
                    .as_ref()
                    .ok_or("no removed group")?;
                want(
                    g.selected_count == 0,
                    "Escape from AttnShowAll cleared selection",
                )?;
                want(
                    app.model.programs.removed_sel().cursor().is_none()
                        && app.model.programs.removed_sel().anchor().is_none(),
                    "Escape/Clear reset cursor and anchor",
                )?;
                want(
                    !enabled(app, "RemovedDismissSelected"),
                    "Dismiss selected disabled after Escape",
                )?;
                Ok("Escape from AttnShowAll cleared selection and reset cursor/anchor".into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "removed-bulk-select-all-before-clear",
            act: |app, cx| {
                app.click(cx, id("RemovedSelectAll"));
            },
            check: |app| {
                want(
                    enabled(app, "RemovedClear"),
                    "Clear enabled after Select all",
                )?;
                Ok("Select all enabled Clear".into())
            },
            settle: 350,
            early: false,
        },
        Step {
            name: "removed-bulk-shift-after-clear",
            act: |app, cx| {
                let row0 = app
                    .ctls
                    .iter()
                    .find(|c| c.id.0 == "RemovedRow")
                    .expect("row 0")
                    .id;
                // Select all -> Clear -> Shift+click row 0 selects ONLY row 0.
                app.click(cx, id("RemovedClear"));
                app.fake_mods = Some(SHIFT);
                app.click(cx, row0);
                app.fake_mods = None;
            },
            check: |app| {
                let sel: Vec<usize> = app.model.programs.removed_sel().iter().collect();
                want(
                    sel == vec![0],
                    format!("Select all -> Clear -> Shift+click 0 gave {sel:?}"),
                )?;
                Ok("Select all -> Clear -> Shift+click row 0 selected only row 0".into())
            },
            settle: 350,
            early: false,
        },
        Step {
            name: "removed-bulk-arrow-anchor-and-shift-shrink",
            act: |app, cx| {
                // Starting with row 0 clicked & focused: Down x 3 -> Shift+Down selects 3..=4, then Shift+Up shrinks to [3].
                app.press_key(cx, KeyName::Down, NONE);
                app.press_key(cx, KeyName::Down, NONE);
                app.press_key(cx, KeyName::Down, NONE);
                app.press_key(cx, KeyName::Down, SHIFT);
            },
            check: |app| {
                let sel: Vec<usize> = app.model.programs.removed_sel().iter().collect();
                want(
                    sel == vec![3, 4],
                    format!("Down x 3 then Shift+Down gave {sel:?}"),
                )?;
                Ok("Down x 3 moved anchor; Shift+Down selected [3, 4]".into())
            },
            settle: 350,
            early: false,
        },
        Step {
            name: "removed-bulk-shift-up-shrinks",
            act: |app, cx| {
                app.press_key(cx, KeyName::Up, SHIFT);
            },
            check: |app| {
                let sel: Vec<usize> = app.model.programs.removed_sel().iter().collect();
                want(
                    sel == vec![3],
                    format!("Shift+Up should shrink to [3], got {sel:?}"),
                )?;
                Ok("Shift+Up shrunk range to [3]".into())
            },
            settle: 350,
            early: false,
        },
        Step {
            name: "removed-bulk-disabled-child-and-mid-check",
            act: |app, cx| {
                app.click(cx, id("RemovedClear"));
                // Make uninstall_busy true so row 0's RemovedCheck ("Review leftovers") is disabled.
                let r = app.model.programs.page.set_broker_users(
                    purge_ui_model::programs::BrokerUsers {
                        uninstall_busy: true,
                        leftovers_changing: false,
                    },
                );
                app.model.programs.take(r);
            },
            check: |app| {
                let check = app
                    .ctls
                    .iter()
                    .find(|c| c.id.0 == "RemovedCheck")
                    .ok_or("no RemovedCheck")?;
                want(
                    check.disabled,
                    "RemovedCheck should be disabled while uninstall_busy",
                )?;
                Ok("disabled RemovedCheck drawn over row 0".into())
            },
            settle: 350,
            early: false,
        },
        Step {
            name: "removed-bulk-disabled-child-swallows-click",
            act: |app, cx| {
                let check = app
                    .ctls
                    .iter()
                    .find(|c| c.id.0 == "RemovedCheck")
                    .expect("RemovedCheck")
                    .rect;
                app.click_at(cx, check.cx(), check.cy());
                // Restore uninstall_busy = false and start a check on row 0 to test mid-check disabled row.
                let r = app
                    .model
                    .programs
                    .page
                    .set_broker_users(purge_ui_model::programs::BrokerUsers::default());
                app.model.programs.take(r);
                let first_id = app
                    .model
                    .programs
                    .view
                    .removed
                    .as_ref()
                    .expect("removed")
                    .rows[0]
                    .program_id
                    .clone();
                let r = app.model.programs.page.check_removed(&first_id);
                // Keep in Starting phase (don't dispatch launch through sample broker).
                let _ = r;
                app.model.programs.sync();
            },
            check: |app| {
                want(
                    app.model.programs.page.removed_selected().is_empty(),
                    "clicking disabled RemovedCheck must not select row 0",
                )?;
                let row0 = app
                    .ctls
                    .iter()
                    .find(|c| c.id.0 == "RemovedRow")
                    .ok_or("no RemovedRow")?;
                want(
                    row0.disabled,
                    "mid-check row's RemovedRow must register disabled",
                )?;
                let dismiss0 = app
                    .ctls
                    .iter()
                    .find(|c| c.id.0 == "RemovedDismiss" && c.id.1 == row0.id.1)
                    .ok_or("no RemovedDismiss")?;
                want(
                    dismiss0.disabled,
                    "mid-check RemovedDismiss must be disabled",
                )?;
                Ok(
                    "disabled RemovedCheck swallowed click and mid-check row registered disabled"
                        .into(),
                )
            },
            settle: 350,
            early: false,
        },
        Step {
            name: "removed-bulk-press-release-guard",
            act: |app, cx| {
                // Clicking disabled RemovedDismiss on the mid-check row must also swallow the click.
                let dismiss0 = app
                    .ctls
                    .iter()
                    .find(|c| c.id.0 == "RemovedDismiss" && c.disabled)
                    .expect("disabled RemovedDismiss")
                    .rect;
                app.click_at(cx, dismiss0.cx(), dismiss0.cy());
                // End the synthetic mid-check cleanly so all 7 rows are dismissable again.
                let r = app.model.programs.page.on_check_launch(Ok(
                    purge_ui_model::pipeline::LaunchResult::of(
                        purge_ui_model::pipeline::LaunchState::Cancelled,
                        "",
                    ),
                ));
                app.model.programs.take(r);
                app.model.programs.page.dismiss_notice();
                app.model.programs.sync();
            },
            check: |app| {
                want(
                    app.model.programs.page.removed_selected().is_empty(),
                    "disabled RemovedDismiss swallowed click",
                )?;
                let row0 = app
                    .ctls
                    .iter()
                    .find(|c| c.id.0 == "RemovedRow")
                    .ok_or("no RemovedRow")?;
                want(!row0.disabled, "row 0 enabled again after cancelled check")?;
                Ok("disabled RemovedDismiss swallowed click; row 0 re-enabled".into())
            },
            settle: 350,
            early: false,
        },
        Step {
            name: "removed-bulk-press-before-row-leaves",
            act: |app, cx| {
                use mdshared_ui::host::{App, Button};
                let rows: Vec<_> = app
                    .ctls
                    .iter()
                    .filter(|c| c.id.0 == "RemovedRow")
                    .cloned()
                    .collect();
                let r0 = rows[0].rect;
                let pid0 = match &rows[0].key {
                    Some(crate::ui::Key::Program(p)) => p.clone(),
                    _ => panic!("row 0 key"),
                };
                let row1_id = rows[1].id;
                // Press on row 0, then dismiss row 0 so row 1 slides up into r0 on the next frame.
                app.event(
                    cx,
                    Event::PointerMove {
                        x: r0.cx(),
                        y: r0.cy(),
                    },
                );
                app.event(
                    cx,
                    Event::Press {
                        x: r0.cx(),
                        y: r0.cy(),
                        button: Button::Left,
                        clicks: 1,
                    },
                );
                let r = app.model.programs.page.dismiss_removed(&pid0);
                app.model.programs.take(r);
                app.note = format!("{}:{}:{}", r0.cx(), r0.cy(), row1_id.1);
            },
            check: |app| {
                let first = app
                    .ctls
                    .iter()
                    .find(|c| c.id.0 == "RemovedRow")
                    .ok_or("no RemovedRow")?;
                let want_key: u32 = app
                    .note
                    .rsplit(':')
                    .next()
                    .and_then(|s| s.parse().ok())
                    .ok_or("missing key")?;
                want(
                    first.id.1 == want_key,
                    format!("row 1 kept monotonic key {want_key}, got {}", first.id.1),
                )?;
                Ok(format!("row 1 slid up keeping monotonic key {want_key}"))
            },
            settle: 350,
            early: false,
        },
        Step {
            name: "removed-bulk-press-release-stale-row-refused",
            act: |app, cx| {
                use mdshared_ui::host::{App, Button};
                let mut parts = app.note.split(':');
                let x: f32 = parts.next().and_then(|s| s.parse().ok()).expect("x");
                let y: f32 = parts.next().and_then(|s| s.parse().ok()).expect("y");
                app.event(
                    cx,
                    Event::Release {
                        x,
                        y,
                        button: Button::Left,
                    },
                );
            },
            check: |app| {
                want(
                    app.model.programs.page.removed_selected().is_empty(),
                    "stale release after row 0 left must not select the row that slid under it",
                )?;
                let g = app
                    .model
                    .programs
                    .view
                    .removed
                    .as_ref()
                    .ok_or("no removed group")?;
                want(
                    g.total == 6,
                    format!("expected 6 remaining, got {}", g.total),
                )?;
                Ok("press->release identity guard blocked stale activation".into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "removed-bulk-show-all-and-dismiss-selected",
            act: |app, cx| {
                app.click(cx, id("AttnShowAll"));
            },
            check: |app| {
                let count = app.ctls.iter().filter(|c| c.id.0 == "RemovedRow").count();
                want(
                    count == 6,
                    format!("expected 6 RemovedRow controls, got {count}"),
                )?;
                Ok("Show all exposed all 6 remaining removed rows".into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "removed-bulk-select-subset",
            act: |app, cx| {
                let rows: Vec<Id> = app
                    .ctls
                    .iter()
                    .filter(|c| c.id.0 == "RemovedRow")
                    .map(|c| c.id)
                    .collect();
                app.click(cx, rows[0]);
                app.click(cx, rows[2]);
                app.click(cx, rows[5]);
            },
            check: |app| {
                let g = app
                    .model
                    .programs
                    .view
                    .removed
                    .as_ref()
                    .ok_or("no removed group")?;
                want(
                    g.selected_count == 3,
                    format!("selected {}", g.selected_count),
                )?;
                want(
                    enabled(app, "RemovedDismissSelected"),
                    "Dismiss selected enabled after selecting 3 rows",
                )?;
                want(
                    label_of(app, "RemovedDismissSelected") == "Dismiss selected (3)",
                    format!("label is {:?}", label_of(app, "RemovedDismissSelected")),
                )?;
                Ok("selected 3 rows across all 6".into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "removed-bulk-dismiss-subset-and-focus",
            act: |app, cx| {
                app.focus.focus(id("RemovedDismissSelected"));
                app.press_key(cx, KeyName::Space, NONE);
            },
            check: |app| {
                let g = app
                    .model
                    .programs
                    .view
                    .removed
                    .as_ref()
                    .ok_or("no removed group")?;
                want(
                    g.total == 3,
                    format!("expected 3 remaining, got {}", g.total),
                )?;
                want(g.selected_count == 0, "selection cleared after dismiss")?;
                want(
                    !enabled(app, "RemovedDismissSelected"),
                    "Dismiss selected disabled after dismiss",
                )?;
                want(
                    app.focus.focused() == Some(id("RemovedSelectAll")),
                    format!(
                        "focus after partial dismiss should move to Select all, got {:?}",
                        app.focus.focused()
                    ),
                )?;
                let remaining: Vec<&str> = g.rows.iter().map(|r| r.name.as_str()).collect();
                want(
                    remaining == ["Bulk App 2", "Bulk App 4", "Bulk App 5"],
                    format!("remaining rows: {remaining:?}"),
                )?;
                Ok(format!(
                    "dismissed 3 in batch; focus on Select all; remaining: {}",
                    remaining.join(", ")
                ))
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "removed-bulk-dismiss-all-focuses-list",
            act: |app, cx| {
                app.click(cx, id("RemovedSelectAll"));
            },
            check: |app| {
                want(
                    enabled(app, "RemovedDismissSelected"),
                    "Dismiss selected enabled for final 3",
                )?;
                Ok("selected remaining 3".into())
            },
            settle: 350,
            early: false,
        },
        Step {
            name: "removed-bulk-dismiss-final-focus",
            act: |app, cx| {
                app.focus.focus(id("RemovedDismissSelected"));
                app.press_key(cx, KeyName::Space, NONE);
            },
            check: |app| {
                want(
                    app.model.programs.view.removed.is_none(),
                    "all removed rows dismissed",
                )?;
                want(
                    app.focus.focused() == Some(LIST),
                    format!(
                        "focus after emptying removed group should move to LIST, got {:?}",
                        app.focus.focused()
                    ),
                )?;
                Ok("emptied removed group and moved focus to Programs list".into())
            },
            settle: 400,
            early: false,
        },
    ]
}

/// Hidden walk steps covering the post-exit ARP grace wait, the "Stop waiting" button, and the
/// "Removal finishes after restart" mark on the Programs list.
fn arp_wait_steps() -> Vec<Step> {
    use purge_ui_model::pipeline::{UninstallStep, strings as pstrings};
    use purge_ui_model::programs::strings as prog_strings;
    use std::sync::atomic::Ordering;

    vec![
        Step {
            name: "arp-wait-select",
            act: |app, cx| {
                app.go(Page::Programs);
                app.view.list.jump_top();
                let pick = app
                    .model
                    .programs
                    .rows
                    .iter()
                    .enumerate()
                    .find(|(_, at)| {
                        let p = &app.model.programs.all[**at];
                        !p.removed
                            && app.model.programs.page.no_uninstaller(&p.id).is_none()
                            && !purge_client::sample::sample_medium(&p.id)
                    })
                    .map(|(row, at)| (row, app.model.programs.all[*at].id.to_string()));
                if let Some((row, id_str)) = pick {
                    app.note = id_str;
                    click_row(app, cx, row);
                }
            },
            check: |app| {
                want(
                    !app.note.is_empty(),
                    "picked a runnable broker-route program",
                )?;
                has(app, "DUninstallButton")?;
                want(
                    enabled(app, "DUninstallButton"),
                    "DUninstallButton enabled before uninstall",
                )?;
                Ok(format!("selected {}", app.note))
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "arp-wait-confirm",
            act: |app, cx| {
                crate::sample_broker::WAIT_ARP_GRACE.store(true, Ordering::Relaxed);
                crate::sample_broker::WAIT_ARP_REBOOT.store(true, Ordering::Relaxed);
                app.click(cx, id("DUninstallButton"));
            },
            check: |app| {
                want(
                    app.model.flow.confirm.is_some(),
                    "confirmation dialog opened",
                )?;
                has(app, "ConfirmUninstallButton")?;
                Ok("confirm open".into())
            },
            settle: 1800,
            early: false,
        },
        Step {
            name: "arp-wait-waiting-state",
            act: |app, cx| {
                app.click(cx, id("ConfirmUninstallButton"));
            },
            check: |app| {
                want(app.model.page == Page::Pipeline, "on Uninstall page")?;
                let c = app.model.flow.page.controller();
                want(
                    c.arp_wait_secs() == Some(180),
                    format!(
                        "expected arp_wait_secs=Some(180), got {:?}",
                        c.arp_wait_secs()
                    ),
                )?;
                let step3 = label_of_id(app, Id("Step", 3));
                want(
                    step3 == "Uninstaller finished, in progress",
                    format!("Step_3 read {step3:?}"),
                )?;
                let wait_text = label_of(app, "ArpWaitText");
                want(
                    wait_text.contains(pstrings::WAIT_ARP_BANNER),
                    format!("ArpWaitText read {wait_text:?}"),
                )?;
                want(
                    label_of(app, "CommandTitle") == "Command Purge ran",
                    format!("CommandTitle read {:?}", label_of(app, "CommandTitle")),
                )?;
                has(app, "StopWaitingButton")?;
                want(
                    enabled(app, "StopWaitingButton"),
                    "StopWaitingButton enabled while waiting",
                )?;
                Ok("waiting state and Stop waiting button visible".into())
            },
            settle: 9000,
            early: true,
        },
        Step {
            name: "arp-wait-stop-ends-grace",
            act: |app, cx| {
                app.click(cx, id("StopWaitingButton"));
            },
            check: |app| {
                want(app.model.page == Page::Pipeline, "still on Uninstall page")?;
                let c = app.model.flow.page.controller();
                want(
                    c.arp_wait_secs().is_none(),
                    format!("grace wait should have ended, got {:?}", c.arp_wait_secs()),
                )?;
                want(
                    app.ctl(id("StopWaitingButton")).is_none(),
                    "StopWaitingButton gone once wait ended",
                )?;
                want(
                    c.detail_of(UninstallStep::CheckGone) == Some(pstrings::PARTS_REMAIN_REBOOT),
                    format!(
                        "CheckGone detail was {:?}",
                        c.detail_of(UninstallStep::CheckGone)
                    ),
                )?;
                let bars = bar_texts(app);
                want(
                    bars.iter()
                        .any(|b| b.starts_with(pstrings::REBOOT_FINISHES_TITLE)),
                    format!("reboot bar missing: {bars:?}"),
                )?;
                want(
                    c.is_asking() || app.model.flow.leftovers.phase() == LeftoversPhase::Review,
                    format!(
                        "expected Ask bar or Review after Stop waiting, is_asking={} phase={:?}",
                        c.is_asking(),
                        app.model.flow.leftovers.phase()
                    ),
                )?;
                Ok("Stop waiting ended grace wait early and showed reboot-pending check".into())
            },
            settle: 6000,
            early: true,
        },
        Step {
            name: "arp-wait-forced-review",
            act: |app, cx| {
                find_leftovers_if_asked(app, cx);
            },
            check: |app| {
                want(app.model.page == Page::Pipeline, "on Uninstall review")?;
                let l = &app.model.flow.leftovers;
                want(
                    l.phase() == LeftoversPhase::Review,
                    format!("expected Review after Find leftovers, got {:?}", l.phase()),
                )?;
                want(
                    l.selected_count() == 0,
                    format!("forced scan preselects nothing, got {}", l.selected_count()),
                )?;
                Ok("forced leftovers review opened with nothing pre-selected".into())
            },
            settle: 6000,
            early: true,
        },
        Step {
            name: "arp-wait-programs-marks-pending-reboot",
            act: |app, _| {
                app.model.flow.leftovers.skip_review();
                app.go(Page::Programs);
                if let Ok(pid) = app.note.parse::<purge_model::ProgramId>() {
                    let r = app.model.programs.page.inspect(&pid);
                    app.model.programs.take(r);
                }
            },
            check: |app| {
                want(app.model.page == Page::Programs, "on Programs page")?;
                let pid: purge_model::ProgramId = app.note.parse().map_err(|_| "bad program id")?;
                want(
                    app.model.programs.page.is_pending_reboot(&pid),
                    "program marked pending reboot",
                )?;
                let at = app.model.programs.index_of(&pid).ok_or("program missing")?;
                let p = &app.model.programs.all[at];
                want(
                    p.sub == prog_strings::REMOVAL_FINISHES_AFTER_RESTART,
                    format!("row sub was {:?}", p.sub),
                )?;
                want(
                    p.chip.text == prog_strings::PENDING_REBOOT_CHIP,
                    format!("row chip was {:?}", p.chip),
                )?;
                want(
                    app.ctl(id("DUninstallButton")).is_some_and(|c| c.disabled),
                    "DUninstallButton must be disabled for pending-reboot program",
                )?;
                want(
                    label_of(app, "DNoUninstallerText")
                        == prog_strings::REMOVAL_FINISHES_AFTER_RESTART,
                    format!(
                        "DNoUninstallerText read {:?}",
                        label_of(app, "DNoUninstallerText")
                    ),
                )?;
                Ok(
                    "Programs list marked Removal finishes after restart and disabled Uninstall"
                        .into(),
                )
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "arp-wait-medium-select",
            act: |app, cx| {
                app.go(Page::Programs);
                app.view.list.jump_top();
                let pick = app
                    .model
                    .programs
                    .rows
                    .iter()
                    .enumerate()
                    .find(|(_, at)| {
                        let p = &app.model.programs.all[**at];
                        !p.removed && purge_client::sample::sample_medium(&p.id)
                    })
                    .map(|(row, at)| (row, app.model.programs.all[*at].id.to_string()));
                if let Some((row, id_str)) = pick {
                    app.note = id_str;
                    click_row(app, cx, row);
                }
            },
            check: |app| {
                want(
                    app.note.ends_with(purge_client::sample::MEDIUM_SAMPLE),
                    format!("expected medium sample, got {:?}", app.note),
                )?;
                has(app, "DUninstallButton")?;
                want(
                    enabled(app, "DUninstallButton"),
                    "DUninstallButton enabled for medium sample",
                )?;
                Ok(format!("selected medium sample {}", app.note))
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "arp-wait-medium-confirm",
            act: |app, cx| {
                purge_client::sample::set_sample_medium_arp_wait(true);
                app.click(cx, id("DUninstallButton"));
            },
            check: |app| {
                want(
                    app.model.flow.confirm.is_some(),
                    "medium confirmation dialog opened",
                )?;
                has(app, "ConfirmUninstallButton")?;
                Ok("medium confirm open".into())
            },
            settle: 1800,
            early: false,
        },
        Step {
            name: "arp-wait-medium-waiting-state",
            act: |app, cx| {
                app.click(cx, id("ConfirmUninstallButton"));
            },
            check: |app| {
                want(app.model.page == Page::Pipeline, "on Uninstall page")?;
                let c = app.model.flow.page.controller();
                want(
                    c.arp_wait_secs() == Some(180),
                    format!(
                        "expected medium arp_wait_secs=Some(180), got {:?}",
                        c.arp_wait_secs()
                    ),
                )?;
                let step3 = label_of_id(app, Id("Step", 3));
                want(
                    step3 == "Uninstaller finished, in progress",
                    format!("Step_3 read {step3:?}"),
                )?;
                has(app, "StopWaitingButton")?;
                want(
                    enabled(app, "StopWaitingButton"),
                    "StopWaitingButton enabled on medium route",
                )?;
                Ok("medium-route waiting state and Stop waiting button visible".into())
            },
            settle: 6000,
            early: true,
        },
        Step {
            name: "arp-wait-medium-stop",
            act: |app, cx| {
                app.click(cx, id("StopWaitingButton"));
            },
            check: |app| {
                let c = app.model.flow.page.controller();
                want(
                    c.arp_wait_secs().is_none(),
                    format!(
                        "medium grace wait should have ended, got {:?}",
                        c.arp_wait_secs()
                    ),
                )?;
                want(
                    app.ctl(id("StopWaitingButton")).is_none(),
                    "StopWaitingButton gone once medium wait ended",
                )?;
                want(
                    c.log().iter().any(|l| l.text == pstrings::LOG_STOP_WAITING),
                    format!("confirmed stop not logged: {:?}", c.log()),
                )?;
                Ok("medium-route Stop waiting confirmed and ended grace wait early".into())
            },
            settle: 6000,
            early: true,
        },
    ]
}
