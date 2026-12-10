//! Regression steps for Purge's field and clipboard routes.

use super::*;
use crate::screens::assist::{ADDRESS, ITEM_PROMPT, KEY, MODEL, NAME, PICKER, PROMPT};
use mdshared_ui::host::KeyPress;
use mdshared_ui::textfield::Preedit;

const PROGRAMS: Id = id("SearchBox");
const FOLDER: Id = id("ForcePathField");
const TITLE: Id = crate::search_bar::FIELD;
const REPLACEMENT: &str = "temporary audit edit";
const GRAPHEME: &str = "👩‍💻";

fn text(app: &PurgeApp, id: Id) -> &str {
    match id {
        PROGRAMS => app.view.search.text(),
        FOLDER => app.view.force_path.text(),
        TITLE => app.view.title_search.widget.field().field().text(),
        _ => app.view.assist.text(id),
    }
}

fn equals(app: &PurgeApp, control: Id, expected: &str) -> Result<(), String> {
    want(
        text(app, control) == expected,
        format!(
            "{} should contain {expected:?}, got {:?}",
            control.author(),
            text(app, control)
        ),
    )?;
    if control == PROGRAMS {
        want(
            app.model.programs.query == expected,
            "Programs query follows the field",
        )?;
        if expected == REPLACEMENT {
            want(
                app.model.programs.rows.is_empty(),
                "unmatched Programs rows are removed",
            )?;
        }
    }
    Ok(())
}

fn tree(app: &PurgeApp) -> accesskit::TreeUpdate {
    let mut tree = a11y::Tree::new(a11y::id("PurgeWindow"));
    tree.begin();
    let focus = app.build_tree(&mut tree, "Purge", 1.0);
    tree.end(focus)
}

fn menu_row(app: &PurgeApp, label: &str, enabled: bool) -> Result<accesskit::NodeId, String> {
    tree(app)
        .nodes
        .iter()
        .find(|(_, node)| {
            node.role() == accesskit::Role::MenuItem
                && node.label() == Some(label)
                && node.is_disabled() != enabled
                && (!enabled || node.supports_action(accesskit::Action::Click))
        })
        .map(|(id, _)| *id)
        .ok_or_else(|| format!("edit menu should expose {label} (enabled={enabled})"))
}

fn invoke(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, target_node: accesskit::NodeId) {
    app.event(
        cx,
        Event::Action(accesskit::ActionRequest {
            action: accesskit::Action::Click,
            target_tree: accesskit::TreeId::ROOT,
            target_node,
            data: None,
        }),
    );
}

fn replace(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, replacement: &str) {
    app.press_key(cx, KeyName::Char('a'), CTRL);
    app.event(cx, Event::Text(replacement.to_owned()));
}

fn undo_walk(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, control: Id) -> Result<(), String> {
    app.focus.focus(control);
    let original = text(app, control).to_owned();
    replace(app, cx, REPLACEMENT);
    equals(app, control, REPLACEMENT)?;
    app.press_key(cx, KeyName::Char('z'), CTRL);
    equals(app, control, &original)?;
    app.press_key(cx, KeyName::Char('y'), CTRL);
    equals(app, control, REPLACEMENT)?;
    app.press_key(cx, KeyName::F(10), SHIFT);
    let undo = menu_row(app, "Undo", true)?;
    menu_row(app, "Redo", false)?;
    invoke(app, cx, undo);
    equals(app, control, &original)?;
    app.press_key(cx, KeyName::F(10), SHIFT);
    let redo = menu_row(app, "Redo", true)?;
    invoke(app, cx, redo);
    equals(app, control, REPLACEMENT)?;
    app.press_key(cx, KeyName::Char('z'), CTRL);
    equals(app, control, &original)
}

fn unnamed_text(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, control: Id) -> Result<(), String> {
    app.focus.focus(control);
    let original = text(app, control).to_owned();
    app.press_key(cx, KeyName::Char('a'), CTRL);
    app.event(
        cx,
        Event::Key(KeyPress {
            name: None,
            mods: NONE,
            text: Some(GRAPHEME.to_owned()),
            repeat: false,
        }),
    );
    equals(app, control, GRAPHEME)?;
    app.press_key(cx, KeyName::Char('a'), CTRL);
    app.event(cx, Event::Preedit(Preedit::new("か".into(), None)));
    equals(app, control, GRAPHEME)?;
    app.event(cx, Event::Text("仮".into()));
    equals(app, control, "仮")?;
    replace(app, cx, &original);
    // An empty IME commit does not delete a selection.
    if original.is_empty() {
        app.press_key(cx, KeyName::Backspace, NONE);
    }
    equals(app, control, &original)
}

fn preedit_enter(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, control: Id) -> Result<(), String> {
    app.focus.focus(control);
    let original = text(app, control).to_owned();
    app.event(cx, Event::Preedit(Preedit::new("か".into(), None)));
    app.press_key(cx, KeyName::Enter, NONE);
    app.event(cx, Event::Preedit(None));
    equals(app, control, &original)?;
    want(
        app.model.assist.dialog.is_none(),
        "Enter while composing started an Assistant action",
    )
}

fn record(app: &mut PurgeApp, result: Result<(), String>) {
    app.note = result.err().unwrap_or_default();
}

pub(super) fn checked(app: &PurgeApp) -> Result<String, String> {
    want(app.note.is_empty(), &app.note)?;
    Ok("field input and its dependent state matched".into())
}

macro_rules! undo_step {
    ($name:ident, $control:expr) => {
        pub(super) fn $name(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
            let result = undo_walk(app, cx, $control);
            record(app, result);
        }
    };
}

undo_step!(title, TITLE);
undo_step!(folder, FOLDER);
undo_step!(provider, PICKER);
undo_step!(item_prompt, ITEM_PROMPT);

pub(super) fn provider_preedit(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
    app.event(cx, Event::Preedit(Preedit::new("か".into(), None)));
    app.press_key(cx, KeyName::Enter, NONE);
    app.event(cx, Event::Preedit(None));
    let result = want(
        matches!(
            app.model.assist.dialog,
            Some(crate::link::assist::Dialog::ProviderPicker)
        ) && app.model.assist.editor.is_none(),
        "Enter during provider preedit chose a service",
    );
    record(app, result);
}

pub(super) fn programs(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
    let result = undo_walk(app, cx, PROGRAMS).and_then(|()| unnamed_text(app, cx, PROGRAMS));
    record(app, result);
}

pub(super) fn select_in_contrast(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
    // The hidden desktop cannot take Windows focus. Model it for this field's paint check.
    app.view.script_search_window_focused = true;
    app.hc_forced = Some(true);
    app.event(cx, Event::Contrast(true));
    app.focus.focus(PROGRAMS);
    replace(app, cx, "Purge");
    app.press_key(cx, KeyName::Char('a'), CTRL);
}

pub(crate) fn field_selection_frame(app: &PurgeApp, p: &Painter) -> bool {
    let Some(highlight) = mdshared_ui::tokens::highlight_pair(&app.pal, true) else {
        return false;
    };
    let area = app.view.search_area;
    // Sample the interior text area. The field's border may also use the highlight color.
    let x0 = (area.x * p.scale).ceil() as usize + 2;
    let x1 = ((area.x + 75.0).min(area.right()) * p.scale) as usize;
    let y0 = (area.y * p.scale).ceil() as usize + 2;
    let y1 = (area.bottom() * p.scale) as usize;
    let width = p.bmp.width as usize;
    (y0..y1.min(p.bmp.height as usize)).any(|y| {
        (x0..x1.min(width)).any(|x| {
            let at = (y * width + x) * 4;
            [p.bmp.pixels[at + 2], p.bmp.pixels[at + 1], p.bmp.pixels[at]] == highlight.fill
        })
    })
}

pub(super) fn selection_checked(app: &PurgeApp) -> Result<String, String> {
    want(
        app.hc && app.view.search.selected_text() == "Purge",
        "the Programs filter has a selection in High Contrast",
    )?;
    want(
        app.script_hc_selection,
        "the selected area should contain opaque system Highlight pixels",
    )?;
    Ok("the direct field uses the system Highlight fill".into())
}

pub(super) fn model(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
    let result = undo_walk(app, cx, MODEL).and_then(|()| unnamed_text(app, cx, MODEL));
    app.press_key(cx, KeyName::Escape, NONE);
    record(app, result);
}

pub(super) fn prompt(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
    let result = (|| {
        undo_walk(app, cx, PROMPT)?;
        replace(app, cx, "a question");
        preedit_enter(app, cx, PROMPT)?;
        app.press_key(cx, KeyName::Char('z'), CTRL);
        Ok(())
    })();
    record(app, result);
}

pub(super) fn service(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
    let result = (|| {
        undo_walk(app, cx, NAME)?;
        undo_walk(app, cx, ADDRESS)?;
        preedit_enter(app, cx, ADDRESS)?;
        want(
            !app.view.assist.edit(KEY).field.can_undo(),
            "the secret field has no history",
        )
    })();
    app.focus.focus(ADDRESS);
    record(app, result);
}

fn copy_button<const ANSWER: bool>() -> Id {
    id(if ANSWER {
        "AssistCopyAnswer"
    } else {
        "AssistCopyBody"
    })
}

pub(super) fn copy_failure<const ANSWER: bool>(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
    app.script_clipboard_ok = false;
    app.script_copied_body = None;
    app.click(cx, copy_button::<ANSWER>());
}

pub(super) fn copy_failed<const ANSWER: bool>(app: &PurgeApp) -> Result<String, String> {
    let warning = id("AssistCopyFailed");
    let message = "Purge could not copy the text.";
    want(
        app.script_copied_body.is_none(),
        "the failed write left the clipboard alone",
    )?;
    has_id(app, copy_button::<ANSWER>())?;
    want(
        app.ctl(warning)
            .is_some_and(|c| c.modal && c.label == message && c.rect.h > 0.0),
        "the open dialog displays the clipboard failure",
    )?;
    let warning = a11y::id(&warning.author());
    want(
        tree(app).nodes.iter().any(|(id, node)| {
            *id == warning
                && node.value() == Some(message)
                && node.live() == Some(accesskit::Live::Polite)
        }),
        "the dialog exposes the failure as a live status",
    )?;
    Ok("the dialog shows the accessible failure and keeps Copy available".into())
}
