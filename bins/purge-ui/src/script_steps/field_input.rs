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
    let disabled_redo = menu_row(app, "Redo", false)?;
    if matches!(control, PROGRAMS | PROMPT | ITEM_PROMPT) {
        app.event(
            cx,
            Event::Action(accesskit::ActionRequest {
                action: accesskit::Action::Focus,
                target_tree: accesskit::TreeId::ROOT,
                target_node: undo,
                data: None,
            }),
        );
        want(
            tree(app).focus == undo,
            "Undo is highlighted before the invalid request",
        )?;
        invoke(app, cx, disabled_redo);
        equals(app, control, REPLACEMENT)?;
        want(
            tree(app).focus == undo,
            "disabled Redo preserves the edit menu and highlighted Undo",
        )?;
    }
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

fn preedit_escape(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, control: Id) -> Result<(), String> {
    let original = text(app, control).to_owned();
    app.focus.focus(control);
    app.focus.pointer_used();
    start_preedit(app, cx);
    app.press_key(cx, KeyName::Escape, NONE);
    let still_composing = app.view.assist.prompt(control).field.preedit().is_some();
    let ring_unchanged = !app.focus.ring_visible(control);
    app.event(cx, Event::Preedit(None));
    focus_is(app, control)?;
    equals(app, control, &original)?;
    want(
        still_composing
            && app.view.assist.prompt(control).field.preedit().is_none()
            && app.model.assist.dialog.is_none(),
        "Escape must leave the draft alone and let the IME cancel the composition",
    )?;
    want(
        ring_unchanged,
        "the IME's Escape must preserve pointer focus styling",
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

pub(super) fn title(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
    let result = undo_walk(app, cx, TITLE).and_then(|()| title_preedit(app, cx));
    record(app, result);
}

/// Enter and Escape while an input method composes in the title search are the IME's: Enter
/// does not open the recent searches and Escape neither closes the list nor reaches the page.
fn title_preedit(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) -> Result<(), String> {
    let original = text(app, TITLE).to_owned();
    let selected = app.model.programs.sel().clone();
    let result = (|| {
        for open in [false, true] {
            if open {
                app.open_title_search(cx);
            } else {
                app.view.title_search.widget.close();
            }
            app.focus.focus(TITLE);
            app.focus.pointer_used();
            start_preedit(app, cx);
            want(
                app.view
                    .title_search
                    .widget
                    .field()
                    .field()
                    .preedit()
                    .is_some(),
                "the title search did not take the composition",
            )?;
            for key in [KeyName::Enter, KeyName::Escape] {
                app.press_key(cx, key.clone(), NONE);
                focus_is(app, TITLE)?;
                equals(app, TITLE, &original)?;
                want(
                    app.view.title_search.widget.is_open() == open,
                    format!("{key:?} while composing changed the title search list (open: {open})"),
                )?;
                want(
                    app.view
                        .title_search
                        .widget
                        .field()
                        .field()
                        .preedit()
                        .is_some(),
                    format!("{key:?} while composing ended the composition"),
                )?;
                want(
                    *app.model.programs.sel() == selected && !app.focus.ring_visible(TITLE),
                    format!("{key:?} while composing reached the page"),
                )?;
            }
            app.event(cx, Event::Preedit(None));
        }
        Ok(())
    })();
    app.open_title_search(cx);
    app.focus.focus(TITLE);
    result
}
undo_step!(folder, FOLDER);
undo_step!(provider, PICKER);
pub(super) fn item_prompt(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
    let result =
        undo_walk(app, cx, ITEM_PROMPT).and_then(|()| preedit_escape(app, cx, ITEM_PROMPT));
    record(app, result);
}

pub(super) fn provider_preedit(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
    let result = (|| {
        let original = text(app, PICKER).to_owned();
        start_preedit(app, cx);
        app.press_key(cx, KeyName::Enter, NONE);
        want(
            matches!(
                app.model.assist.dialog,
                Some(crate::link::assist::Dialog::ProviderPicker)
            ) && app.model.assist.editor.is_none(),
            "Enter during provider preedit chose a service",
        )?;
        app.press_key(cx, KeyName::Escape, NONE);
        want(
            matches!(
                app.model.assist.dialog,
                Some(crate::link::assist::Dialog::ProviderPicker)
            ),
            "Escape during provider preedit dismissed the picker",
        )?;
        app.event(cx, Event::Preedit(None));
        focus_is(app, PICKER)?;
        equals(app, PICKER, &original)
    })();
    record(app, result);
}

pub(super) fn programs(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
    let result = undo_walk(app, cx, PROGRAMS)
        .and_then(|()| unnamed_text(app, cx, PROGRAMS))
        .and_then(|()| programs_preedit(app, cx));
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
        preedit_escape(app, cx, PROMPT)?;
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
    let message = "Purge could not copy the text.";
    want(
        app.script_copied_body.is_none(),
        "the failed write left the clipboard alone",
    )?;
    has_id(app, copy_button::<ANSWER>())?;
    live_copy_warning(app, message)?;
    Ok("the dialog shows the accessible failure and keeps Copy available".into())
}

pub(super) fn live_copy_warning(app: &PurgeApp, message: &str) -> Result<(), String> {
    let warning = id("AssistCopyFailed");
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
    )
}

fn start_preedit(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
    app.event(cx, Event::Preedit(Preedit::new("か".into(), None)));
}

pub(super) fn caret_inside(app: &PurgeApp, control: Id) -> Result<(), String> {
    focus_is(app, control)?;
    let caret = app.script_ime_focus.ok_or("no IME caret was reported")?;
    let field = app.ctl(control).ok_or("the field was not declared")?.rect;
    want(
        caret.w > 0.0
            && caret.h > 0.0
            && field.contains(caret.x, caret.y)
            && caret.right() <= field.right()
            && caret.bottom() <= field.bottom(),
        format!(
            "IME caret {caret:?} is outside {} {field:?}",
            control.author()
        ),
    )
}

fn programs_preedit(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) -> Result<(), String> {
    let original = text(app, PROGRAMS).to_owned();
    app.press_key(cx, KeyName::Char('a'), CTRL);
    start_preedit(app, cx);
    for key in [KeyName::Enter, KeyName::Escape] {
        app.press_key(cx, key, NONE);
        focus_is(app, PROGRAMS)?;
        equals(app, PROGRAMS, &original)?;
    }
    app.event(cx, Event::Text("仮".into()));
    equals(app, PROGRAMS, "仮")?;
    replace(app, cx, &original);
    equals(app, PROGRAMS, &original)
}

pub(super) fn programs_checked(app: &PurgeApp) -> Result<String, String> {
    caret_inside(app, PROGRAMS)?;
    checked(app)
}

pub(super) fn force_ime(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
    let result = (|| {
        caret_inside(app, FOLDER)?;
        let button = app
            .ctl(id("DialogPrimaryButton"))
            .ok_or("Force remove is missing")?;
        want(!button.disabled, "Force remove is armed and checked")?;
        replace(app, cx, "C:/Program Files/7-Zip");
        app.press_key(cx, KeyName::Char('a'), CTRL);
        start_preedit(app, cx);
        app.press_key(cx, KeyName::Enter, NONE);
        let stayed_open = |app: &PurgeApp| {
            want(
                app.model.force_folder_open()
                    && app.model.page == Page::Programs
                    && app.model.flow.out.is_empty()
                    && app.model.flow.takeover.is_none(),
                "the composing folder field triggered Force remove",
            )
        };
        stayed_open(app)?;
        equals(app, FOLDER, "C:/Program Files/7-Zip")?;
        app.event(cx, Event::Text("c:/program files/7-zip".into()));
        stayed_open(app)?;
        equals(app, FOLDER, "c:/program files/7-zip")
    })();
    record(app, result);
}

pub(super) fn model_preedit(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
    let result = (|| {
        caret_inside(app, MODEL)?;
        let original = text(app, MODEL).to_owned();
        for open in [true, false] {
            if !open {
                // Make the draft saveable before testing Enter with the list closed.
                app.view.assist.model_combo.set_text("qwen2.5");
                app.view.assist.model_combo.close();
            }
            let committed = text(app, MODEL).to_owned();
            for key in [KeyName::Enter, KeyName::Escape] {
                start_preedit(app, cx);
                app.press_key(cx, key, NONE);
                focus_is(app, MODEL)?;
                equals(app, MODEL, &committed)?;
                want(
                    app.view.assist.model_combo.is_open() == open
                        && app.model.assist.editor.is_some()
                        && !app.model.assist.saving
                        && app.model.assist.settings.endpoints().is_empty(),
                    "the composing model field changed the list or saved a service",
                )?;
                app.event(cx, Event::Preedit(None));
            }
        }
        app.view.assist.model_combo.set_text(&original);
        app.press_key(cx, KeyName::Down, NONE);
        Ok(())
    })();
    record(app, result);
}

pub(super) fn choice_history(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) -> Result<(), String> {
    equals(app, MODEL, "qwen2.5")?;
    app.press_key(cx, KeyName::Char('z'), CTRL);
    equals(app, MODEL, "qwen")?;
    app.press_key(cx, KeyName::Char('y'), CTRL);
    equals(app, MODEL, "qwen2.5")
}

pub(super) fn keyboard_choice_history(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
    let result = choice_history(app, cx);
    record(app, result);
}

pub(super) fn focus_leaves_preedit(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
    app.focus.focus(NAME);
    start_preedit(app, cx);
    let active = app
        .view
        .assist
        .edits
        .iter()
        .any(|e| e.id == NAME && e.field.preedit().is_some());
    app.press_key(cx, KeyName::Tab, NONE);
    let cleared = app
        .view
        .assist
        .edits
        .iter()
        .all(|e| e.id != NAME || e.field.preedit().is_none());
    let result = want(
        active && !app.focus.is_focused(NAME) && cleared,
        "the old field still has preedit after a focus move",
    );
    app.focus.focus(ADDRESS);
    record(app, result);
}

fn service_value<const ADDRESS_FIELD: bool>() -> (Id, &'static str, &'static str) {
    if ADDRESS_FIELD {
        (ADDRESS, "http://127.0.0.1:11434", "http://127.0.0.1:11434/")
    } else {
        (NAME, "Ollama", "Composed service")
    }
}

pub(super) fn service_scroll_out<const ADDRESS_FIELD: bool>(
    app: &mut PurgeApp,
    cx: &mut Cx<'_, ()>,
) {
    let (control, _, _) = service_value::<ADDRESS_FIELD>();
    scroll_editor_out(app, cx, control, !ADDRESS_FIELD);
}

fn scroll_editor_out(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, control: Id, whole_card: bool) {
    app.focus.focus(control);
    app.press_key(cx, KeyName::Char('a'), CTRL);
    start_preedit(app, cx);
    app.note = app.view.page_scroll.target().to_string();
    let field = app.ctl(control).expect("the service field is drawn");
    let target = field.scroll_targets[0].expect("the service field belongs to Settings");
    let offset = if whole_card {
        if app.view.script_assistant_card.y + target.offset >= target.view.bottom() {
            0.0
        } else {
            target.content
        }
    } else {
        target.offset + field.layout_rect.bottom() - target.view.y + 12.0
    };
    app.view
        .page_scroll
        .jump_to(offset, target.content, target.view.h);
    app.view.page_dirty = true;
}

pub(super) fn service_out_of_view<const ADDRESS_FIELD: bool>(
    app: &PurgeApp,
) -> Result<String, String> {
    let (control, _, _) = service_value::<ADDRESS_FIELD>();
    if !ADDRESS_FIELD {
        assistant_card_outside_view(app)?;
    }
    focus_is(app, control)?;
    want(
        app.view
            .assist
            .edits
            .iter()
            .any(|e| e.id == control && e.area.is_none() && e.field.preedit().is_some()),
        "the focused editor must be fully offscreen with preedit active",
    )?;
    want(
        app.script_ime_focus.is_some_and(|r| r.h < 0.0),
        "the clipped editor keeps IME permission",
    )?;
    Ok("the editor is fully clipped".into())
}

pub(super) fn service_commit_hidden<const ADDRESS_FIELD: bool>(
    app: &mut PurgeApp,
    cx: &mut Cx<'_, ()>,
) {
    let (_, _, committed) = service_value::<ADDRESS_FIELD>();
    commit_and_return(app, cx, committed);
}

fn commit_and_return(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, committed: &str) {
    let offset: f64 = app.note.parse().expect("saved settings scroll position");
    if app.script_ime_focus.is_some() {
        app.event(cx, Event::Text(committed.to_string()));
    }
    app.view.page_scroll.jump_to(offset, 100_000.0, 1.0);
    app.view.page_dirty = true;
}

fn assistant_card_outside_view(app: &PurgeApp) -> Result<(), String> {
    let card = app.view.script_assistant_card;
    let viewport = app.view.page_area;
    want(
        card.h > 0.0 && (card.y >= viewport.bottom() || card.bottom() <= viewport.y),
        format!("the whole Assistant card {card:?} must be outside {viewport:?}"),
    )
}

const COMPOSED_MODEL: &str = "composed-model";

pub(super) fn model_scroll_out(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
    scroll_editor_out(app, cx, MODEL, true);
}

pub(super) fn model_out_of_view(app: &PurgeApp) -> Result<String, String> {
    assistant_card_outside_view(app)?;
    focus_is(app, MODEL)?;
    want(
        app.view.assist.model_area.h <= 0.0
            && app.view.assist.model_combo.field().preedit().is_some()
            && app.script_ime_focus.is_some_and(|caret| caret.h < 0.0),
        "Model ID must keep composition and IME permission while the card is off-screen",
    )?;
    Ok("Model ID is clipped and still owns the composition".into())
}

pub(super) fn model_commit_hidden(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
    commit_and_return(app, cx, COMPOSED_MODEL);
}

pub(super) fn model_committed(app: &PurgeApp) -> Result<String, String> {
    equals(app, MODEL, COMPOSED_MODEL)?;
    caret_inside(app, MODEL)?;
    Ok("the hidden model field received exactly one replacement".into())
}

pub(super) fn restore_model(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
    app.press_key(cx, KeyName::Char('z'), CTRL);
    app.press_key(cx, KeyName::Escape, NONE);
    record(app, equals(app, MODEL, ""));
}

pub(super) fn service_committed<const ADDRESS_FIELD: bool>(
    app: &PurgeApp,
) -> Result<String, String> {
    let (control, _, committed) = service_value::<ADDRESS_FIELD>();
    equals(app, control, committed)?;
    caret_inside(app, control)?;
    Ok("the hidden editor received exactly one replacement".into())
}

pub(super) fn restore_service<const ADDRESS_FIELD: bool>(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
    let (control, original, _) = service_value::<ADDRESS_FIELD>();
    app.focus.focus(control);
    replace(app, cx, original);
}

fn focus_is(app: &PurgeApp, control: Id) -> Result<(), String> {
    want(
        app.focus.is_focused(control),
        format!(
            "expected focus on {}, got {:?}",
            control.author(),
            app.focus.focused()
        ),
    )
}
