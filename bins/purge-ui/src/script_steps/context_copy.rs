use super::{CTRL, NONE, SHIFT, label_of, press_at, release_at, want};
use crate::app::PurgeApp;
use crate::link::assist::Dialog;
use crate::ui::{Id, id};
use crate::view::MenuKind;
use mdshared_text::Bitmap;
use mdshared_ui::a11y::{self, accesskit};
use mdshared_ui::gfx::Painter;
use mdshared_ui::host::{App, Button, Cx, Event};
use mdshared_ui::keys::KeyName;
use purge_rpc::methods::ItemKind;
use purge_ui_model::assist::Card;

pub(super) fn explain_item(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
    let a = &mut app.model.assist;
    if let Some(item) = app.model.flow.leftovers.selected().copied() {
        a.requests.extend(a.pane.ask_about(&item, &a.settings));
    }
    cx.request_redraw_all();
}

pub(super) fn reveal(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, control: Id) {
    invoke(
        app,
        cx,
        a11y::id(&control.author()),
        accesskit::Action::Focus,
    );
}

pub(super) fn invoke(
    app: &mut PurgeApp,
    cx: &mut Cx<'_, ()>,
    node: accesskit::NodeId,
    action: accesskit::Action,
) {
    app.event(
        cx,
        Event::Action(accesskit::ActionRequest {
            action,
            target_tree: accesskit::TreeId::ROOT,
            target_node: node,
            data: None,
        }),
    );
}

pub(super) fn select_registry(app: &mut PurgeApp, _: &mut Cx<'_, ()>) {
    let l = &mut app.model.flow.leftovers;
    if let Some(item) = l
        .items()
        .iter()
        .filter(|i| i.kind == ItemKind::RegistryKey)
        .max_by_key(|i| i.display_name.len())
    {
        let candidate = item.candidate_id;
        let calls = l.select(candidate);
        app.model.flow.ltake(calls);
        app.view.reveal_leftover = Some(candidate);
    }
}

pub(super) fn registry_selected(app: &PurgeApp) -> Result<String, String> {
    let l = &app.model.flow.leftovers;
    let item = l
        .items()
        .iter()
        .find(|i| Some(&i.candidate_id) == l.selected())
        .ok_or("no selected leftover")?;
    want(
        item.kind == ItemKind::RegistryKey,
        "the fixture needs a registry key",
    )?;
    want(
        app.ctl(id("OpenFolderButton")).is_none(),
        "the registry key offered Open folder",
    )?;
    Ok("registry evidence is open".into())
}

pub(super) fn registry_copied(app: &PurgeApp) -> Result<String, String> {
    registry_selected(app)?;
    let path = app.model.flow.leftovers.detail().ok_or("no evidence")?.path;
    want(
        app.script_copied_body.as_deref() == Some(&path),
        "Copy path did not copy the original registry key",
    )?;
    Ok(format!(
        "copied the entire registry path ({} bytes)",
        path.len()
    ))
}

pub(super) fn path_press(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) -> Result<(), String> {
    let button = id("CopyPathButton");
    app.script_copied_body = None;
    app.script_clipboard_ok = false;
    app.click(cx, button);
    app.script_clipboard_ok = true;
    want(
        app.script_copied_body.is_none()
            && app
                .view
                .toast
                .as_ref()
                .is_some_and(|t| t.text == "Purge could not copy the path."),
        "a failed path copy had no warning or wrote to the clipboard",
    )?;
    let bounds = app.ctl(button).ok_or("no Copy path button")?.rect;
    press_at(app, cx, bounds.cx(), bounds.cy(), Button::Left);
    want(
        app.pressed == Some(button),
        "the Copy path press did not land",
    )?;
    let l = &mut app.model.flow.leftovers;
    let other = l
        .items()
        .iter()
        .find(|item| Some(&item.candidate_id) != l.selected())
        .ok_or("no other leftover")?
        .candidate_id;
    let calls = l.select(other);
    app.model.flow.ltake(calls);
    cx.request_redraw_all();
    Ok(())
}

pub(super) fn release_path_press(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) -> Result<(), String> {
    let button = id("CopyPathButton");
    let bounds = app
        .ctl(button)
        .ok_or("no replacement Copy path button")?
        .rect;
    release_at(app, cx, bounds.cx(), bounds.cy());
    let blocked = app.script_copied_body.is_none();
    select_registry(app, cx);
    want(blocked, "the stale press copied the replacement path")
}

pub(super) fn service_row(app: &PurgeApp) -> Option<Id> {
    app.model
        .assist
        .settings
        .endpoints()
        .first()
        .map(|endpoint| Id("AssistServiceRow", endpoint.id.0))
}

pub(super) fn service_menu(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) -> Result<(), String> {
    let row = service_row(app).ok_or("no saved service")?;
    let ctl = app.ctl(row).ok_or("no saved service row")?;
    want(!ctl.focusable, "the saved service row added a tab stop")?;
    let bounds = ctl.rect;
    let button = Id("AssistServiceMenu", row.1);
    for trigger in 0..3 {
        match trigger {
            0 => press_at(app, cx, bounds.x + 8.0, bounds.cy(), Button::Right),
            1 => app.event(
                cx,
                Event::MenuKey {
                    mods: NONE,
                    repeat: false,
                },
            ),
            _ => app.press_key(cx, KeyName::F(10), SHIFT),
        }
        let menu = app
            .view
            .menu
            .as_ref()
            .ok_or("no saved service context menu")?;
        want(
            menu.kind == MenuKind::AssistService(row.1)
                && menu
                    .menu
                    .items
                    .iter()
                    .map(|i| (i.label.as_str(), i.enabled))
                    .eq([("Edit…", true), ("Rename…", true), ("Remove…", true)]),
            "the context menu did not reuse the saved service's More commands",
        )?;
        app.press_key(cx, KeyName::Escape, NONE);
        want(
            app.view.menu.is_none() && app.focus.is_focused(button),
            "Escape did not return focus to More",
        )?;
    }
    Ok(())
}

pub(super) fn service_menu_ownership(
    app: &mut PurgeApp,
    cx: &mut Cx<'_, ()>,
) -> Result<(), String> {
    use purge_ui_model::assist::AssistSettings;

    let row = service_row(app).ok_or("no saved service")?;
    let bounds = app.ctl(row).ok_or("no saved service row")?.rect;
    let open = |app: &mut PurgeApp, cx: &mut Cx<'_, ()>| {
        press_at(app, cx, bounds.x + 8.0, bounds.cy(), Button::Right);
    };

    open(app, cx);
    want(app.view.menu.is_some(), "no menu before saving")?;
    app.model.assist.saving = true;
    app.press_key(cx, KeyName::Enter, NONE);
    let choice_blocked = app.model.assist.editor.is_none() && app.view.menu.is_none();
    open(app, cx);
    let pointer_blocked = app.view.menu.is_none();
    app.press_key(cx, KeyName::F(10), SHIFT);
    let keyboard_blocked = app.view.menu.is_none();
    app.model.assist.saving = false;
    want(
        choice_blocked && pointer_blocked && keyboard_blocked,
        "a service menu opened or ran during saving",
    )?;

    open(app, cx);
    want(app.view.menu.is_some(), "no menu before the share prompt")?;
    app.model.assist.dialog = Some(Dialog::ShareScan {
        app: "Walk outside client".into(),
        body: "Sample scan summary".into(),
        opened: crate::flow::Opened::default(),
    });
    app.event(cx, Event::Modifiers(NONE));
    let share_closed = app.view.menu.is_none();
    app.model.assist.dialog = None;
    app.event(cx, Event::Modifiers(NONE));
    want(
        share_closed,
        "the outside-client share prompt left the service menu open",
    )?;

    open(app, cx);
    want(app.view.menu.is_some(), "no menu before the settings reset")?;
    let original = app.model.assist.settings.clone();
    let mut reset = AssistSettings::reset_at(original.revision().saturating_add(100));
    let replacement = reset.add_custom("Replacement", "http://localhost:1234", "model");
    want(
        replacement.0 == row.1,
        "the service reset did not reuse the saved ID",
    )?;
    app.model.assist.service_settings_changed(reset);
    app.press_key(cx, KeyName::Enter, NONE);
    let reset_closed = app.view.menu.is_none() && app.model.assist.editor.is_none();
    app.model.assist.service_settings_changed(original);
    want(
        reset_closed,
        "an open service menu acted on the replacement",
    )
}

pub(super) fn service_menu_from_use(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) -> Result<(), String> {
    let row = service_row(app).ok_or("no saved service")?;
    let button = Id("AssistUseSaved", row.1);
    reveal(app, cx, button);
    want(app.focus.is_focused(button), "Use did not receive focus")?;
    app.event(
        cx,
        Event::MenuKey {
            mods: NONE,
            repeat: false,
        },
    );
    want(app.view.menu.is_some(), "Use did not open the service menu")?;
    app.press_key(cx, KeyName::Escape, NONE);
    want(
        app.focus.is_focused(button),
        "Escape from the service menu did not return to Use",
    )?;

    // The control for the reset case below: with the list painted as it is, Use starts the
    // change (a save, or the consent prompt first). The save finishes before the next step.
    app.press_key(cx, KeyName::Enter, NONE);
    let a = &mut app.model.assist;
    let started = a.saving || a.pending_settings.is_some();
    if a.pending_settings.take().is_some() {
        a.dialog = None;
    }
    want(started, "Use on the painted service started no change")
}

/// Use, like the menu, acts on the painted list: a reset that reused the ID since the paint is
/// refused instead of selecting the new service.
pub(super) fn service_use_after_reset(
    app: &mut PurgeApp,
    cx: &mut Cx<'_, ()>,
) -> Result<(), String> {
    use purge_ui_model::assist::AssistSettings;

    let row = service_row(app).ok_or("no saved service")?;
    let button = Id("AssistUseSaved", row.1);
    reveal(app, cx, button);
    want(app.focus.is_focused(button), "Use did not receive focus")?;
    want(!app.model.assist.saving, "the earlier Use is still saving")?;
    let original = app.model.assist.settings.clone();
    let message = app.model.assist.message.clone();
    let mut reset = AssistSettings::reset_at(original.revision().saturating_add(100));
    let replacement = reset.add_custom("Replacement", "http://localhost:1234", "model");
    want(
        replacement.0 == row.1,
        "the service reset did not reuse the saved ID",
    )?;
    app.model.assist.service_settings_changed(reset.clone());
    app.press_key(cx, KeyName::Enter, NONE);
    let a = &app.model.assist;
    let refused =
        !a.saving && a.pending_settings.is_none() && a.dialog.is_none() && a.settings == reset;
    app.model.assist.service_settings_changed(original);
    app.model.assist.message = message;
    want(
        refused,
        "Use selected the replacement from a reset since the paint",
    )
}

pub(super) fn drag_across_wrap(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) -> Result<(), String> {
    let area = app.view.assist.body_area.ok_or("no request body")?;
    let scale = cx.scale();
    let gfx = cx.gfx().ok_or("no graphics context")?;
    let mut bmp = Bitmap::new(1, 1);
    let mut p = Painter::new(&mut bmp, gfx, scale);
    let v = &mut app.view.assist;
    let lines = v.long.lines_at(
        &mut p,
        &app.pal,
        area.text.w,
        area.face,
        area.size,
        &v.body,
        area.hit.cy() - area.text.y,
    );
    let line_y = |line: &mdshared_ui::gfx::Line| area.text.y + line.y + line.height / 2.0;
    let lines = lines
        .windows(2)
        .find(|pair| {
            pair[0].range.end == pair[1].range.start
                && line_y(&pair[0]) > area.hit.y + 45.0
                && line_y(&pair[1]) < area.hit.bottom() - 45.0
        })
        .ok_or("no adjacent visual lines in the viewport")?;
    let (from, to) = (&lines[0], &lines[1]);
    let expected = v
        .body
        .text()
        .get(from.range.start..to.range.start + 1)
        .ok_or("bad source range")?
        .to_owned();
    let x = area.text.x - 1.0;
    press_at(app, cx, x, line_y(from), Button::Left);
    app.event(cx, Event::PointerMove { x, y: line_y(to) });
    release_at(app, cx, x, line_y(to));
    app.press_key(cx, KeyName::Right, SHIFT);
    want(
        app.view.assist.body.selected_text() == expected,
        "drag and Shift did not select the expected source range",
    )?;
    // Carry the expected text across a painted frame before invoking Copy.
    app.script_copied_body = Some(expected);
    Ok(())
}

pub(super) fn select_answer(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) -> Result<(), String> {
    let shown = label_of(app, "AssistFullAnswer");
    let first = shown.chars().next().ok_or("no answer text")?.to_string();
    let area = app
        .view
        .assist
        .body_area
        .ok_or("no selectable answer surface")?;
    let node = a11y::id(&area.control.author());
    let mut tree = a11y::Tree::new(a11y::id("PurgeWindow"));
    let focus = app.build_tree(&mut tree, "Purge", cx.scale());
    let update = tree.end(focus);
    want(
        update.nodes.iter().any(|(id, node_data)| {
            *id == node && node_data.supports_action(accesskit::Action::Focus)
        }),
        "the answer body lacks the accessibility Focus action",
    )?;
    reveal(app, cx, area.control);
    want(
        app.focus.is_focused(area.control),
        "accessibility Focus did not reach the answer body",
    )?;
    app.hover = Some(id("DialogCloseButton"));
    app.event(
        cx,
        Event::PointerMove {
            x: area.hit.cx(),
            y: area.hit.cy(),
        },
    );
    want(
        app.hover.is_none(),
        "hover remained on the previous control",
    )?;
    app.click_at(cx, area.hit.cx(), area.hit.cy());
    app.press_key(cx, KeyName::Home, CTRL);
    app.press_key(cx, KeyName::Right, SHIFT);
    app.script_copied_body = None;
    app.press_key(cx, KeyName::Char('c'), CTRL);
    want(
        app.script_copied_body.as_deref() == Some(&first),
        "Ctrl+C did not copy the first selected character",
    )?;
    app.script_copied_body = None;
    press_at(app, cx, area.hit.cx(), area.hit.cy(), Button::Right);
    want(
        app.view
            .menu
            .as_ref()
            .is_some_and(|m| m.kind == MenuKind::AssistText),
        "right-click did not open the answer text menu",
    )?;
    invoke(
        app,
        cx,
        a11y::id(&id("DialogCloseButton").author()),
        accesskit::Action::Click,
    );
    want(
        matches!(app.model.assist.dialog, Some(Dialog::Answer { .. })),
        "an accessibility action escaped the text menu",
    )?;
    want(
        app.view.menu.is_none(),
        "an unmatched accessibility action did not dismiss the text menu",
    )?;
    press_at(app, cx, area.hit.cx(), area.hit.cy(), Button::Right);
    app.press_key(cx, KeyName::Enter, NONE);
    want(
        app.script_copied_body.as_deref() == Some(&first),
        "the menu did not copy the selected character",
    )
}

pub(super) fn reading_boundaries(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) -> Result<(), String> {
    for key in [KeyName::Home, KeyName::End] {
        app.press_key(cx, key.clone(), CTRL);
        let av = &mut app.view.assist;
        av.modal.jump_to(75.0, av.modal_height, av.modal_area.h);
        let before = av.modal.target();
        app.press_key(cx, key.clone(), NONE);
        want(
            app.view.assist.modal.target() == before,
            format!("{key:?} at a line edge scrolled the dialog"),
        )?;
    }
    app.press_key(cx, KeyName::Home, CTRL);
    let av = &mut app.view.assist;
    av.modal.jump_to(75.0, av.modal_height, av.modal_area.h);
    let before = av.modal.target();
    app.press_key(cx, KeyName::Up, NONE);
    want(
        app.view.assist.modal.target() < before,
        "Up at the first caret position did not scroll toward the header",
    )?;

    drag_to_edge(app, cx);
    want(app.view.assist.body_drag, "no text drag before Menu")?;
    app.event(
        cx,
        Event::MenuKey {
            mods: NONE,
            repeat: false,
        },
    );
    want(
        app.view.menu.is_some() && !app.view.assist.body_drag,
        "opening the text menu left a drag active",
    )?;
    app.press_key(cx, KeyName::Escape, NONE);

    let body = std::mem::take(&mut app.view.assist.body);
    app.event(
        cx,
        Event::MenuKey {
            mods: NONE,
            repeat: false,
        },
    );
    let disabled = app.view.menu.as_ref().is_some_and(|m| {
        m.menu
            .items
            .iter()
            .any(|item| item.label == "Select all" && !item.enabled)
    });
    app.press_key(cx, KeyName::Escape, NONE);
    app.view.assist.body = body;
    want(disabled, "Select all was enabled with an empty body")
}

pub(super) fn drag_to_edge(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
    if let Some(area) = app.view.assist.body_area {
        let x = area.hit.cx();
        press_at(app, cx, x, area.hit.cy(), Button::Left);
        app.event(
            cx,
            Event::PointerMove {
                x,
                y: area.hit.bottom() - 1.0,
            },
        );
    }
}

pub(super) fn leave_drag(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
    if let Some(area) = app.view.assist.body_area {
        app.script_copied_body = Some(app.view.assist.body.selected_text().to_owned());
        app.event(cx, Event::Focus(false));
        app.event(
            cx,
            Event::PointerMove {
                x: area.hit.cx(),
                y: area.hit.cy(),
            },
        );
        app.event(cx, Event::Focus(true));
    }
}

pub(super) fn other_answer(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) -> Result<(), String> {
    let Some(Dialog::Answer { index, .. }) = app.model.assist.dialog else {
        return Err("no open answer".into());
    };
    want(
        app.view.assist.body.has_selection(),
        "the first answer has no selection to clear",
    )?;
    let next = app
        .model
        .assist
        .pane
        .cards()
        .iter()
        .enumerate()
        .find(|(i, card)| *i != index && matches!(card, Card::Answer { .. }))
        .map(|(i, _)| i)
        .ok_or("no second answer in the fixture")?;
    app.press_key(cx, KeyName::Escape, NONE);
    app.activate(cx, Id("AssistReadAnswer", next as u32 + 1));
    want(
        matches!(app.model.assist.dialog, Some(Dialog::Answer { index, .. }) if index == next),
        "the other answer did not open",
    )
}

pub(super) fn answer_scan_changed(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) -> Result<(), String> {
    let area = app
        .view
        .assist
        .body_area
        .ok_or("no selectable answer body")?;
    reveal(app, cx, area.control);
    app.press_key(cx, KeyName::Char('a'), CTRL);
    want(
        app.view.assist.body.has_selection(),
        "the old answer has no selection",
    )?;
    let empty = purge_ui_model::leftovers::LeftoversModel::new(crate::flow::Flow::options());
    let previous = std::mem::replace(&mut app.model.flow.leftovers, empty);
    let link = app.link.take();
    app.script_copied_body = None;
    app.press_key(cx, KeyName::Char('c'), CTRL);
    let blocked = app.script_copied_body.is_none() && app.model.assist.dialog.is_none();
    app.link = link;
    app.model.flow.leftovers = previous;
    want(
        blocked,
        "the old answer survived the scan change or copied old text",
    )
}
