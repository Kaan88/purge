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
    app.event(
        cx,
        Event::Action(accesskit::ActionRequest {
            action: accesskit::Action::Focus,
            target_tree: accesskit::TreeId::ROOT,
            target_node: a11y::id(&control.author()),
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
    let bounds = app.ctl(row).ok_or("no saved service row")?.rect;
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
            app.view.menu.is_none() && app.focus.is_focused(row),
            "Escape did not return focus to the saved service",
        )?;
    }
    Ok(())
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
    app.press_key(cx, KeyName::Enter, NONE);
    want(
        app.script_copied_body.as_deref() == Some(&first),
        "the menu did not copy the selected character",
    )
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
    let Some(Dialog::Answer(index)) = app.model.assist.dialog else {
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
        matches!(app.model.assist.dialog, Some(Dialog::Answer(i)) if i == next),
        "the other answer did not open",
    )
}
