//! Host input for the assistant's fields and explicit actions.

mod services;

use mdshared_text::Bitmap;
use mdshared_ui::cursor::Cursor;
use mdshared_ui::gfx::{Gfx, Painter};
use mdshared_ui::host::{Button, Cx, Event};
use mdshared_ui::keys::KeyName;
use mdshared_ui::platform;
use mdshared_ui::seltext::Action as TextAction;
use mdshared_ui::textarea::Outcome as PromptOutcome;
use mdshared_ui::textfield::FieldOutcome;
use purge_ui_model::assist::{AssistRequest, Card, Reach, Task, text};

use super::{FORCE_PATH, PurgeApp, SEARCH, ime_owns_key};
use crate::link::assist::Dialog;
use crate::model::Page;
use crate::screens::assist::{
    ADDRESS, CLOSE, ITEM_PROMPT, KEY, MODEL, MODEL_TIMER, PICKER, PRIMARY, PROMPT, PROVIDERS,
    picker_choice, picker_matches,
};
use crate::ui::{Id, Key, id};
use crate::view::{MenuKind, MenuPlacement};

const BODY_EDGE_TIMER: &str = "assist-body-edge";

pub(super) fn write_dialog_clipboard(
    text: &str,
    stub: Option<bool>,
    copied: &mut Option<String>,
) -> bool {
    match stub {
        Some(ok) => {
            if ok {
                *copied = Some(text.to_owned());
            }
            ok
        }
        None => platform::set_clipboard_text(text),
    }
}

impl PurgeApp {
    pub(super) fn assist_review_shown(&self) -> bool {
        self.model.flow.leftovers.phase() == purge_ui_model::leftovers::LeftoversPhase::Review
            && (self.model.page == Page::Leftovers
                || (self.model.page == Page::Pipeline
                    && self.ctl(Id("AssistantToggle", 0)).is_some()))
    }

    pub(super) fn assist_fields_live(&self) -> bool {
        matches!(self.model.assist.dialog, Some(Dialog::ProviderPicker))
            && !self.model.flow.dialog_open()
            || !self.overlay()
                && self.view.dds.open().is_none()
                && self.view.menu.is_none()
                && !(self.model.page == Page::Settings && self.model.assist.saving)
                && (matches!(self.model.page, Page::Settings | Page::Programs)
                    || self.assist_review_shown())
    }

    pub(super) fn assist_set_value(
        &mut self,
        node: mdshared_ui::a11y::accesskit::NodeId,
        text: &str,
    ) {
        if self.assist_fields_live() && node == mdshared_ui::a11y::id(&MODEL.author()) {
            self.view.assist.model_combo.set_text(text);
            self.view.page_dirty = true;
            return;
        }
        if !self.assist_fields_live() {
            return;
        }
        if self.model.assist.dialog.is_none()
            && let Some(prompt) = self.view.assist.prompts.iter_mut().find(|prompt| {
                prompt.area.is_some() && mdshared_ui::a11y::id(&prompt.id.author()) == node
            })
        {
            prompt.field.set_text(text);
            self.view.page_dirty = true;
            return;
        }
        if let Some(edit) = self
            .view
            .assist
            .edits
            .iter_mut()
            .find(|e| e.area.is_some() && mdshared_ui::a11y::id(&e.id.author()) == node)
        {
            let control = edit.id;
            edit.field.set_text(text);
            self.assist_edit_changed(control);
        }
    }

    pub(super) fn assist_settle(&mut self) {
        if matches!(self.model.assist.dialog, Some(Dialog::Answer { scan, .. })
            if scan != self.model.flow.leftovers.scan_identity())
        {
            self.model.assist.dialog = None;
            self.view.assist.reset_modal();
        }
        if self.model.page != Page::Settings {
            self.view.assist.reveal_settings = false;
        }
        if !self.assist_fields_live() {
            self.view.assist.cancel();
        } else if !self.focus.is_focused(MODEL) {
            self.view.assist.model_combo.focus_lost();
        }
        if !self.assist_body_live() {
            self.view.assist.release_body();
            if self
                .view
                .menu
                .as_ref()
                .is_some_and(|m| m.kind == MenuKind::AssistText)
            {
                self.close_menu(false);
            }
        }
    }

    pub(super) fn assist_body_live(&self) -> bool {
        !self.model.flow.dialog_open()
            && self.view.assist.body_area.is_some()
            && match self.model.assist.dialog {
                Some(Dialog::Answer { scan, .. }) => {
                    scan == self.model.flow.leftovers.scan_identity()
                }
                Some(Dialog::Outbox) => true,
                Some(Dialog::Preview { .. } | Dialog::ShareScan { .. }) => {
                    self.view.assist.show_exact
                }
                _ => false,
            }
    }

    fn open_assist_text_menu(
        &mut self,
        cx: &mut Cx<'_, ()>,
        placement: MenuPlacement,
        control: Id,
    ) {
        self.view.assist.release_body();
        cx.cancel_timer(BODY_EDGE_TIMER);
        self.open_menu(MenuKind::AssistText, None, placement, control);
    }

    pub(super) fn assist_text_event(&mut self, cx: &mut Cx<'_, ()>, event: &Event) -> bool {
        if !self.assist_body_live() || self.view.menu.is_some() {
            return false;
        }
        let v = &mut self.view.assist;
        let area = v.body_area.unwrap();
        let focused = self.focus.is_focused(area.control);
        let mods = self.fake_mods.unwrap_or(cx.mods());
        let scale = cx.scale();
        match event {
            Event::Press {
                x,
                y,
                button,
                clicks,
            } if area.hit.h > 0.0
                && area.hit.contains(*x, *y)
                && matches!(button, Button::Left | Button::Right) =>
            {
                self.focus.pointer_used();
                self.focus.focus(area.control);
                self.pointer = (*x, *y);
                self.pressed = None;
                if *button == Button::Right {
                    self.open_assist_text_menu(cx, MenuPlacement::Pointer(*x, *y), area.control);
                } else if let Some(gfx) = cx.gfx() {
                    let mut bitmap = Bitmap::new(1, 1);
                    let mut p = Painter::new(&mut bitmap, gfx, scale);
                    let (x, y) = (*x - area.text.x, *y - area.text.y);
                    let lines = v.long.lines_at(
                        &mut p,
                        &self.pal,
                        area.text.w,
                        area.face,
                        area.size,
                        &v.body,
                        y,
                    );
                    v.body.press(&lines, x, y, mods, (*clicks).min(3) as u8);
                    v.body_drag = true;
                    self.assist_body_edge(cx);
                }
            }
            Event::PointerMove { x, y } if v.body_drag => {
                self.pointer = (*x, *y);
                self.drag_assist_body(cx);
                self.assist_body_edge(cx);
            }
            Event::PointerLeave if v.body_drag => return true,
            Event::Release {
                x,
                y,
                button: Button::Left,
            } if v.body_drag => {
                self.pointer = (*x, *y);
                self.drag_assist_body(cx);
                self.view.assist.release_body();
                cx.cancel_timer(BODY_EDGE_TIMER);
            }
            Event::PointerMove { x, y } if area.hit.h > 0.0 && area.hit.contains(*x, *y) => {
                self.pointer = (*x, *y);
                if self.hover.take().is_some() {
                    self.view.page_dirty = true;
                    cx.request_redraw_all();
                }
                cx.set_cursor(Cursor::Text);
                return true;
            }
            Event::MenuKey { .. } if focused => {
                self.focus.key_used();
                self.open_assist_text_menu(cx, MenuPlacement::Anchor(area.hit), area.control);
            }
            Event::Key(k) if focused && !k.mods.alt => {
                let Some(name) = &k.name else { return false };
                if *name == KeyName::F(10) && k.mods.shift && !k.mods.ctrl {
                    self.focus.key_used();
                    self.open_assist_text_menu(cx, MenuPlacement::Anchor(area.hit), area.control);
                } else if k.mods.ctrl && *name == KeyName::Char('c') {
                    self.focus.key_used();
                    if let Some(TextAction::Copy(text)) = v.body.key(name, k.mods) {
                        self.copy_assist_selection(&text);
                    }
                } else if (!k.mods.ctrl
                    && matches!(
                        name,
                        KeyName::Left | KeyName::Right | KeyName::Up | KeyName::Down
                    ))
                    || matches!(name, KeyName::Home | KeyName::End)
                    || (k.mods.ctrl && *name == KeyName::Char('a'))
                {
                    self.focus.key_used();
                    if let Some(gfx) = cx.gfx() {
                        let mut bitmap = Bitmap::new(1, 1);
                        let mut p = Painter::new(&mut bitmap, gfx, scale);
                        let lines = v.long.lines_at_caret(
                            &mut p,
                            &self.pal,
                            area.text.w,
                            area.face,
                            area.size,
                            &v.body,
                        );
                        v.body.set_lines(&lines);
                        let before = (v.body.caret(), v.body.selection());
                        v.body.key(name, k.mods);
                        if !k.mods.shift
                            && matches!(
                                name,
                                KeyName::Up | KeyName::Down | KeyName::Home | KeyName::End
                            )
                            && before == (v.body.caret(), v.body.selection())
                        {
                            // A vertical arrow can keep reading past the caret's range.
                            if matches!(name, KeyName::Up | KeyName::Down) {
                                return false;
                            }
                        } else if *name != KeyName::Char('a')
                            && let Some(caret) = v.long.caret_rect(
                                &mut p,
                                &self.pal,
                                area.text.w,
                                area.face,
                                area.size,
                                &v.body,
                            )
                        {
                            let top = area.text.y + caret.y;
                            let delta = if top < v.modal_area.y {
                                top - v.modal_area.y
                            } else {
                                (top + caret.h - v.modal_area.bottom()).max(0.0)
                            };
                            if delta != 0.0 {
                                v.modal.jump_to(
                                    area.offset + delta,
                                    v.modal_height,
                                    v.modal_area.h,
                                );
                            }
                        }
                    }
                } else {
                    return false;
                }
            }
            _ => return false,
        }
        self.view.page_dirty = true;
        cx.request_redraw_all();
        true
    }

    fn copy_assist_selection(&mut self, text: &str) {
        let copied = write_dialog_clipboard(
            text,
            self.scripted.then_some(self.script_clipboard_ok),
            &mut self.script_copied_body,
        );
        self.view.assist.clipboard_result(copied);
    }

    pub(super) fn assist_text_menu_choice(&mut self, chosen: u32) {
        if !self.assist_body_live() {
            return;
        }
        if chosen == 1 && self.view.assist.body.has_selection() {
            let text = self.view.assist.body.selected_text().to_owned();
            self.copy_assist_selection(&text);
        } else if chosen == 2 {
            self.view.assist.body.select_all();
        }
    }

    fn drag_assist_body(&mut self, cx: &mut Cx<'_, ()>) -> bool {
        let scale = cx.scale();
        let Some(gfx) = cx.gfx() else { return false };
        let mut bitmap = Bitmap::new(1, 1);
        let mut p = Painter::new(&mut bitmap, gfx, scale);
        self.drag_assist_body_with(&mut p)
    }

    pub(super) fn drag_assist_body_with(&mut self, p: &mut Painter) -> bool {
        let v = &mut self.view.assist;
        let Some(area) = v.body_area.filter(|a| a.hit.h > 0.0) else {
            return false;
        };
        let x = self.pointer.0 - area.text.x;
        let y = self.pointer.1.clamp(area.hit.y, area.hit.bottom()) - area.text.y;
        let lines = v
            .long
            .lines_at(p, &self.pal, area.text.w, area.face, area.size, &v.body, y);
        let before = v.body.selection();
        v.body.drag(&lines, x, y);
        v.body.selection() != before
    }

    fn assist_body_edge(&mut self, cx: &mut Cx<'_, ()>) {
        let v = &mut self.view.assist;
        let speed = v
            .body_edge
            .speed(v.modal_area.y, v.modal_area.bottom(), self.pointer.1);
        let now = cx.now();
        if let Some(next) = v.body_edge.tick(
            now,
            speed,
            v.modal.target(),
            v.modal_height - v.modal_area.h,
        ) {
            v.modal.jump_to(next, v.modal_height, v.modal_area.h);
            cx.timer_at(BODY_EDGE_TIMER, now + mdshared_ui::dnd::FRAME);
            self.view.page_dirty = true;
            cx.request_redraw_all();
        } else {
            cx.cancel_timer(BODY_EDGE_TIMER);
        }
    }

    pub(super) fn assist_field_event(&mut self, cx: &mut Cx<'_, ()>, event: &Event) -> bool {
        if !self.assist_fields_live() {
            return false;
        }
        if self.model.page == Page::Settings
            && self.model.assist.dialog.is_none()
            && self.assist_model_event(cx, event)
        {
            return true;
        }
        // Give the popup its events first; a press dismissing it never reaches another field.
        if self.model.assist.dialog.is_none() && self.assist_prompt_event(cx, event) {
            return true;
        }
        let active = self
            .view
            .assist
            .edits
            .iter()
            .position(|e| e.input.menu_open() || e.input.is_dragging());
        let order = active
            .into_iter()
            .chain((0..self.view.assist.edits.len()).filter(|i| Some(*i) != active));
        for i in order {
            let edit = &mut self.view.assist.edits[i];
            if self.model.assist.dialog.is_some() && edit.id != PICKER {
                continue;
            }
            let control = edit.id;
            let focused = self.focus.is_focused(control);
            let area = edit.area.or_else(|| {
                (focused
                    && matches!(
                        event,
                        Event::Key(_) | Event::Text(_) | Event::Preedit(_) | Event::ImeDisabled
                    ))
                .then_some(edit.key_area)
                .flatten()
            });
            let Some(area) = area else {
                edit.input.cancel();
                continue;
            };
            if ime_owns_key(&edit.field, &edit.input, focused, event) {
                return true;
            }
            if focused
                && let Event::Key(k) = event
                && k.name == Some(KeyName::Enter)
                && !k.mods.ctrl
                && !k.mods.alt
                && !edit.input.menu_open()
            {
                if control == PICKER {
                    if let Some(choice) = picker_choice(&self.model.assist, edit.field.text()) {
                        self.assist_action(cx, choice);
                    }
                } else if self.ctl(id("AssistUse")).is_some_and(|c| !c.disabled) {
                    self.assist_action(cx, id("AssistUse"));
                }
                return true;
            }
            let gfx = self.view.hit_gfx.get_or_insert_with(Gfx::new);
            let result = edit
                .input
                .event(cx, &mut edit.field, gfx, area, focused, event);
            if !result.taken() {
                continue;
            }
            match event {
                Event::PointerMove { x, y } => {
                    cx.set_cursor(
                        edit.input
                            .cursor_at(area, (*x, *y))
                            .unwrap_or(Cursor::Default),
                    );
                    self.pointer = (*x, *y);
                }
                Event::Press { x, y, .. } => {
                    self.pointer = (*x, *y);
                    self.focus.pointer_used();
                    self.pressed = None;
                }
                Event::Key(_) => self.focus.key_used(),
                _ => {}
            }
            if matches!(result, FieldOutcome::Focus) {
                self.focus.focus(control);
            }
            if result == FieldOutcome::Edited {
                self.assist_edit_changed(control);
            }
            self.view.page_dirty = true;
            cx.request_redraw_all();
            return true;
        }
        false
    }

    fn assist_prompt_event(&mut self, cx: &mut Cx<'_, ()>, event: &Event) -> bool {
        let prompts = &mut self.view.assist.prompts;
        let first = usize::from(prompts[1].field.menu_open() || prompts[1].field.is_dragging());
        for i in [first, 1 - first] {
            let prompt = &mut prompts[i];
            let Some(input) = prompt.area else {
                prompt.field.cancel();
                continue;
            };
            let control = prompt.id;
            let focused = self.focus.is_focused(control);
            if focused
                && let Event::Key(key) = event
                && matches!(key.name, Some(KeyName::Enter | KeyName::Escape))
            {
                // The edit menu takes its keys first. Otherwise composition owns both keys.
                if !prompt.field.menu_open() && prompt.field.preedit().is_some() {
                    return true;
                }
                if key.name == Some(KeyName::Enter) && key.mods.alt {
                    return true;
                }
                if key.name == Some(KeyName::Enter) && !key.mods.shift && !prompt.field.menu_open()
                {
                    let action = if control == PROMPT {
                        "AssistSendButton"
                    } else {
                        "AssistItemReview"
                    };
                    if !key.repeat {
                        self.assist_action(cx, id(action));
                    }
                    return true;
                }
            }
            let outcome = prompt.field.on_event_in(cx, input, focused, event);
            if let Event::PointerMove { x, y } = event {
                let gfx = self.view.hit_gfx.get_or_insert_with(Gfx::new);
                let cursor = prompt.field.cursor_at_in(gfx, input, (*x, *y));
                if cursor.is_some() || outcome.taken() {
                    if let Some(cursor) = cursor {
                        cx.set_cursor(cursor);
                    }
                    self.pointer = (*x, *y);
                    let previous_row = self.view.list.hot.take();
                    if self.hover != Some(control) || previous_row.is_some() || outcome.redraw() {
                        self.hover = Some(control);
                        self.view.page_dirty = true;
                        cx.request_redraw_all();
                    }
                    return true;
                }
            }
            if !outcome.taken() {
                continue;
            }
            match event {
                Event::Press { x, y, .. } => {
                    self.pointer = (*x, *y);
                    self.focus.pointer_used();
                    self.pressed = None;
                }
                Event::Key(_) => self.focus.key_used(),
                _ => {}
            }
            if outcome == PromptOutcome::Focus {
                self.focus.focus(control);
            }
            if focused
                && outcome.redraw()
                && !prompt.field.menu_open()
                && matches!(event, Event::Key(_) | Event::Text(_) | Event::Preedit(_))
            {
                let gfx = self.view.hit_gfx.get_or_insert_with(Gfx::new);
                if let Some(line) = prompt.field.caret_line_box(gfx, input.layout()) {
                    self.reveal_control_rect(control, Some(line));
                }
            }
            if outcome.redraw() {
                self.view.page_dirty = true;
                cx.request_redraw_all();
            }
            return true;
        }
        false
    }

    fn assist_model_event(&mut self, cx: &mut Cx<'_, ()>, event: &Event) -> bool {
        use mdshared_ui::combo::InputOutcome;
        let v = &mut self.view.assist;
        let focused = self.focus.is_focused(MODEL);
        if ime_owns_key(v.model_combo.field(), &v.model_input, focused, event) {
            return true;
        }
        let outcome = v
            .model_combo
            .on_event(cx, &mut v.model_input, v.model_area, focused, event);
        if !outcome.taken() {
            return false;
        }
        match event {
            Event::PointerMove { x, y } => self.pointer = (*x, *y),
            Event::Press { x, y, .. } => {
                self.pointer = (*x, *y);
                self.focus.pointer_used();
                self.pressed = None;
            }
            Event::Key(_) => self.focus.key_used(),
            _ => {}
        }
        match outcome {
            InputOutcome::Focus => {
                self.focus.focus(MODEL);
            }
            InputOutcome::Entered => {
                self.assist_action(cx, id("AssistUse"));
            }
            _ => {}
        }
        self.view.page_dirty = true;
        cx.request_redraw_all();
        true
    }

    fn assist_edit_changed(&mut self, control: Id) {
        if control == PICKER {
            self.view.assist.modal.jump_to(0.0, 0.0, 0.0);
        }
        if control == ADDRESS {
            self.view.assist.service_browse = None;
            if let Some(editor) = &mut self.model.assist.editor {
                let mut endpoint = editor.original.clone();
                endpoint.address = self.view.assist.text(ADDRESS).to_owned();
                let destination = endpoint.consent_key();
                if destination != editor.destination {
                    editor.destination = destination;
                    let key = &mut self.view.assist.edit(KEY).field;
                    if !key.text().is_empty() {
                        self.model.assist.message = Some(text::DRAFT_KEY_CLEARED.into());
                        key.clear();
                    }
                    editor.cancel_key_removal();
                    self.invalidate_catalogue();
                }
            }
        }
        if control == KEY {
            self.invalidate_catalogue();
            if !self.view.assist.edit(KEY).field.text().is_empty()
                && let Some(editor) = &mut self.model.assist.editor
            {
                editor.key_entered();
                if self.model.assist.message.as_deref() == Some(text::DRAFT_KEY_CLEARED) {
                    self.model.assist.message = None;
                }
            }
        }
    }

    pub(super) fn assist_timer(&mut self, cx: &mut Cx<'_, ()>, name: &str) -> bool {
        if name == BODY_EDGE_TIMER {
            if self.assist_body_live() && self.view.assist.body_drag {
                self.assist_body_edge(cx);
            }
            return true;
        }
        let live = self.assist_fields_live();
        if name == MODEL_TIMER {
            let v = &mut self.view.assist;
            if live
                && v.model_combo
                    .on_timer(cx, &mut v.model_input, v.model_area, name)
                    .redraw()
            {
                self.view.page_dirty = true;
                cx.request_redraw_all();
            }
            return true;
        }
        if let Some(prompt) = self
            .view
            .assist
            .prompts
            .iter_mut()
            .find(|p| p.field.timer() == name)
        {
            if live
                && self.model.assist.dialog.is_none()
                && let Some(area) = prompt.area
            {
                if prompt.field.on_timer_in(cx, area, name).redraw() {
                    self.view.page_dirty = true;
                    cx.request_redraw_all();
                }
            } else {
                prompt.field.cancel();
            }
            return true;
        }
        let Some(edit) = self.view.assist.edits.iter_mut().find(|e| e.timer == name) else {
            return false;
        };
        if live && let Some(area) = edit.area {
            let gfx = self.view.hit_gfx.get_or_insert_with(Gfx::new);
            if edit
                .input
                .timer_fired(cx, &mut edit.field, gfx, area, name)
                .redraw()
            {
                self.view.page_dirty = true;
                cx.request_redraw_all();
            }
        } else {
            edit.input.cancel();
        }
        true
    }

    pub(super) fn assist_prompts_drawn(
        &mut self,
        cx: &mut Cx<'_, ()>,
        previous: [Option<mdshared_ui::textarea::InputArea>; 2],
    ) {
        let live = self.assist_fields_live() && self.model.assist.dialog.is_none();
        for (prompt, before) in self.view.assist.prompts.iter_mut().zip(previous) {
            if !live || prompt.area.is_none() {
                prompt.field.cancel();
            } else if let Some(input) = prompt.area
                && Some(input) != before
                && prompt.field.is_dragging()
            {
                let gfx = self.view.hit_gfx.get_or_insert_with(Gfx::new);
                let now = cx.now();
                if prompt
                    .field
                    .pointer_move_in(gfx, input, self.pointer, now)
                    .redraw()
                {
                    self.view.page_dirty = true;
                    cx.request_redraw_all();
                }
                if let Some(at) = prompt.field.deadline() {
                    cx.timer_at(prompt.field.timer(), at);
                } else {
                    cx.cancel_timer(prompt.field.timer());
                }
            }
        }
    }

    pub(super) fn sync_edit_ime(&mut self, cx: &mut Cx<'_, ()>) {
        // Logical editor focus survives window blur, so a commit delivered on blur still
        // reaches this editor. Cancel the native composition when changing editors.
        let editor = self.focus.focused().filter(|&id| {
            self.ctl(id).is_some_and(|c| {
                !c.disabled
                    && matches!(c.role, crate::ui::Role::Edit(_))
                    && (!self.overlay() || c.modal)
            })
        });
        if self.ime_editor != editor {
            if let Some(previous) = self.ime_editor {
                cx.cancel_ime_composition();
                let v = &mut self.view;
                match previous {
                    SEARCH => v.search.set_preedit(None),
                    FORCE_PATH => v.force_path.set_preedit(None),
                    MODEL => v.assist.model_combo.field_mut().set_preedit(None),
                    crate::search_bar::FIELD => v
                        .title_search
                        .widget
                        .field_mut()
                        .field_mut()
                        .set_preedit(None),
                    _ => {
                        if let Some(edit) =
                            v.assist.edits.iter_mut().find(|edit| edit.id == previous)
                        {
                            edit.field.set_preedit(None)
                        } else if let Some(prompt) = v
                            .assist
                            .prompts
                            .iter_mut()
                            .find(|prompt| prompt.id == previous)
                        {
                            prompt.field.set_preedit(None)
                        } else {
                            false
                        }
                    }
                };
            }
            self.ime_editor = editor;
        }
        let v = &self.view;
        let caret = editor.map(|id| {
            let placed = match id {
                SEARCH => v.search_ime_caret,
                FORCE_PATH => v.force_ime_caret,
                MODEL => v.assist.model_ime_caret,
                _ => v
                    .assist
                    .edits
                    .iter()
                    .find(|e| e.id == id)
                    .and_then(|e| e.ime_caret)
                    .or_else(|| {
                        v.assist
                            .prompts
                            .iter()
                            .find(|p| p.id == id)
                            .and_then(|p| p.ime_caret)
                    }),
            };
            // A clipped editor, or a wrapper without caret placement, can still accept IME input.
            placed.unwrap_or_else(|| mdshared_ui::gfx::Rect::new(0.0, 0.0, -1.0, -1.0))
        });
        cx.set_ime_focus(caret);
        if self.scripted {
            self.script_ime_focus = caret;
        }
    }

    pub(super) fn assist_wheel(&mut self, dy: f32) -> bool {
        let (x, y) = self.pointer;
        let overlay = self.overlay();
        let review_shown = self.assist_review_shown();
        let v = &mut self.view.assist;
        if self.model.assist.dialog.is_some() && !self.model.flow.dialog_open() {
            return v.modal_area.contains(x, y)
                && v.modal.scroll_by(-dy, v.modal_height, v.modal_area.h);
        }
        !overlay
            && review_shown
            && v.cards_area.contains(x, y)
            && v.cards.scroll_by(-dy, v.cards_height, v.cards_area.h)
    }

    pub(super) fn assist_modal_key(&mut self, name: &KeyName) -> bool {
        let on_results = !self.overlay()
            && self.assist_review_shown()
            && self
                .ctl(id("AssistCardsViewport"))
                .is_some_and(|c| c.focusable)
            && self.focus.focused().is_some_and(|id| {
                matches!(
                    id.0,
                    "AssistCardsViewport"
                        | "AssistRetick"
                        | "AssistOpinionItem"
                        | "AssistReadAnswer"
                        | "AssistRetry"
                        | "AssistResultHistory"
                        | "AssistFailureSettings"
                )
            });
        let v = &mut self.view.assist;
        let (scroll, height, h) = if on_results {
            (&mut v.cards, v.cards_height, v.cards_area.h)
        } else if self.model.assist.dialog.is_some() && !self.model.flow.dialog_open() {
            (&mut v.modal, v.modal_height, v.modal_area.h)
        } else {
            return false;
        };
        match name {
            KeyName::Up => {
                scroll.scroll_by(-25.0, height, h);
            }
            KeyName::Down => {
                scroll.scroll_by(25.0, height, h);
            }
            KeyName::PageUp => {
                scroll.scroll_by(-h, height, h);
            }
            KeyName::PageDown => {
                scroll.scroll_by(h, height, h);
            }
            KeyName::Home => {
                scroll.jump_to(0.0, height, h);
            }
            KeyName::End => {
                scroll.jump_to(height, height, h);
            }
            _ => return false,
        }
        if on_results {
            self.focus.focus(id("AssistCardsViewport"));
        }
        true
    }

    pub(super) fn assist_action(&mut self, cx: &mut Cx<'_, ()>, control: Id) -> bool {
        let scan = self.model.flow.leftovers.scan_identity();
        let overlay = self.overlay();
        let review_shown = self.assist_review_shown();
        let matching = self.model.page == Page::Programs
            && self.model.programs.view.details.as_ref().map_or_else(
                || crate::screens::assist::open_program_scan(&self.model).is_some(),
                |d| crate::screens::assist::matching_scan(&self.model, &d.program_id),
            );
        let a = &mut self.model.assist;
        if a.dialog.is_some() && (!self.model.flow.dialog_open() || a.shutdown_prompt()) {
            match control {
                PRIMARY => self.assist_close_dialog(cx, true),
                CLOSE => self.assist_close_dialog(cx, false),
                Id("ClearOutboxButton", _) if matches!(a.dialog, Some(Dialog::Outbox)) => {
                    a.dialog = Some(Dialog::ClearOutbox);
                    self.view.assist.reset_modal();
                    self.focus.focus(CLOSE);
                }
                Id("OutboxEntry", n) if matches!(a.dialog, Some(Dialog::Outbox)) => {
                    a.entry = (n as usize).checked_sub(1).filter(|&i| i < a.entries.len());
                    self.view.assist.reset_modal();
                }
                Id("OutboxBack", _) if matches!(a.dialog, Some(Dialog::Outbox)) => {
                    a.entry = None;
                    self.view.assist.reset_modal();
                }
                Id("AssistViewBody", _)
                    if matches!(
                        a.dialog,
                        Some(Dialog::Preview { .. } | Dialog::ShareScan { .. })
                    ) =>
                {
                    self.view.assist.show_exact = !self.view.assist.show_exact;
                }
                Id("AssistProvider", n) if matches!(a.dialog, Some(Dialog::ProviderPicker)) => {
                    if let Some((group, label, choice)) = PROVIDERS.get(n as usize)
                        && picker_matches(
                            self.view.assist.text(PICKER),
                            &format!("{group} {label}"),
                        )
                    {
                        self.choose_provider(cx, *choice);
                        if self.model.assist.editor.is_none() && self.model.assist.dialog.is_none()
                        {
                            self.focus.focus(id("AssistServiceBox"));
                        }
                    }
                }
                Id("AssistCopyBody", _) => {
                    let body = match &a.dialog {
                        Some(Dialog::Preview { body, .. }) => Some(body.as_str()),
                        Some(Dialog::ShareScan { body, .. }) => Some(body.as_ref()),
                        Some(Dialog::Outbox) => a
                            .entry
                            .and_then(|i| a.entries.get(i))
                            .map(|e| e.body.as_str()),
                        _ => None,
                    };
                    if let Some(body) = body {
                        let copied = write_dialog_clipboard(
                            body,
                            self.scripted.then_some(self.script_clipboard_ok),
                            &mut self.script_copied_body,
                        );
                        self.view.assist.clipboard_result(copied);
                    }
                }
                Id("AssistCopyAnswer", _) => {
                    if let Some(Dialog::Answer {
                        index,
                        scan: answer_scan,
                    }) = a.dialog
                        && answer_scan == scan
                        && let Some(Card::Answer { lines, .. }) = a.pane.cards().get(index)
                    {
                        let copied = write_dialog_clipboard(
                            &lines.join("\n"),
                            self.scripted.then_some(self.script_clipboard_ok),
                            &mut self.script_copied_body,
                        );
                        self.view.assist.clipboard_result(copied);
                    }
                }
                _ => return false,
            }
        } else if !overlay && self.model.page == Page::Settings {
            if !self.assist_setting(cx, control) {
                return false;
            }
        } else if !overlay
            && self.model.page == Page::Programs
            && matches!(
                control.0,
                "AskWriteButton" | "AssistProgramScan" | "AssistSendButton"
            )
        {
            match control.0 {
                "AskWriteButton" if matching => {
                    a.program_question = true;
                    self.focus.focus(PROMPT);
                    self.focus.key_used();
                }
                "AssistSendButton" if matching && a.program_question => {
                    let question = self.view.assist.text(PROMPT);
                    if question.trim().is_empty()
                        || question.chars().count() > purge_ui_model::assist::MAX_QUESTION_CHARS
                    {
                        return true;
                    }
                    self.go(Page::Leftovers);
                    let a = &mut self.model.assist;
                    a.open = true;
                    a.evidence_tab = false;
                    let request = a.pane.ask(self.view.assist.text(PROMPT), &a.settings);
                    a.program_preview = !request.is_empty();
                    a.requests.extend(request);
                }
                "AssistProgramScan" => {
                    use purge_ui_model::pipeline::force::ForceProgramIntent;
                    if let Err(said) = self
                        .model
                        .ask_force_program(ForceProgramIntent::ScanForLeftovers)
                        && !said.is_empty()
                    {
                        self.toast(cx, &said);
                    }
                }
                _ => {}
            }
        } else if !overlay && review_shown {
            if !self.assist_leftovers(cx, control) {
                return false;
            }
        } else {
            return false;
        }
        self.view.page_dirty = true;
        cx.request_redraw_all();
        true
    }

    pub(super) fn assist_close_dialog(&mut self, cx: &mut Cx<'_, ()>, allow: bool) {
        if allow
            && (self.ctl(PRIMARY).is_none_or(|c| c.disabled)
                || self
                    .model
                    .assist
                    .dialog
                    .as_ref()
                    .and_then(Dialog::opened)
                    .is_some_and(|opened| !opened.armed(cx.now())))
        {
            return;
        }
        let a = &mut self.model.assist;
        self.view.assist.reset_modal();
        match a.dialog.take() {
            Some(Dialog::Consent(_) | Dialog::OutsideConsent(_)) => {
                self.finish_service_consent(cx, allow);
            }
            Some(Dialog::LoadModels { request, .. }) if allow => self.dispatch_catalogue(request),
            Some(Dialog::RemoveService { endpoint, .. }) if allow => {
                self.remove_service(cx, &endpoint);
            }
            Some(Dialog::ShareScan { .. }) => {
                if let Some(link) = &mut self.link {
                    link.outside_consent(&mut self.model, allow);
                }
            }
            Some(Dialog::Preview { .. }) if allow => {
                a.program_preview = false;
                let requests = a.pane.preview_send(&a.settings);
                if a.item_question.is_some() && !requests.is_empty() {
                    a.open = true;
                    a.evidence_tab = false;
                }
                a.requests.extend(requests);
            }
            Some(Dialog::Preview { .. }) => {
                a.pane.preview_cancel();
                a.discard_request();
                let return_to_program = std::mem::take(&mut a.program_preview);
                if let Some(link) = &mut self.link {
                    link.discard_assist_preview();
                }
                if return_to_program {
                    self.close_scope();
                    self.go(Page::Programs);
                    self.focus.focus(PROMPT);
                    self.focus.key_used();
                }
            }
            Some(Dialog::Test {
                ready, generation, ..
            }) if allow => {
                if let Some(link) = &mut self.link {
                    link.start_assist_test(a, ready, generation);
                }
            }
            Some(Dialog::ClearOutbox) => self.show_assist_history(cx, allow),
            Some(Dialog::ResetSettings(target, _)) if allow => {
                self.reset_assist_settings(cx, target)
            }
            Some(Dialog::Shutdown(_)) => self.choose_close_anyway(cx, allow),
            Some(Dialog::Outbox) => {
                a.entries.clear();
                a.entry = None;
                a.history_job = None;
                a.history_loading = false;
            }
            _ => {}
        }
    }

    fn assist_leftovers(&mut self, cx: &mut Cx<'_, ()>, control: Id) -> bool {
        let key = self.key_of(control);
        let a = &mut self.model.assist;
        if !a.pane.toggle_visible(&a.settings) {
            return false;
        }
        let requests = match control.0 {
            "AssistantToggle" => {
                a.open = !a.open;
                a.evidence_tab = false;
                if !a.open {
                    self.view.assist.cancel();
                }
                Vec::new()
            }
            "AssistEvidenceTab" => {
                a.evidence_tab = true;
                Vec::new()
            }
            "AssistResultsTab" | "AssistReadResult" => {
                a.open = true;
                a.evidence_tab = false;
                if let Some(link) = a.evidence_return.take() {
                    self.focus.focus(link);
                    self.focus.key_used();
                }
                Vec::new()
            }
            "AssistReviewButton" if !a.refreshing && !a.testing => a.pane.review(&a.settings),
            "AssistLookButton" if !a.refreshing && !a.testing => a.pane.look(&a.settings),
            "AssistSendButton"
                if !a.refreshing
                    && !a.testing
                    && a.open
                    && self.view.assist.text(PROMPT).chars().count()
                        <= purge_ui_model::assist::MAX_QUESTION_CHARS =>
            {
                a.pane.ask(self.view.assist.text(PROMPT), &a.settings)
            }
            "DAskButton" if !a.refreshing && !a.testing => {
                let Some(Key::Candidate(id)) = key else {
                    return true;
                };
                if self.model.flow.leftovers.selected() != Some(&id) {
                    return true;
                }
                if a.item_question != Some(id) {
                    self.view.assist.prompt(ITEM_PROMPT).field.set_text("");
                }
                a.item_question = Some(id);
                a.pane.check_item(&a.settings)
            }
            "AssistItemReview" if !a.refreshing && !a.testing => {
                let Some(id) = a.item_question else {
                    return true;
                };
                if self.model.flow.leftovers.selected() != Some(&id)
                    || self.view.assist.text(ITEM_PROMPT).chars().count()
                        > purge_ui_model::assist::MAX_QUESTION_CHARS
                {
                    return true;
                }
                a.pane
                    .ask_item_question(&id, self.view.assist.text(ITEM_PROMPT), &a.settings)
            }
            "AssistAskScan" => {
                a.open = true;
                a.evidence_tab = false;
                self.focus.focus(PROMPT);
                Vec::new()
            }
            "AssistStopButton" if a.can_stop_probe => {
                if let Some(link) = &mut self.link {
                    link.stop_assist_probe();
                }
                Vec::new()
            }
            "AssistStopButton" => a.pane.stop(),
            "AssistRetick" if control.1 != 0 => a.pane.tick_again(control.1 as usize - 1),
            "AssistOpinionItem" => {
                if let Some(Key::Candidate(id)) = key
                    && self.model.flow.leftovers.item(&id).is_some()
                {
                    let calls = self.model.flow.leftovers.select(id);
                    self.model.flow.ltake(calls);
                    a.evidence_return = Some(control);
                    a.evidence_tab = true;
                }
                Vec::new()
            }
            "AssistRetry" => {
                let Some(result) = control
                    .1
                    .checked_sub(1)
                    .and_then(|n| a.results.get(n as usize))
                else {
                    return true;
                };
                match &result.retry {
                    Some(Task::Ask {
                        question,
                        item: None,
                    }) => {
                        self.view.assist.prompt(PROMPT).field.set_text(question);
                        self.focus.focus(PROMPT);
                        self.focus.key_used();
                        Vec::new()
                    }
                    Some(Task::Ask {
                        question,
                        item: Some(item),
                    }) => {
                        let calls = self.model.flow.leftovers.select(*item);
                        self.model.flow.ltake(calls);
                        a.item_question = Some(*item);
                        a.evidence_tab = true;
                        self.view
                            .assist
                            .prompt(ITEM_PROMPT)
                            .field
                            .set_text(question);
                        self.focus.focus(ITEM_PROMPT);
                        self.focus.key_used();
                        a.pane.check_item(&a.settings)
                    }
                    Some(Task::Review) => a.pane.review(&a.settings),
                    Some(Task::Look) => a.pane.look(&a.settings),
                    Some(Task::Explain { item }) => a.pane.ask_about(item, &a.settings),
                    None => Vec::new(),
                }
            }
            "AssistReadAnswer" => {
                if let Some(index) = control.1.checked_sub(1).map(|n| n as usize)
                    && matches!(a.pane.cards().get(index), Some(Card::Answer { .. }))
                {
                    a.dialog = Some(Dialog::Answer {
                        index,
                        scan: self.model.flow.leftovers.scan_identity(),
                    });
                    self.view.assist.reset_modal();
                }
                Vec::new()
            }
            "AssistOpenSettings" | "AssistFailureSettings" => vec![AssistRequest::OpenSettings],
            "CopyMcpConfigButton" if a.ready().is_some_and(|r| r.reach == Reach::OutsideClient) => {
                let message = match crate::mcp_bridge::config() {
                    Some(config) if platform::set_clipboard_text(&config) => text::MCP_COPIED,
                    Some(_) => text::MCP_COPY_FAILED,
                    None => text::MCP_EXE_MISSING,
                };
                a.message = Some(message.into());
                Vec::new()
            }
            "AssistOutboxLink" => {
                self.show_assist_history(cx, false);
                return true;
            }
            "AssistResultHistory" => {
                let attempt = control
                    .1
                    .checked_sub(1)
                    .and_then(|n| a.results.get(n as usize))
                    .and_then(|result| result.attempt.get())
                    .cloned();
                if let Some(attempt) = attempt {
                    self.show_assist_history(cx, false);
                    self.model.assist.history_attempt = Some(attempt);
                }
                return true;
            }
            _ => return false,
        };
        if !requests.is_empty() && control.0 != "AssistRetick" {
            self.view.assist.cards.jump_to(0.0, 0.0, 0.0);
        }
        a.requests.extend(requests);
        true
    }
}
