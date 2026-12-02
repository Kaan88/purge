//! Host input for the assistant's fields and explicit actions.

use mdshared_ui::cursor::Cursor;
use mdshared_ui::gfx::Gfx;
use mdshared_ui::host::{Cx, Event};
use mdshared_ui::keys::KeyName;
use mdshared_ui::platform;
use mdshared_ui::textfield::FieldOutcome;
use purge_model::agent::plain_text;
use purge_ui_model::assist::{
    AssistMode, AssistRequest, Endpoint, EndpointId, MAX_QUESTION_CHARS, Preset, ProviderKind,
    SettingsEffect, Task, text,
};

use super::PurgeApp;
use crate::link::assist::{Destination, Dialog, credential, test_ready};
use crate::model::Page;
use crate::screens::assist::{self, ADDRESS, CLOSE, KEY, MODEL, NAME, PRIMARY, PROMPT};
use crate::ui::{Id, Key};

impl PurgeApp {
    fn assist_review_shown(&self) -> bool {
        self.model.flow.leftovers.phase() == purge_ui_model::leftovers::LeftoversPhase::Review
            && (self.model.page == Page::Leftovers
                || (self.model.page == Page::Pipeline
                    && crate::ui::Look::of(self.model.prefs.design).flow
                    && self.ctl(Id("AssistantToggle", 0)).is_some()))
    }

    fn assist_fields_live(&self) -> bool {
        !self.overlay()
            && self.view.dds.open().is_none()
            && (self.model.page == Page::Settings
                || (self.assist_review_shown() && self.model.assist.open))
    }

    pub(super) fn assist_set_value(
        &mut self,
        node: mdshared_ui::a11y::accesskit::NodeId,
        text: &str,
    ) {
        if self.assist_fields_live()
            && let Some(edit) = self
                .view
                .assist
                .edits
                .iter_mut()
                .find(|e| e.area.is_some() && mdshared_ui::a11y::id(&e.id.author()) == node)
        {
            edit.field.set_text(text);
        }
    }

    pub(super) fn assist_settle(&mut self) {
        if self.model.page != Page::Settings {
            self.view.assist.reveal_settings = false;
        }
        if !self.assist_fields_live() {
            self.view.assist.cancel();
        }
    }

    pub(super) fn assist_field_event(&mut self, cx: &mut Cx<'_, ()>, event: &Event) -> bool {
        if !self.assist_fields_live() {
            return false;
        }
        // Give the popup its events first; a press dismissing it never reaches another field.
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
            let Some(area) = edit.area else {
                edit.input.cancel();
                continue;
            };
            let control = edit.id;
            let focused = self.focus.is_focused(control);
            if focused
                && let Event::Key(k) = event
                && k.name == Some(KeyName::Enter)
                && !k.mods.ctrl
                && !k.mods.alt
                && !edit.input.menu_open()
            {
                let action = if control == PROMPT {
                    "AssistSendButton"
                } else if control == KEY {
                    "AssistKeySave"
                } else {
                    "AssistApply"
                };
                self.assist_action(cx, Id(action, 0));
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
            self.view.page_dirty = true;
            cx.request_redraw_all();
            return true;
        }
        false
    }

    pub(super) fn assist_timer(&mut self, cx: &mut Cx<'_, ()>, name: &str) -> bool {
        let live = self.assist_fields_live();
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
        if self.model.assist.dialog.is_none()
            || self.model.flow.dialog_open()
            || self.view.palette.is_some()
        {
            return false;
        }
        let v = &mut self.view.assist;
        let h = v.modal_area.h;
        match name {
            KeyName::Up => {
                v.modal.scroll_by(-25.0, v.modal_height, h);
            }
            KeyName::Down => {
                v.modal.scroll_by(25.0, v.modal_height, h);
            }
            KeyName::PageUp => {
                v.modal.scroll_by(-h, v.modal_height, h);
            }
            KeyName::PageDown => {
                v.modal.scroll_by(h, v.modal_height, h);
            }
            KeyName::Home => {
                v.modal.jump_to(0.0, v.modal_height, h);
            }
            KeyName::End => {
                v.modal.jump_to(v.modal_height, v.modal_height, h);
            }
            _ => return false,
        }
        true
    }

    pub(super) fn assist_action(&mut self, cx: &mut Cx<'_, ()>, control: Id) -> bool {
        let overlay = self.overlay();
        let review_shown = self.assist_review_shown();
        let a = &mut self.model.assist;
        if a.dialog.is_some() && !self.model.flow.dialog_open() && self.view.palette.is_none() {
            match control {
                PRIMARY => self.assist_close_dialog(cx, true),
                CLOSE => self.assist_close_dialog(cx, false),
                Id("ClearOutboxButton", _) if matches!(a.dialog, Some(Dialog::Outbox)) => {
                    a.dialog = Some(Dialog::ClearOutbox);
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
                Id("AssistCopyBody", _) => {
                    let body = match &a.dialog {
                        Some(Dialog::Preview { body, .. }) => Some(body.as_str()),
                        Some(Dialog::Outbox) => a
                            .entry
                            .and_then(|i| a.entries.get(i))
                            .map(|e| e.body.as_str()),
                        _ => None,
                    };
                    if let Some(body) = body {
                        platform::set_clipboard_text(body);
                    }
                }
                _ => return false,
            }
        } else if !overlay && self.model.page == Page::Settings {
            if !self.assist_setting(cx, control) {
                return false;
            }
        } else if !overlay && review_shown {
            if !self.assist_leftovers(control) {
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
                let effects = a.settings.on_consent(allow);
                self.assist_effects(cx, effects, None);
            }
            Some(Dialog::ShareScan { .. }) => {
                if let Some(link) = &mut self.link {
                    link.outside_consent(&mut self.model, allow);
                }
            }
            Some(Dialog::Preview { .. }) if allow => {
                let requests = a.pane.preview_send(&a.settings);
                if let [
                    AssistRequest::Send {
                        task: Task::Ask { question },
                        ..
                    },
                ] = requests.as_slice()
                {
                    let field = &mut self.view.assist.edit(PROMPT).field;
                    // A question can be edited while the view is being fetched.
                    if plain_text(field.text().trim(), MAX_QUESTION_CHARS).0 == *question {
                        field.clear();
                    }
                }
                a.requests.extend(requests);
            }
            Some(Dialog::Preview { .. }) => {
                a.pane.preview_cancel();
                if let Some(link) = &mut self.link {
                    link.discard_assist_preview();
                }
            }
            Some(Dialog::Test { ready, .. }) if allow => {
                if let Some(link) = &mut self.link {
                    link.start_assist_test(a, ready);
                }
            }
            Some(Dialog::ClearOutbox) => {
                let failed = allow
                    && a.outbox
                        .as_ref()
                        .is_none_or(|outbox| outbox.clear().is_err());
                a.show_outbox();
                if failed {
                    self.toast(cx, text::OUTBOX_CLEAR_FAILED);
                }
            }
            Some(Dialog::Outbox) => {
                a.entries.clear();
                a.entry = None;
            }
            _ => {}
        }
    }

    fn assist_leftovers(&mut self, control: Id) -> bool {
        let key = self.key_of(control);
        let a = &mut self.model.assist;
        if !a.pane.toggle_visible(&a.settings) {
            return false;
        }
        let requests = match control.0 {
            "AssistantToggle" => {
                a.open = !a.open;
                if !a.open {
                    self.view.assist.cancel();
                }
                Vec::new()
            }
            "AssistReviewButton" if !a.refreshing && !a.testing => a.pane.review(&a.settings),
            "AssistLookButton" if !a.refreshing && !a.testing => a.pane.look(&a.settings),
            "AssistSendButton" if !a.refreshing && !a.testing && a.open => a
                .pane
                .ask(self.view.assist.edit(PROMPT).field.text(), &a.settings),
            "DAskButton" if !a.refreshing && !a.testing => {
                let Some(Key::Candidate(id)) = key else {
                    return true;
                };
                if self.model.flow.leftovers.selected() != Some(&id) {
                    return true;
                }
                a.open = true;
                a.pane.ask_about(&id, &a.settings)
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
                if let Some(Key::Candidate(id)) = key {
                    let calls = self.model.flow.leftovers.select(id);
                    self.model.flow.ltake(calls);
                }
                Vec::new()
            }
            "AssistOpenSettings" => vec![AssistRequest::OpenSettings],
            "AssistOutboxLink" => {
                a.show_outbox();
                self.view.assist.reset_modal();
                Vec::new()
            }
            _ => return false,
        };
        if !requests.is_empty() && control.0 != "AssistRetick" {
            self.view.assist.cards.jump_to(0.0, 0.0, 0.0);
        }
        a.requests.extend(requests);
        true
    }

    fn edit_assistant_endpoint(&mut self, endpoint: EndpointId) {
        let a = &mut self.model.assist;
        if let Some(e) = a.settings.endpoint(endpoint) {
            self.view.assist.cancel();
            self.view.assist.edit(ADDRESS).field.set_text(&e.address);
            self.view.assist.edit(MODEL).field.set_text(&e.model);
            self.view.assist.edit(NAME).field.set_text(&e.name);
            self.view.assist.edit(KEY).field.clear();
            a.editing = Some(endpoint);
        }
        a.service_menu = false;
        a.scroll_to_settings = true;
        self.view.assist.reveal_settings = false;
    }

    fn assist_setting(&mut self, cx: &mut Cx<'_, ()>, control: Id) -> bool {
        let a = &mut self.model.assist;
        if let Some((_, mode, _)) = assist::MODES.iter().find(|(id, _, _)| *id == control) {
            let mut effects = Vec::new();
            if *mode == AssistMode::Online
                && !a
                    .settings
                    .endpoints()
                    .iter()
                    .any(|e| e.reach() == purge_ui_model::assist::Reach::Online)
            {
                a.settings.add_anthropic();
                effects.push(SettingsEffect::Save);
            }
            effects.extend(a.settings.set_mode(*mode));
            let endpoint = a
                .settings
                .consent_endpoint()
                .or_else(|| a.settings.active())
                .map(|e| e.id);
            if let Some(id) = endpoint
                && *mode != AssistMode::Off
            {
                self.edit_assistant_endpoint(id);
            }
            self.assist_effects(cx, effects, None);
            return true;
        }
        match control.0 {
            "CopyMcpConfigButton" if a.settings.mode() == AssistMode::OutsideClient => {
                let copied = crate::mcp_bridge::config()
                    .is_some_and(|config| platform::set_clipboard_text(&config));
                self.toast(
                    cx,
                    if copied {
                        text::MCP_COPIED
                    } else {
                        text::MCP_COPY_FAILED
                    },
                );
            }
            "OpenAssistantSettings" => {
                let v = &mut self.view;
                v.page_scroll
                    .jump_to(v.assist.settings_offset, v.page_content, v.page_area.h);
            }
            "AssistServiceBox" => {
                a.service_menu = !a.service_menu;
                a.scroll_to_settings = true;
                self.view.assist.reveal_settings = false;
            }
            "AssistSavedService" => self.edit_assistant_endpoint(EndpointId(control.1)),
            "AssistAddService" if control.1 != 0 => {
                let index = control.1 as usize - 1;
                let id = if let Some(preset) = Preset::ALL.get(index) {
                    Some(a.settings.add_preset(*preset))
                } else {
                    match index - Preset::ALL.len() {
                        0 => Some(a.settings.add_anthropic()),
                        1 => a.settings.add_cli(ProviderKind::ClaudeCli),
                        2 => a.settings.add_cli(ProviderKind::CodexCli),
                        3 => Some(a.settings.add_custom(text::CUSTOM_SERVICE, "", "")),
                        _ => None,
                    }
                };
                if let Some(id) = id {
                    self.edit_assistant_endpoint(id);
                    self.assist_effects(cx, vec![SettingsEffect::Save], None);
                }
            }
            "AssistApply" | "AssistUse" => {
                let Some(id) = a.editing else {
                    return true;
                };
                let old = a.settings.endpoint(id).cloned();
                let address = self.view.assist.edit(ADDRESS).field.text();
                let mut effects = a.settings.set_address(id, address);
                effects.extend(
                    a.settings
                        .set_model(id, self.view.assist.edit(MODEL).field.text()),
                );
                effects.extend(
                    a.settings
                        .set_name(id, self.view.assist.edit(NAME).field.text()),
                );
                a.models.clear();
                a.message = a
                    .settings
                    .endpoint(id)
                    .and_then(Endpoint::address_problem)
                    .map(str::to_owned);
                if control.0 == "AssistUse" && a.message.is_none() {
                    effects.extend(a.settings.select(id));
                }
                self.edit_assistant_endpoint(id);
                self.assist_effects(cx, effects, old.as_ref());
            }
            "AssistRemoveService" => {
                let Some(id) = a.editing.take() else {
                    return true;
                };
                let old = a.settings.endpoint(id).cloned();
                let effects = a.settings.remove_endpoint(id);
                a.models.clear();
                self.view.assist.edit(KEY).field.clear();
                self.assist_effects(cx, effects, old.as_ref());
            }
            "AssistKeySave" | "AssistKeyRemove" | "AssistFindCli" => {
                let Some(id) = a.editing else {
                    return true;
                };
                let old = a.settings.endpoint(id).cloned();
                let effects = match control.0 {
                    "AssistKeySave" => a.settings.save_key(id),
                    "AssistKeyRemove" => a.settings.remove_key(id),
                    _ => a.settings.find_cli(id).into_iter().collect(),
                };
                self.assist_effects(cx, effects, old.as_ref());
            }
            "AssistTestButton" => {
                if let Some(ready) = test_ready(&a.settings)
                    && let Some(e) = &ready.endpoint
                {
                    a.dialog = Some(Dialog::Test {
                        destination: Destination::new(e, None),
                        ready,
                    });
                }
            }
            "AssistTestStop" => {
                if let Some(link) = &mut self.link {
                    link.stop_assist_test(a);
                }
            }
            "AssistModelOption" if control.1 != 0 => {
                if let Some(model) = a.models.get(control.1 as usize - 1)
                    && a.editing == a.settings.active().map(|e| e.id)
                {
                    self.view.assist.edit(MODEL).field.set_text(model);
                    self.focus.focus(MODEL);
                }
            }
            "OpenOutboxButton" => {
                a.show_outbox();
                self.view.assist.reset_modal();
            }
            _ => return false,
        }
        true
    }

    fn assist_effects(
        &mut self,
        cx: &mut Cx<'_, ()>,
        effects: Vec<SettingsEffect>,
        previous: Option<&Endpoint>,
    ) {
        let a = &mut self.model.assist;
        let mut save = false;
        for effect in effects {
            match effect {
                SettingsEffect::AskConsent { .. } => {
                    a.dialog = Some(a.settings.consent_endpoint().map_or_else(
                        || Dialog::OutsideConsent(Default::default()),
                        |endpoint| Dialog::Consent(Destination::new(endpoint, None)),
                    ));
                }
                SettingsEffect::StoreKey(id) => {
                    if let Some(e) = a.settings.endpoint(id) {
                        // The form is a draft. A key must never be installed for the old address
                        // when the user has already typed a different address into it.
                        let address = self.view.assist.edit(ADDRESS).field.text();
                        if e.address_problem().is_some() || e.address != address.trim() {
                            a.message = Some(text::SAVE_ADDRESS_FIRST.into());
                            continue;
                        }
                        let field = &mut self.view.assist.edit(KEY).field;
                        let key = purge_assist::Secret::new(field.text());
                        field.clear();
                        match key {
                            Ok(key)
                                if a.sample
                                    || purge_assist::save_key(&credential(e), &key).is_ok() =>
                            {
                                a.settings.on_key_stored(id);
                                a.message = None;
                                save = true;
                            }
                            Ok(_) => a.message = Some(text::KEY_SAVE_FAILED.into()),
                            Err(_) => a.message = Some(text::KEY_INVALID.into()),
                        }
                    } else {
                        self.view.assist.edit(KEY).field.clear();
                    }
                }
                SettingsEffect::RemoveKey(id) => {
                    if !a.sample
                        && let Some(e) = previous.filter(|e| e.id == id)
                        && purge_assist::remove_key(&credential(e)).is_err()
                    {
                        a.message = Some(text::KEY_REMOVE_FAILED.into());
                        if a.settings
                            .endpoint(id)
                            .is_some_and(|current| current.consent_key() == e.consent_key())
                        {
                            a.settings.on_key_stored(id);
                        }
                    }
                }
                SettingsEffect::FindCli(kind) => {
                    let cli = if kind == ProviderKind::ClaudeCli {
                        purge_assist::CliKind::Claude
                    } else {
                        purge_assist::CliKind::Codex
                    };
                    let found = if a.sample {
                        None
                    } else {
                        purge_assist::find_on_path(cli)
                    };
                    if let Some(path) = found {
                        self.view
                            .assist
                            .edit(ADDRESS)
                            .field
                            .set_text(&path.to_string_lossy());
                        self.focus.focus(ADDRESS);
                        a.message = Some(text::CONFIRM_CLI_PATH.into());
                    } else {
                        a.message = Some(text::CLI_NOT_ON_PATH.into());
                    }
                }
                SettingsEffect::Save => save = true,
            }
        }
        if save && !a.sample && self.store.save_assistant(&a.settings).is_err() {
            self.toast(cx, text::SAVE_SETTINGS_FAILED);
        }
    }
}
