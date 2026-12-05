//! Service setup, from an in-memory draft to a consented, persisted configuration.

use mdshared_ui::host::Cx;
use purge_assist::Secret;
use purge_ui_model::assist::{
    AssistMode, AssistSettings, Endpoint, EndpointId, ProviderKind, Reach, text,
};

use super::PurgeApp;
use crate::link::assist::{Catalogue, Destination, Dialog, ServiceEditor, credential, test_ready};
use crate::model::Page;
use crate::screens::assist::{ADDRESS, CLOSE, KEY, MODEL, NAME, PICKER, ProviderChoice};
use crate::ui::{Id, id};

impl PurgeApp {
    pub(super) fn reveal_assist_settings(&mut self) {
        self.model.assist.scroll_to_settings = true;
        self.view.assist.reveal_settings = false;
    }

    pub(in crate::app) fn invalidate_catalogue(&mut self) {
        if let Some(link) = &mut self.link {
            link.cancel_catalogue();
        }
        self.model.assist.catalogue = Catalogue::Idle;
    }

    pub(super) fn assist_picker(&mut self, dialog: Dialog) {
        self.view.assist.reset_modal();
        self.view.assist.edit(PICKER).field.clear();
        self.model.assist.dialog = Some(dialog);
    }

    fn open_editor(&mut self, settings: AssistSettings, id: EndpointId) {
        let editor = ServiceEditor {
            settings,
            id,
            remove_key: false,
        };
        let e = editor.endpoint();
        self.view.assist.cancel();
        self.view.assist.edit(ADDRESS).field.set_text(&e.address);
        self.view.assist.edit(MODEL).field.set_text(&e.model);
        self.view.assist.edit(NAME).field.set_text(&e.name);
        self.view.assist.edit(KEY).field.clear();
        self.model.assist.editor = Some(editor);
        self.model.assist.message = None;
        self.invalidate_catalogue();
        self.reveal_assist_settings();
        self.focus.focus(NAME);
    }

    pub(super) fn choose_provider(&mut self, choice: ProviderChoice) {
        self.model.assist.dialog = None;
        self.close_scope();
        let mut settings = self.model.assist.settings.clone();
        let id = match choice {
            ProviderChoice::Preset(preset) => settings.add_preset(preset),
            ProviderChoice::Anthropic => settings.add_anthropic(),
            ProviderChoice::Compatible => settings.add_custom(text::CUSTOM_SERVICE, "", ""),
            ProviderChoice::Cli(kind) => settings.add_cli(kind).expect("a CLI choice"),
            ProviderChoice::Outside => {
                settings.set_mode(AssistMode::OutsideClient);
                self.apply_or_ask(settings);
                return;
            }
        };
        self.open_editor(settings, id);
    }

    pub(in crate::app) fn edit_saved_service(&mut self, id: EndpointId, rename: bool) {
        let settings = self.model.assist.settings.clone();
        if settings.endpoint(id).is_some() {
            self.open_editor(settings, id);
            if rename {
                self.view.assist.edit(NAME).field.select_all();
            }
        }
    }

    pub(in crate::app) fn ask_remove_service(&mut self, id: EndpointId) {
        let a = &mut self.model.assist;
        if let Some(endpoint) = a.settings.endpoint(id) {
            a.dialog = Some(Dialog::RemoveService {
                endpoint: endpoint.clone(),
                active: a.settings.mode() != AssistMode::Off
                    && a.settings.mode() != AssistMode::OutsideClient
                    && a.settings.active().is_some_and(|e| e.id == id),
            });
        }
    }

    pub(super) fn remove_service(&mut self, endpoint: &Endpoint) {
        let mut next = self.model.assist.settings.clone();
        if next.endpoint(endpoint.id) != Some(endpoint) {
            return;
        }
        next.remove_endpoint(endpoint.id);
        self.persist_services(next, Some(endpoint), None, None);
    }

    fn read_editor(
        &mut self,
        listing: bool,
    ) -> Result<(AssistSettings, Endpoint, Option<Secret>), &'static str> {
        let a = &self.model.assist;
        let editor = a.editor.as_ref().ok_or("Open a service editor first.")?;
        let mut next = editor.settings.clone();
        let name = self.view.assist.edit(NAME).field.text().trim();
        if !listing
            && (name.is_empty()
                || name.chars().count() > 64
                || name.chars().any(purge_model::agent::is_hidden_char))
        {
            return Err("Enter a service name between 1 and 64 characters.");
        }
        next.set_name(editor.id, name);
        let address = self.view.assist.edit(ADDRESS).field.text().trim();
        let kind = editor.endpoint().kind;
        if let Some(problem) = purge_ui_model::assist::settings::address_problem(kind, address) {
            return Err(problem);
        }
        if !kind.is_cli() {
            address
                .parse::<purge_assist::Endpoint>()
                .map_err(|_| "Enter a valid service address without a query or fragment.")?;
        }
        let mut proposed = editor.endpoint().clone();
        proposed.address = address.to_owned();
        if proposed.consent_key() != editor.endpoint().consent_key()
            && proposed.reach() == Reach::Online
        {
            // A changed destination must receive a fresh grant, even if another row used it.
            next.revoke_consent(&proposed);
        }
        next.set_address(editor.id, address);
        let model = self.view.assist.edit(MODEL).field.text().trim();
        if !listing && model.chars().any(purge_model::agent::is_hidden_char) {
            return Err("Enter a model ID without hidden characters.");
        }
        next.set_model(editor.id, model);
        if editor.remove_key {
            next.remove_key(editor.id);
        }
        let value = self.view.assist.edit(KEY).field.text();
        let key = (kind.takes_key() && !value.trim().is_empty())
            .then(|| Secret::new(value).map_err(|_| text::KEY_INVALID))
            .transpose()?;
        if key.is_some() {
            next.on_key_stored(editor.id);
        }
        let endpoint = next.endpoint(editor.id).expect("editor endpoint").clone();
        if kind == ProviderKind::Anthropic && !endpoint.has_key {
            return Err("Enter an Anthropic API key.");
        }
        if !listing && let Some(problem) = endpoint.model_problem() {
            return Err(problem);
        }
        Ok((next, endpoint, key))
    }

    fn apply_or_ask(&mut self, next: AssistSettings) {
        if next.consent_pending() {
            self.model.assist.dialog = Some(next.consent_endpoint().map_or_else(
                || Dialog::OutsideConsent(Default::default()),
                |endpoint| Dialog::Consent(Destination::new(endpoint, None)),
            ));
            self.model.assist.pending_settings = Some(next);
        } else {
            self.commit_services(next);
        }
    }

    pub(super) fn finish_service_consent(&mut self, allow: bool) {
        if let Some(mut next) = self.model.assist.pending_settings.take()
            && allow
        {
            next.on_consent(true);
            self.commit_services(next);
        }
    }

    fn commit_services(&mut self, next: AssistSettings) {
        let edit = self.model.assist.editor.as_ref().map(|editor| editor.id);
        let old = edit
            .and_then(|id| self.model.assist.settings.endpoint(id))
            .cloned();
        let updated = edit.and_then(|id| next.endpoint(id)).cloned();
        let value = self.view.assist.edit(KEY).field.text();
        let key =
            if updated.as_ref().is_some_and(|e| e.kind.takes_key()) && !value.trim().is_empty() {
                match Secret::new(value) {
                    Ok(key) => Some(key),
                    Err(_) => {
                        self.model.assist.message = Some(text::KEY_INVALID.into());
                        return;
                    }
                }
            } else {
                None
            };
        if self.persist_services(next, old.as_ref(), updated.as_ref(), key.as_ref())
            && edit.is_some()
        {
            self.close_service_editor();
            self.focus.focus(id("AssistServiceBox"));
        }
    }

    /// Back up only the credentials this commit changes, in memory, and restore them if either
    /// Credential Manager or the settings write fails. The live configuration changes last.
    fn persist_services(
        &mut self,
        next: AssistSettings,
        old: Option<&Endpoint>,
        updated: Option<&Endpoint>,
        key: Option<&Secret>,
    ) -> bool {
        let old = old.filter(|e| e.has_key).map(credential);
        let current = updated.filter(|e| e.has_key).map(credential);
        let write = current.as_deref().zip(key);
        let remove = old
            .as_deref()
            .filter(|old| Some(*old) != current.as_deref());
        let result = if self.model.assist.sample {
            Ok(())
        } else {
            let mut applied = Vec::new();
            let result = (|| {
                for (name, value) in write
                    .into_iter()
                    .map(|(name, key)| (name, Some(key)))
                    .chain(remove.map(|name| (name, None)))
                {
                    let previous =
                        purge_assist::read_key(name).map_err(|_| text::KEY_SAVE_FAILED)?;
                    match value {
                        Some(key) => {
                            purge_assist::save_key(name, key).map_err(|_| text::KEY_SAVE_FAILED)?
                        }
                        None => {
                            purge_assist::remove_key(name).map_err(|_| text::KEY_REMOVE_FAILED)?;
                        }
                    }
                    applied.push((name, previous));
                }
                self.store
                    .save_assistant(&next)
                    .map_err(|_| text::SAVE_SETTINGS_FAILED)
            })();
            let mut restored = true;
            if result.is_err() {
                for (name, previous) in applied.into_iter().rev() {
                    restored &= match previous {
                        Some(previous) => purge_assist::save_key(name, &previous).is_ok(),
                        None => purge_assist::remove_key(name).is_ok(),
                    };
                }
            }
            if restored {
                result
            } else {
                Err(
                    "Credential Manager could not restore a key. Check the saved service before using it.",
                )
            }
        };
        match result {
            Ok(()) => {
                self.model.assist.settings = next;
                self.model.assist.message = None;
                true
            }
            Err(message) => {
                self.model.assist.message = Some(message.into());
                false
            }
        }
    }

    fn close_service_editor(&mut self) {
        self.view.assist.cancel();
        self.view.assist.edit(KEY).field.clear();
        self.model.assist.editor = None;
        self.view.assist.service_browse = None;
        self.model.assist.message = None;
        self.invalidate_catalogue();
        self.reveal_assist_settings();
    }

    pub(super) fn assist_load_models(&mut self, approved: bool) {
        let (endpoint, key) = match self.read_editor(true) {
            Ok((_, endpoint, key)) => (endpoint, key),
            Err(message) => {
                self.model.assist.catalogue = Catalogue::Failed(message.into());
                return;
            }
        };
        if endpoint.reach() == Reach::Online && !endpoint.kind.is_cli() && !approved {
            self.model.assist.dialog = Some(Dialog::LoadModels(Destination::new(&endpoint, None)));
        } else if let Some(link) = &mut self.link {
            link.load_catalogue(&mut self.model.assist, endpoint, key);
        }
    }

    fn browse_assist_executable(&mut self, cx: &mut Cx<'_, ()>) {
        if self.model.assist.sample || self.scripted {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let proxy = cx.proxy();
        if mdshared_ui::platform::pick_files_async(
            None,
            "Windows executables",
            &["exe"],
            move |files| {
                if let Some(path) = files.into_iter().next() {
                    let _ = tx.send(path);
                }
                proxy.send(());
            },
        ) {
            self.view.assist.service_browse = Some(rx);
        } else {
            self.toast(cx, "A file dialog is already open.");
        }
    }

    pub(in crate::app) fn take_assist_executable(&mut self, cx: &mut Cx<'_, ()>) {
        let Some(rx) = &self.view.assist.service_browse else {
            return;
        };
        match rx.try_recv() {
            Ok(path) => {
                self.view.assist.service_browse = None;
                self.view
                    .assist
                    .edit(ADDRESS)
                    .field
                    .set_text(&path.to_string_lossy());
                self.invalidate_catalogue();
                self.focus.focus(ADDRESS);
                self.view.page_dirty = true;
                cx.request_redraw_all();
            }
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.view.assist.service_browse = None
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
        }
    }

    pub(super) fn assist_setting(&mut self, cx: &mut Cx<'_, ()>, control: Id) -> bool {
        let a = &mut self.model.assist;
        match control.0 {
            "AssistModeOff" => {
                let mut next = a.settings.clone();
                next.set_mode(AssistMode::Off);
                self.persist_services(next, None, None, None);
            }
            "AssistServiceBox" => self.assist_picker(Dialog::ProviderPicker),
            "AssistServiceMenu" => self.open_menu(crate::view::MenuKind::AssistService(control.1)),
            "AssistEditorCancel" => {
                self.close_service_editor();
                self.focus.focus(id("AssistServiceBox"));
            }
            "AssistUseSaved" => {
                let mut next = a.settings.clone();
                let id = EndpointId(control.1);
                if next.endpoint(id).is_some_and(|e| {
                    e.address_problem().is_none()
                        && e.model_problem().is_none()
                        && (e.kind != ProviderKind::Anthropic || e.has_key)
                }) {
                    next.select(id);
                    self.apply_or_ask(next);
                }
            }
            "AssistUse" => match self.read_editor(false) {
                Ok((mut next, e, _)) => {
                    next.select(e.id);
                    self.apply_or_ask(next);
                }
                Err(message) => self.model.assist.message = Some(message.into()),
            },
            "AssistKeyRemove" => {
                if let Some(editor) = &mut a.editor {
                    editor.remove_key = !editor.remove_key;
                    self.view.assist.edit(KEY).field.clear();
                    self.invalidate_catalogue();
                }
            }
            "AssistFindCli" => {
                if let Some(e) = a.editor.as_ref().map(ServiceEditor::endpoint) {
                    let kind = if e.kind == ProviderKind::ClaudeCli {
                        purge_assist::CliKind::Claude
                    } else {
                        purge_assist::CliKind::Codex
                    };
                    let found = (!a.sample)
                        .then(|| purge_assist::find_on_path(kind))
                        .flatten();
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
            }
            "AssistBrowseCli" => self.browse_assist_executable(cx),
            "AssistCheckCli" => self.assist_load_models(false),
            "AssistLoadModels" => self.assist_load_models(false),
            "AssistChooseModel" => self.assist_picker(Dialog::ModelPicker),
            "AssistReturn" => {
                let page = if self.model.flow.leftovers.scan().is_some() {
                    Page::Leftovers
                } else {
                    Page::Programs
                };
                self.go(page);
            }
            "CopyMcpConfigButton" => {
                let message = match crate::mcp_bridge::config() {
                    Some(config) if mdshared_ui::platform::set_clipboard_text(&config) => {
                        text::MCP_COPIED
                    }
                    Some(_) => text::MCP_COPY_FAILED,
                    None => text::MCP_EXE_MISSING,
                };
                self.toast(cx, message);
            }
            "AssistTestButton" => {
                if let Some(ready) = test_ready(&a.settings)
                    && let Some(e) = &ready.endpoint
                {
                    a.dialog = Some(Dialog::Test {
                        destination: Destination::new(e, None),
                        ready,
                    });
                    self.focus.focus(CLOSE);
                }
            }
            "AssistTestStop" => {
                if let Some(link) = &mut self.link {
                    link.stop_assist_test(a);
                }
            }
            "OpenOutboxButton" | "RequestHistoryButton" => {
                a.show_outbox();
                self.view.assist.reset_modal();
            }
            _ => return false,
        }
        true
    }
}
