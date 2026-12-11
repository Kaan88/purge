//! Service setup, from an in-memory draft to a consented, persisted configuration.

use mdshared_ui::host::Cx;
use purge_assist::Secret;
use purge_ui_model::assist::{
    AssistMode, AssistSettings, Endpoint, EndpointId, ProviderKind, Reach, text,
};
use std::sync::mpsc::{Receiver, TryRecvError, channel};

use super::PurgeApp;
use crate::link::assist::{
    Catalogue, CatalogueRequest, Destination, Dialog, DraftKey, SavedServices, ServiceEditor,
    ServiceSave, ServiceSaveError, credential, test_ready,
};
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

    fn open_editor(&mut self, endpoint: Endpoint, saved: bool) {
        self.model.assist.editor_generation += 1;
        self.view.assist.service_browse = None;
        let identity = saved.then(|| self.model.assist.settings.service_identity());
        let editor = ServiceEditor::new(endpoint, identity);
        let e = &editor.original;
        self.view.assist.cancel();
        self.view.assist.edit(ADDRESS).field.set_text(&e.address);
        self.view.assist.model_combo.set_text(&e.model);
        self.view.assist.edit(NAME).field.set_text(&e.name);
        self.view.assist.edit(KEY).field.clear();
        self.model.assist.editor = Some(editor);
        self.model.assist.message = None;
        self.invalidate_catalogue();
        self.reveal_assist_settings();
        self.focus.focus(NAME);
    }

    pub(super) fn choose_provider(&mut self, cx: &mut Cx<'_, ()>, choice: ProviderChoice) {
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
                self.apply_or_ask(cx, settings, None);
                return;
            }
        };
        self.open_editor(
            settings.endpoint(id).expect("new editor endpoint").clone(),
            false,
        );
    }

    pub(crate) fn edit_saved_service(&mut self, id: EndpointId, rename: bool) {
        if let Some(endpoint) = self.model.assist.settings.endpoint(id) {
            self.open_editor(endpoint.clone(), true);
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

    pub(super) fn remove_service(&mut self, cx: &mut Cx<'_, ()>, endpoint: &Endpoint) {
        let mut next = self.model.assist.settings.clone();
        if next.endpoint(endpoint.id) != Some(endpoint) {
            return;
        }
        next.remove_endpoint(endpoint.id);
        self.persist_services(cx, next, None);
    }

    fn read_editor(
        &mut self,
        listing: bool,
    ) -> Result<(AssistSettings, Endpoint, Option<Secret>), &'static str> {
        let a = &self.model.assist;
        let editor = a.editor.as_ref().ok_or("Open a service editor first.")?;
        let mut next = a.settings.clone();
        let stored = editor.stored_endpoint(&a.settings);
        let original = stored.unwrap_or(&editor.original);
        let kind = original.kind;
        let id = if let Some(endpoint) = stored {
            endpoint.id
        } else if let Some(preset) = original.preset {
            next.add_preset(preset)
        } else if kind.is_cli() {
            next.add_cli(kind).expect("a CLI editor")
        } else if kind == ProviderKind::Anthropic {
            next.add_anthropic()
        } else {
            next.add_custom(text::CUSTOM_SERVICE, "", "")
        };
        let name = self.view.assist.edit(NAME).field.text().trim();
        if !listing
            && (name.is_empty()
                || name.chars().count() > 64
                || name.chars().any(purge_model::agent::is_hidden_char))
        {
            return Err("Enter a service name between 1 and 64 characters.");
        }
        next.set_name(id, name);
        let address = self.view.assist.edit(ADDRESS).field.text().trim();
        if let Some(problem) = purge_ui_model::assist::settings::address_problem(kind, address) {
            return Err(problem);
        }
        if !kind.is_cli() {
            address
                .parse::<purge_assist::Endpoint>()
                .map_err(|_| "Enter a valid service address without a query or fragment.")?;
        }
        let mut proposed = original.clone();
        proposed.address = address.to_owned();
        if proposed.reach() == Reach::Online
            && (proposed.consent_key() != original.consent_key()
                || editor.conflicted
                    && (stored.is_none()
                        || proposed.consent_key() != editor.original.consent_key()))
        {
            // A changed destination must receive a fresh grant, even if another row used it.
            next.revoke_consent(&proposed);
        }
        next.set_address(id, address);
        let model = self.view.assist.text(MODEL).trim();
        if !listing && model.chars().any(purge_model::agent::is_hidden_char) {
            return Err("Enter a model ID without hidden characters.");
        }
        next.set_model(id, model);
        if editor.removes_key() {
            next.remove_key(id);
        }
        let value = self.view.assist.edit(KEY).field.text();
        let key = (kind.takes_key() && !value.trim().is_empty())
            .then(|| Secret::new(value).map_err(|_| text::KEY_INVALID))
            .transpose()?;
        if key.is_some() {
            next.on_key_stored(id);
        }
        let endpoint = next.endpoint(id).expect("editor endpoint").clone();
        if kind == ProviderKind::Anthropic
            && !endpoint.has_key
            && (listing || !editor.removes_key())
        {
            return Err("Enter an Anthropic API key.");
        }
        if !listing && let Some(problem) = endpoint.model_problem() {
            return Err(problem);
        }
        Ok((next, endpoint, key))
    }

    fn prepare_editor_save(&mut self) -> Result<(AssistSettings, Option<DraftKey>), &'static str> {
        let (mut next, endpoint, key) = self.read_editor(false)?;
        if endpoint.kind == ProviderKind::Anthropic && !endpoint.has_key {
            if next.active().is_some_and(|active| active.id == endpoint.id) {
                next.set_mode(AssistMode::Off);
            }
        } else {
            next.select(endpoint.id);
        }
        Ok((next, key.map(|key| (endpoint.id, key))))
    }

    fn apply_or_ask(&mut self, cx: &mut Cx<'_, ()>, next: AssistSettings, key: Option<DraftKey>) {
        if next.consent_pending() {
            self.model.assist.dialog = Some(next.consent_endpoint().map_or_else(
                || Dialog::OutsideConsent(Default::default()),
                |endpoint| Dialog::Consent(Destination::new(endpoint, None)),
            ));
            self.model.assist.pending_settings = Some((next, key));
        } else {
            self.persist_services(cx, next, key);
        }
    }

    pub(super) fn finish_service_consent(&mut self, cx: &mut Cx<'_, ()>, allow: bool) {
        if let Some((mut next, key)) = self.model.assist.pending_settings.take()
            && allow
        {
            next.on_consent(true);
            self.persist_services(cx, next, key);
        }
    }

    fn persist_services(
        &mut self,
        cx: &mut Cx<'_, ()>,
        next: AssistSettings,
        key: Option<DraftKey>,
    ) {
        let sample = self.model.assist.sample;
        let store = self.store.clone();
        self.start_service_save(cx, false, move || {
            if sample {
                Ok(next.into())
            } else {
                commit_saved(
                    &store,
                    next,
                    key.as_ref().map(|(id, key)| (*id, key)),
                    &store,
                )
            }
        });
    }

    fn start_service_save(
        &mut self,
        cx: &mut Cx<'_, ()>,
        reset: bool,
        save: impl FnOnce() -> Result<SavedServices, ServiceSaveError> + Send + 'static,
    ) {
        let wake = self.worker_wake(cx);
        let a = &mut self.model.assist;
        if a.saving {
            self.toast(cx, text::SAVING_SETTINGS);
            return;
        }
        let generation = a.editor_generation;
        let close_editor = a.editor.is_some();
        if let Some(link) = &mut self.link {
            link.quiesce_assist(a);
        }
        if let Some(watchdog) = &self.timed_watchdog {
            watchdog.pause(true);
        }
        match job(wake, "purge-service-save", save) {
            Ok(result) => {
                a.saving = true;
                a.message = Some(text::SAVING_SETTINGS.into());
                a.service_save = Some(ServiceSave {
                    generation,
                    close_editor,
                    reset,
                    result,
                });
            }
            Err(_) => a.message = Some(text::SAVE_SETTINGS_FAILED.into()),
        }
    }

    pub(super) fn reset_assist_settings(
        &mut self,
        cx: &mut Cx<'_, ()>,
        target: crate::prefs::ResetTarget,
    ) {
        let store = self.store.clone();
        let prior = self.model.assist.settings.revision();
        self.start_service_save(cx, true, move || {
            reset_saved(&store, prior, &target, &store)
        });
    }

    pub(in crate::app) fn reconcile_assistant_at_start(store: crate::prefs::Store) {
        let worker = std::thread::Builder::new()
            .name("purge-credential-reconcile".into())
            .spawn(move || {
                if let Ok(root) = store.assistant_directory() {
                    crate::mcp_bridge::clear_stale_at_start(root);
                }
                startup_reconcile(&store, &store);
            });
        if let Err(error) = worker {
            eprintln!("Purge: assistant credential reconciliation could not start ({error})");
        }
    }

    pub(in crate::app) fn leave_assist_settings(&mut self) {
        self.view.assist.edit(KEY).field.clear();
        self.view.assist.service_browse = None;
        self.model.assist.editor_generation += 1;
        self.invalidate_catalogue();
    }

    fn finish_assist_settings_reload(&mut self) -> bool {
        if !std::mem::take(&mut self.model.assist.settings_reloaded) {
            return false;
        }
        self.view.assist.cancel();
        let key = &mut self.view.assist.edit(KEY).field;
        if !key.text().is_empty()
            && let Some(editor) = &mut self.model.assist.editor
        {
            editor.key_cleared();
        }
        key.clear();
        self.view.assist.service_browse = None;
        self.invalidate_catalogue();
        if self.model.page == Page::Settings && self.model.assist.editor.is_some() {
            self.reveal_assist_settings();
        }
        true
    }

    pub(in crate::app) fn announce_assist_settings_reload(&mut self, cx: &mut Cx<'_, ()>) -> bool {
        if !self.finish_assist_settings_reload() {
            return false;
        }
        let notice = self
            .model
            .assist
            .editor
            .as_ref()
            .and_then(ServiceEditor::conflict_notice)
            .unwrap_or(text::SETTINGS_CHANGED_ELSEWHERE);
        self.toast(cx, notice);
        true
    }

    pub(super) fn show_assist_history(&mut self, cx: &mut Cx<'_, ()>, clear: bool) {
        let wake = self.worker_wake(cx);
        let a = &mut self.model.assist;
        a.entry = None;
        a.history_attempt = None;
        a.entries.clear();
        a.history_message = None;
        a.dialog = Some(Dialog::Outbox);
        self.view.assist.reset_modal();
        if a.history_clear.is_some() {
            a.history_loading = true;
            return;
        }
        a.history_job = None;
        let outbox = a.outbox.clone();
        if clear && let Some(watchdog) = &self.timed_watchdog {
            watchdog.pause(true);
        }
        match job(wake, "purge-request-history", move || {
            let outbox = outbox.ok_or(if clear {
                text::OUTBOX_CLEAR_FAILED
            } else {
                text::OUTBOX_READ_FAILED
            })?;
            if clear {
                outbox
                    .clear()
                    .map_err(|error| history_failure(error, text::OUTBOX_CLEAR_FAILED))?;
            }
            outbox
                .entries()
                .map_err(|error| history_failure(error, text::OUTBOX_READ_FAILED))
        }) {
            Ok(result) => {
                a.history_loading = true;
                if clear {
                    a.history_clear = Some(result);
                } else {
                    a.history_job = Some(result);
                }
            }
            Err(_) => a.history_message = Some(text::OUTBOX_READ_FAILED),
        }
    }

    pub(in crate::app) fn take_assist_jobs(&mut self, cx: &mut Cx<'_, ()>) {
        self.take_assist_executable(cx);
        let a = &mut self.model.assist;
        if let Some(save) = &a.service_save
            && let Some(result) = take(
                &save.result,
                ServiceSaveError::Failed(text::SAVE_SETTINGS_FAILED),
            )
        {
            let current =
                self.model.page == Page::Settings && a.editor_generation == save.generation;
            let close = current && save.close_editor;
            let reset = save.reset;
            a.service_save = None;
            a.saving = false;
            match result {
                Ok(saved) => {
                    a.settings = saved.settings;
                    a.clear_settings_failure();
                    if !a.sample
                        && a.outbox.is_none()
                        && let Some(root) = self.store.pinned_assistant_directory()
                    {
                        a.use_assistant_folder(root);
                        Self::reconcile_assistant_at_start(self.store.clone());
                    }
                    if close {
                        self.close_service_editor();
                        self.focus.focus(id("AssistServiceBox"));
                    } else if !current {
                        // A draft left open on navigation cannot overwrite the completed save.
                        self.model.assist.editor = None;
                    }
                    let message = match (reset, saved.cleanup_pending) {
                        (true, true) => Some(text::RESET_KEY_REMOVAL_PENDING),
                        (true, false) => Some(text::RESET_SETTINGS_DONE),
                        (false, true) => Some(text::KEY_REMOVAL_PENDING),
                        (false, false) => None,
                    };
                    self.model.assist.message = message.map(str::to_owned);
                    if let Some(message) = message
                        && (!current || self.shutdown.is_some())
                    {
                        self.toast(cx, message);
                        self.hold_shutdown_notice(cx);
                    }
                }
                Err(ServiceSaveError::Stale(settings)) => {
                    a.service_settings_changed(*settings);
                    self.announce_assist_settings_reload(cx);
                    self.hold_shutdown_notice(cx);
                }
                Err(ServiceSaveError::Unreadable(target, message)) => {
                    a.note_unreadable_settings(target);
                    self.close_service_editor();
                    self.model.assist.message = Some(message.into());
                    self.toast(cx, message);
                    self.hold_shutdown_notice(cx);
                }
                Err(ServiceSaveError::Failed(message)) => {
                    if is_folder_message(message) {
                        a.note_folder_failure(message);
                        self.close_service_editor();
                    }
                    self.model.assist.message = Some(message.into());
                    if !current || self.shutdown.is_some() {
                        self.toast(cx, message);
                    }
                    self.hold_shutdown_notice(cx);
                }
                Err(ServiceSaveError::FailedAfterPublish(message, settings)) => {
                    a.settings = *settings;
                    if is_folder_message(message) {
                        a.note_folder_failure(message);
                    }
                    self.close_service_editor();
                    self.model.assist.message = Some(message.into());
                    self.toast(cx, message);
                    self.hold_shutdown_notice(cx);
                }
            }
            self.view.page_dirty = true;
            cx.request_redraw_all();
        }
        let a = &mut self.model.assist;
        if let Some(rx) = &a.history_clear
            && let Some(result) = take(rx, text::OUTBOX_CLEAR_FAILED)
        {
            a.history_clear = None;
            a.history_loading = false;
            match result {
                Ok(entries) if matches!(a.dialog, Some(Dialog::Outbox)) => a.entries = entries,
                Ok(_) => {}
                Err(message) => {
                    a.history_message = Some(message);
                    self.toast(cx, message);
                    self.hold_shutdown_notice(cx);
                }
            }
            self.view.page_dirty = true;
            cx.request_redraw_all();
        }
        let a = &mut self.model.assist;
        if let Some(rx) = &a.history_job
            && let Some(result) = take(rx, text::OUTBOX_READ_FAILED)
        {
            a.history_job = None;
            a.history_loading = false;
            if matches!(a.dialog, Some(Dialog::Outbox)) {
                match result {
                    Ok(entries) => {
                        a.entry = a.history_attempt.take().and_then(|id| {
                            entries
                                .iter()
                                .position(|entry| entry.attempt.as_ref() == Some(&id))
                        });
                        a.entries = entries;
                    }
                    Err(message) => a.history_message = Some(message),
                }
                self.view.page_dirty = true;
                cx.request_redraw_all();
            }
        }
    }

    fn hold_shutdown_notice(&mut self, cx: &Cx<'_, ()>) {
        if self.shutdown.is_some() {
            self.shutdown_notice_until = Some(cx.now() + std::time::Duration::from_secs(2));
        }
    }

    fn close_service_editor(&mut self) {
        self.view.assist.cancel();
        self.view.assist.edit(KEY).field.clear();
        self.model.assist.editor = None;
        self.model.assist.editor_generation += 1;
        self.view.assist.service_browse = None;
        self.model.assist.message = None;
        self.invalidate_catalogue();
        self.reveal_assist_settings();
    }

    fn assist_load_models(&mut self) {
        if self.link.is_none() {
            self.model.assist.catalogue = Catalogue::Failed(text::CATALOGUE_NO_LINK.into());
            return;
        }
        let (endpoint, key) = match self.read_editor(true) {
            Ok((_, endpoint, key)) => (endpoint, key),
            Err(message) => {
                self.model.assist.catalogue = Catalogue::Failed(message.into());
                return;
            }
        };
        let destination = Destination::for_catalogue(&endpoint);
        let request = CatalogueRequest {
            generation: self.model.assist.editor_generation,
            endpoint,
            key,
        };
        self.model.assist.dialog = Some(Dialog::LoadModels {
            destination,
            request,
        });
    }

    pub(super) fn dispatch_catalogue(&mut self, request: CatalogueRequest) {
        if let Some(link) = &mut self.link {
            link.load_catalogue(&mut self.model.assist, request);
        } else {
            self.model.assist.catalogue = Catalogue::Failed(text::CATALOGUE_NO_LINK.into());
        }
    }

    fn browse_assist_executable(&mut self, cx: &mut Cx<'_, ()>) {
        if self.model.assist.sample || self.scripted {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let wake = self.worker_wake(cx);
        if mdshared_ui::platform::pick_files_async(
            None,
            "Windows executables",
            &["exe"],
            move |files| {
                let _ = tx.send(Ok(files.into_iter().next()));
                wake();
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
            Ok(Ok(Some(path))) => {
                self.view.assist.service_browse = None;
                self.view
                    .assist
                    .edit(ADDRESS)
                    .field
                    .set_text(&path.to_string_lossy());
                self.assist_edit_changed(ADDRESS);
                self.focus.focus(ADDRESS);
                self.model.assist.message = Some(text::CONFIRM_CLI_PATH.into());
                self.view.page_dirty = true;
                cx.request_redraw_all();
            }
            Ok(Err(message)) => {
                self.view.assist.service_browse = None;
                self.model.assist.message = Some(message.into());
                self.view.page_dirty = true;
                cx.request_redraw_all();
            }
            Ok(Ok(None)) => self.view.assist.service_browse = None,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.view.assist.service_browse = None
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
        }
    }

    /// The settings that select a saved service's Use button, if the painted list still
    /// describes it. Like the service menu, a reset or another history that reused the ID
    /// since the last paint refuses the click instead of selecting the new service.
    fn use_saved_service(&self, id: EndpointId) -> Option<AssistSettings> {
        let a = &self.model.assist;
        let painted = self.view.assist.painted_service_history.as_ref()?;
        if !a.settings.continues_service_history(painted) {
            return None;
        }
        let usable = a.settings.endpoint(id).is_some_and(|e| {
            e.address_problem().is_none()
                && e.model_problem().is_none()
                && (e.kind != ProviderKind::Anthropic || e.has_key)
        });
        usable.then(|| {
            let mut next = a.settings.clone();
            next.select(id);
            next
        })
    }

    pub(super) fn assist_setting(&mut self, cx: &mut Cx<'_, ()>, control: Id) -> bool {
        let a = &mut self.model.assist;
        if a.saving && control.0.starts_with("Assist") {
            self.toast(cx, text::SAVING_SETTINGS);
            return true;
        }
        match control.0 {
            "AssistResetSettings" => {
                if a.open_reset_dialog() {
                    self.focus.focus(CLOSE);
                }
            }
            "AssistRetryFolder"
                if a.settings_unavailable == Some(text::SETTINGS_DIRECTORY_UNAVAILABLE) =>
            {
                let store = self.store.clone();
                self.start_service_save(cx, false, move || {
                    store
                        .read_assistant()
                        .map(SavedServices::from)
                        .map_err(|error| read_settings_failure(&error, text::SETTINGS_UNREADABLE))
                });
            }
            "AssistModeOff" => {
                let mut next = a.settings.clone();
                next.set_mode(AssistMode::Off);
                self.persist_services(cx, next, None);
            }
            "AssistServiceBox" => self.assist_picker(Dialog::ProviderPicker),
            "AssistServiceMenu" => {
                self.open_button_menu(crate::view::MenuKind::AssistService(control.1), control)
            }
            "AssistEditorCancel" => {
                self.close_service_editor();
                self.focus.focus(id("AssistServiceBox"));
            }
            "AssistUseSaved" => {
                if let Some(next) = self.use_saved_service(EndpointId(control.1)) {
                    self.apply_or_ask(cx, next, None);
                }
            }
            "AssistUse" => match self.prepare_editor_save() {
                Ok((next, key)) => self.apply_or_ask(cx, next, key),
                Err(message) => self.model.assist.message = Some(message.into()),
            },
            "AssistKeyRemove" => {
                if let Some(editor) = &mut a.editor {
                    editor.toggle_key_removal(&a.settings);
                    self.view.assist.edit(KEY).field.clear();
                    self.invalidate_catalogue();
                }
            }
            "AssistFindCli" => {
                if let Some(editor) = &a.editor {
                    let kind = if editor.original.kind == ProviderKind::ClaudeCli {
                        purge_assist::CliKind::Claude
                    } else {
                        purge_assist::CliKind::Codex
                    };
                    let sample = a.sample;
                    self.invalidate_catalogue();
                    match job(self.worker_wake(cx), "purge-find-cli", move || {
                        (!sample)
                            .then(|| purge_assist::find_on_path(kind))
                            .flatten()
                            .map(Some)
                            .ok_or(text::CLI_NOT_ON_PATH)
                    }) {
                        Ok(rx) => self.view.assist.service_browse = Some(rx),
                        Err(_) => self.model.assist.message = Some(text::CLI_NOT_ON_PATH.into()),
                    }
                }
            }
            "AssistBrowseCli" => self.browse_assist_executable(cx),
            "AssistCheckCli" => self.assist_load_models(),
            "AssistLoadModels" => self.assist_load_models(),
            "AssistReturn" => {
                let page = if self.model.flow.leftovers.phase()
                    == purge_ui_model::leftovers::LeftoversPhase::Review
                {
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
                        destination: Destination::for_catalogue(e),
                        ready,
                        generation: a.editor_generation,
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
                self.show_assist_history(cx, false);
            }
            _ => return false,
        }
        true
    }
}

fn job<T: Send + 'static>(
    wake: purge_client::Wake,
    name: &str,
    run: impl FnOnce() -> T + Send + 'static,
) -> std::io::Result<Receiver<T>> {
    let (sender, receiver) = channel();
    std::thread::Builder::new()
        .name(name.into())
        .spawn(move || {
            let _ = sender.send(run());
            drop(sender);
            wake();
        })?;
    Ok(receiver)
}

fn take<T, E>(receiver: &Receiver<Result<T, E>>, stopped: E) -> Option<Result<T, E>> {
    match receiver.try_recv() {
        Ok(value) => Some(value),
        Err(TryRecvError::Empty) => None,
        Err(TryRecvError::Disconnected) => Some(Err(stopped)),
    }
}

fn write_lock(
    store: &crate::prefs::Store,
) -> Result<crate::prefs::AssistantLease, ServiceSaveError> {
    store.assistant_lock(true).map_err(|error| {
        ServiceSaveError::Failed(if error.kind() == std::io::ErrorKind::TimedOut {
            text::SAVE_LOCK_BUSY
        } else {
            folder_failure(&error, text::SETTINGS_DIRECTORY_UNAVAILABLE)
        })
    })
}

fn reset_saved(
    store: &crate::prefs::Store,
    prior: u64,
    target: &crate::prefs::ResetTarget,
    credentials: &impl ServiceStorage,
) -> Result<SavedServices, ServiceSaveError> {
    let root = write_lock(store)?;
    match root.read() {
        Ok(current) => return Err(ServiceSaveError::Stale(Box::new(current))),
        Err(error) if error.kind() == std::io::ErrorKind::InvalidData => {}
        Err(error) => {
            return Err(read_settings_failure(&error, text::RESET_SETTINGS_CHANGED));
        }
    }
    let old_profile = match root.backup_bad_assistant_settings(target) {
        Ok(profile) => profile,
        Err(error) if error.kind() == std::io::ErrorKind::InvalidData => {
            return Err(match root.read() {
                Ok(settings) => ServiceSaveError::Stale(Box::new(settings)),
                Err(error) => read_settings_failure(&error, text::RESET_SETTINGS_CHANGED),
            });
        }
        Err(error) => {
            return Err(ServiceSaveError::Failed(folder_failure(
                &error,
                text::RESET_SETTINGS_FAILED,
            )));
        }
    };
    let epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |time| time.as_nanos() as u64);
    let mut fresh = AssistSettings::reset_at(epoch.max(prior.saturating_add(1)));
    let profile = match old_profile {
        Some(profile) => profile,
        None => purge_win::os::random_u64()
            .map_err(|_| ServiceSaveError::Failed(text::RESET_SETTINGS_FAILED))?,
    };
    fresh.set_credential_profile(profile, root.binding().to_owned());
    root.save(&mut fresh).map_err(|error| {
        ServiceSaveError::Failed(folder_failure(&error, text::RESET_SETTINGS_FAILED))
    })?;
    let cleanup_pending = !clean_credentials(&root, credentials, &fresh, profile);
    if let Err(error) = root.check_current() {
        return Err(ServiceSaveError::FailedAfterPublish(
            folder_failure(&error, text::SETTINGS_DIRECTORY_UNAVAILABLE),
            Box::new(fresh),
        ));
    }
    Ok(SavedServices {
        settings: fresh,
        cleanup_pending,
    })
}

fn commit_saved<S: ServiceStorage>(
    store: &crate::prefs::Store,
    mut next: AssistSettings,
    key: Option<(EndpointId, &S::Key)>,
    credentials: &S,
) -> Result<SavedServices, ServiceSaveError> {
    let root = write_lock(store)?;
    let mut current = root
        .read()
        .map_err(|error| read_settings_failure(&error, text::SETTINGS_UNREADABLE))?;
    if !current.same_revision(&next) {
        return Err(ServiceSaveError::Stale(Box::new(current)));
    }
    let binding = root.binding();
    let (profile, published) = match current.credential_profile(binding) {
        Some(profile) => (profile, false),
        None => {
            let profile = purge_win::os::random_u64()
                .map_err(|_| ServiceSaveError::Failed(text::SAVE_SETTINGS_FAILED))?;
            // Publish the owner before staging the first key so startup can reclaim it after a crash.
            current.set_credential_profile(profile, binding.to_owned());
            current.advance_revision();
            root.save(&mut current).map_err(|error| {
                ServiceSaveError::Failed(folder_failure(&error, text::SAVE_SETTINGS_FAILED))
            })?;
            next.advance_revision();
            (profile, true)
        }
    };
    next.set_credential_profile(profile, binding.to_owned());
    next.advance_revision();
    persist(
        credentials,
        profile,
        &mut next,
        key,
        || {
            root.check_current()
                .map_err(|error| folder_failure(&error, text::SETTINGS_DIRECTORY_UNAVAILABLE))
        },
        |settings| {
            root.save(settings)
                .map_err(|error| folder_failure(&error, text::SAVE_SETTINGS_FAILED))
        },
    )
    .map_err(|message| {
        if published {
            ServiceSaveError::FailedAfterPublish(message, Box::new(current))
        } else {
            ServiceSaveError::Failed(message)
        }
    })?;
    let cleanup_pending = !clean_credentials(&root, credentials, &next, profile);
    if let Err(error) = root.check_current() {
        return Err(ServiceSaveError::FailedAfterPublish(
            folder_failure(&error, text::SETTINGS_DIRECTORY_UNAVAILABLE),
            Box::new(next),
        ));
    }
    Ok(SavedServices {
        settings: next,
        cleanup_pending,
    })
}

trait ServiceStorage {
    type Key;

    fn fresh_slot(&self) -> Result<String, &'static str>;
    fn write_key(&self, name: &str, key: &Self::Key) -> Result<(), &'static str>;
    fn key_names(&self, profile: u64) -> Result<Vec<String>, purge_assist::CredError>;
    fn remove_key(&self, name: &str) -> Result<bool, purge_assist::CredError>;
}

impl ServiceStorage for crate::prefs::Store {
    type Key = Secret;

    fn fresh_slot(&self) -> Result<String, &'static str> {
        let random = || purge_win::os::random_u64().map_err(|_| text::KEY_SAVE_FAILED);
        Ok(format!("{:016x}{:016x}", random()?, random()?))
    }

    fn write_key(&self, name: &str, key: &Secret) -> Result<(), &'static str> {
        purge_assist::save_key(name, key).map_err(|_| text::KEY_SAVE_FAILED)
    }

    fn key_names(&self, profile: u64) -> Result<Vec<String>, purge_assist::CredError> {
        purge_assist::key_names(profile)
    }

    fn remove_key(&self, name: &str) -> Result<bool, purge_assist::CredError> {
        purge_assist::remove_key(name)
    }
}

/// The atomic settings publication decides which slot is live, even if the key write
/// succeeds and the settings write never does.
fn persist<S: ServiceStorage>(
    storage: &S,
    profile: u64,
    next: &mut AssistSettings,
    key: Option<(EndpointId, &S::Key)>,
    check_current: impl FnOnce() -> Result<(), &'static str>,
    publish: impl FnOnce(&mut AssistSettings) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    if let Some((id, key)) = key {
        if !next.endpoint(id).is_some_and(|endpoint| endpoint.has_key) {
            return Err(text::KEY_SAVE_FAILED);
        }
        let prefix = purge_ui_model::assist::settings::credential_slot_prefix(profile);
        next.set_credential_id(id, format!("{prefix}{}", storage.fresh_slot()?));
        check_current()?;
        storage.write_key(
            &credential(next.endpoint(id).expect("edited endpoint")),
            key,
        )?;
    }
    publish(next)
}

fn startup_reconcile(store: &crate::prefs::Store, credentials: &impl ServiceStorage) {
    let root = match store.assistant_lock(true) {
        Ok(lease) => lease,
        Err(error) => {
            eprintln!("Purge: assistant credential reconciliation deferred ({error})");
            return;
        }
    };
    if let Err(error) = root.clean_settings_temps() {
        eprintln!("Purge: stale Assistant settings files could not be cleared ({error})");
    }
    match root.read_saved() {
        Ok(Some(settings)) => {
            if let Some(profile) = settings.credential_profile(root.binding()) {
                clean_credentials(&root, credentials, &settings, profile);
            } else if root.check_current().is_ok() {
                remove_legacy_journal(&root);
            }
        }
        Ok(None) => {}
        Err(error) => eprintln!("Purge: assistant credential reconciliation deferred ({error})"),
    }
}

fn folder_failure(error: &std::io::Error, fallback: &'static str) -> &'static str {
    crate::prefs::AssistantFolderUnavailable::from_error(error)
        .map_or(fallback, crate::prefs::AssistantFolderUnavailable::message)
}

fn read_settings_failure(error: &std::io::Error, unreadable: &'static str) -> ServiceSaveError {
    if let Some(target) = crate::prefs::ResetTarget::from_error(error) {
        ServiceSaveError::Unreadable(target.clone(), unreadable)
    } else {
        ServiceSaveError::Failed(folder_failure(error, text::SETTINGS_DIRECTORY_UNAVAILABLE))
    }
}

fn is_folder_message(message: &str) -> bool {
    matches!(
        message,
        text::SETTINGS_DIRECTORY_UNAVAILABLE | text::SETTINGS_DIRECTORY_REPLACED
    )
}

fn history_failure(error: purge_assist::OutboxError, fallback: &'static str) -> &'static str {
    match error {
        purge_assist::OutboxError::Io { source, .. } => folder_failure(&source, fallback),
        purge_assist::OutboxError::TooLarge => fallback,
    }
}

/// Only called under the exclusive lock with the settings that are on disk.
fn clean_credentials(
    root: &crate::prefs::AssistantRoot,
    credentials: &impl ServiceStorage,
    settings: &AssistSettings,
    profile: u64,
) -> bool {
    let complete = reconcile_credentials(credentials, settings, profile, || {
        root.check_current().is_ok()
    });
    if root.check_current().is_ok() {
        remove_legacy_journal(root);
    }
    complete
}

fn remove_legacy_journal(root: &crate::prefs::AssistantRoot) {
    if let Err(error) = root.remove_legacy_credential_journal() {
        eprintln!("Purge: obsolete assistant credential journal could not be removed ({error})");
    }
}

fn reconcile_credentials(
    credentials: &impl ServiceStorage,
    settings: &AssistSettings,
    profile: u64,
    still_current: impl Fn() -> bool,
) -> bool {
    if !still_current() {
        return false;
    }
    let names = match credentials.key_names(profile) {
        Ok(names) => names,
        Err(error) => {
            eprintln!("Purge: assistant credentials could not be listed ({error})");
            return false;
        }
    };
    let live: std::collections::HashSet<_> = settings
        .endpoints()
        .iter()
        .filter(|endpoint| endpoint.has_key)
        .map(|endpoint| credential(endpoint).to_ascii_lowercase())
        .collect();
    let prefix = purge_assist::key_namespace(profile).to_ascii_lowercase();
    let mut complete = true;
    for name in names {
        let canonical = name.to_ascii_lowercase();
        if canonical.starts_with(&prefix) && !live.contains(&canonical) {
            if !still_current() {
                return false;
            }
            if let Err(error) = credentials.remove_key(&name) {
                complete = false;
                eprintln!("Purge: an unused assistant credential could not be removed ({error})");
            }
        }
    }
    complete
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::HashMap;

    use super::*;

    #[test]
    fn a_second_window_cannot_restore_stale_outside_client_settings() {
        let profile = crate::mcp_bridge::tests::Profile::new();
        let path = profile.outbox().with_file_name("ui-settings.ini");
        let first = crate::prefs::Store::at(path.clone());
        let other = crate::prefs::Store::at(path);
        let credentials = MemoryStore::default();
        let mut online = first.load_assistant();
        online.set_mode(AssistMode::OutsideClient);
        online.on_consent(true);
        assert!(commit_saved(&first, online, None, &credentials).is_ok());
        let stale = other.load_assistant();
        let mut off = first.load_assistant();
        off.set_mode(AssistMode::Off);
        assert!(commit_saved(&first, off, None, &credentials).is_ok());
        assert!(matches!(
            commit_saved(&other, stale, None, &credentials),
            Err(ServiceSaveError::Stale(latest)) if latest.mode() == AssistMode::Off
        ));
        assert_eq!(first.load_assistant().mode(), AssistMode::Off);
    }

    const DRAFT_NAME: &str = "Draft service";
    const DRAFT_ADDRESS: &str = "http://localhost:8080/v1";
    const DRAFT_MODEL: &str = "draft-model";

    struct ServiceRace {
        _profile: crate::mcp_bridge::tests::Profile,
        credentials: MemoryStore,
        first: PurgeApp,
        second: PurgeApp,
        first_id: EndpointId,
        second_id: EndpointId,
    }

    impl ServiceRace {
        fn new() -> Self {
            let profile = crate::mcp_bridge::tests::Profile::new();
            let path = profile.outbox().with_file_name("ui-settings.ini");
            let credentials = MemoryStore::default();
            let store = crate::prefs::Store::at(path.clone());
            let mut initial = store.load_assistant();
            let first_id = initial.add_custom("First", "http://localhost:1234/v1", "first");
            let second_id = initial.add_custom("Second", "http://localhost:5678/v1", "second");
            initial.select(first_id);
            commit_saved(&store, initial, None, &credentials)
                .ok()
                .expect("seed settings");
            let mut first = editor_window(store, &path);
            first.edit_saved_service(first_id, false);
            let mut second = editor_window(crate::prefs::Store::at(path.clone()), &path);
            second.edit_saved_service(second_id, false);
            set_test_draft(&mut second);
            Self {
                _profile: profile,
                credentials,
                first,
                second,
                first_id,
                second_id,
            }
        }

        fn deliver_stale_save(&mut self, consent: bool) {
            let Err(ServiceSaveError::Stale(latest)) =
                save_editor(&mut self.second, &self.credentials, consent)
            else {
                panic!("the second window must receive a stale save");
            };
            self.second.model.assist.service_settings_changed(*latest);
            assert!(self.second.finish_assist_settings_reload());
        }
    }

    fn set_test_draft(app: &mut PurgeApp) {
        app.view.assist.edit(NAME).field.set_text(DRAFT_NAME);
        app.view.assist.edit(ADDRESS).field.set_text(DRAFT_ADDRESS);
        app.view.assist.model_combo.set_text(DRAFT_MODEL);
        app.view.assist.edit(KEY).field.set_text("unsaved-key");
    }

    fn editor_window(store: crate::prefs::Store, path: &std::path::Path) -> PurgeApp {
        let settings = store.read_assistant().unwrap();
        let options = crate::app::Options {
            prefs: Default::default(),
            saved: Default::default(),
            store,
            keep: crate::keep_file::KeepFile::at(path.with_file_name("keep.json")),
            remember_place: false,
            page: Page::Settings,
            seconds: None,
            timed_watchdog: None,
            script: false,
            shots: None,
            shot_at_end: None,
            shot_as: Vec::new(),
            bench_exit: false,
            bench_until: crate::markers::BenchUntil::Names,
            source: crate::link::Source::Sample { bench_rows: 0 },
            broker_consent: Default::default(),
            launched: std::time::Instant::now(),
            args: Vec::new(),
            level: None,
        };
        let mut app = PurgeApp::new(options, None);
        app.model.assist.settings = settings;
        app
    }

    fn save_editor(
        app: &mut PurgeApp,
        credentials: &MemoryStore,
        consent: bool,
    ) -> Result<SavedServices, ServiceSaveError> {
        let (mut next, key) = app.prepare_editor_save().unwrap();
        assert_eq!(next.consent_pending(), consent);
        if consent {
            next.on_consent(true);
        }
        let key = key.as_ref().map(|(id, _)| (*id, &"test-key"));
        commit_saved(&app.store, next, key, credentials)
    }

    fn assert_kept_draft(
        app: &PurgeApp,
        id: EndpointId,
        address: &str,
        notice: &str,
        action: &str,
    ) {
        let a = &app.model.assist;
        let editor = a.editor.as_ref().expect("the unsaved editor stays open");
        assert_eq!(editor.original.id, id);
        assert_eq!(editor.conflict_notice(), Some(notice));
        assert_eq!(editor.conflict_action(), Some(action));
        assert_eq!(app.view.assist.text(NAME), DRAFT_NAME);
        assert_eq!(app.view.assist.text(ADDRESS), address);
        assert_eq!(app.view.assist.text(MODEL), DRAFT_MODEL);
        assert_eq!(app.view.assist.text(KEY), "");
        assert_eq!(editor.key_notice(), Some(text::DRAFT_KEY_REENTER));
        assert!(!editor.removes_key());
        assert!(a.pending_settings.is_none());
        assert!(a.dialog.is_none());
    }

    #[test]
    fn service_save_conflict_keeps_draft_and_reapplies_over_the_winner() {
        let mut race = ServiceRace::new();
        race.first
            .view
            .assist
            .edit(NAME)
            .field
            .set_text("Winning service");
        race.first.view.assist.model_combo.set_text("winning-model");
        let winner = save_editor(&mut race.first, &race.credentials, false)
            .ok()
            .unwrap();

        race.deliver_stale_save(false);

        assert_eq!(race.second.model.assist.settings, winner.settings);
        assert_eq!(race.second.store.read_assistant().unwrap(), winner.settings);
        assert!(race.credentials.keys.borrow().is_empty());
        assert_kept_draft(
            &race.second,
            race.second_id,
            DRAFT_ADDRESS,
            text::DRAFT_SETTINGS_CHANGED,
            "Reapply and use",
        );
        race.second.view.assist.edit(NAME).field.clear();
        assert!(matches!(
            race.second.prepare_editor_save(),
            Err("Enter a service name between 1 and 64 characters.")
        ));
        race.second
            .view
            .assist
            .edit(NAME)
            .field
            .set_text(DRAFT_NAME);
        assert!(save_editor(&mut race.second, &race.credentials, false).is_ok());

        let saved = race.second.store.read_assistant().unwrap();
        assert!(saved.revision() > winner.settings.revision());
        assert_eq!(
            saved.endpoint(race.first_id),
            winner.settings.endpoint(race.first_id)
        );
        let reapplied = saved.active().unwrap();
        assert_eq!(reapplied.id, race.second_id);
        assert_eq!(reapplied.name, DRAFT_NAME);
        assert_eq!(reapplied.address, DRAFT_ADDRESS);
        assert_eq!(reapplied.model, DRAFT_MODEL);
        assert!(!reapplied.has_key);
    }

    #[test]
    fn service_save_conflict_after_removal_saves_draft_as_new() {
        let mut race = ServiceRace::new();
        let mut removed = race.first.model.assist.settings.clone();
        removed.remove_endpoint(race.second_id);
        let winner = commit_saved(&race.first.store, removed, None, &race.credentials)
            .ok()
            .unwrap();

        race.deliver_stale_save(false);

        assert_kept_draft(
            &race.second,
            race.second_id,
            DRAFT_ADDRESS,
            text::DRAFT_SERVICE_REMOVED,
            "Save as new",
        );
        assert_eq!(race.second.store.read_assistant().unwrap(), winner.settings);
        assert!(save_editor(&mut race.second, &race.credentials, false).is_ok());
        let saved = race.second.store.read_assistant().unwrap();
        assert!(saved.endpoint(race.second_id).is_none());
        assert_eq!(
            saved.endpoint(race.first_id),
            winner.settings.endpoint(race.first_id)
        );
        let added = saved.active().unwrap();
        assert_ne!(added.id, race.second_id);
        assert_eq!(added.name, DRAFT_NAME);
        assert_eq!(added.address, DRAFT_ADDRESS);
        assert_eq!(added.model, DRAFT_MODEL);
        assert!(!added.has_key);
    }

    #[test]
    fn service_save_conflict_asks_for_changed_destination_consent_again() {
        let mut race = ServiceRace::new();
        let online = "https://example.com/v1";
        race.first.edit_saved_service(race.second_id, false);
        race.first.view.assist.edit(ADDRESS).field.set_text(online);
        let winner = save_editor(&mut race.first, &race.credentials, true)
            .ok()
            .unwrap();
        assert!(winner.settings.has_consent(race.second_id));
        race.second.view.assist.edit(ADDRESS).field.set_text(online);

        race.deliver_stale_save(true);

        assert_kept_draft(
            &race.second,
            race.second_id,
            online,
            text::DRAFT_SETTINGS_CHANGED,
            "Reapply and use",
        );
        let (next, key) = race.second.prepare_editor_save().unwrap();
        assert!(key.is_none());
        assert!(!next.has_consent(race.second_id));
        assert_eq!(next.consent_endpoint().unwrap().address, online);
        assert_eq!(race.second.store.read_assistant().unwrap(), winner.settings);
        assert!(save_editor(&mut race.second, &race.credentials, true).is_ok());
        let saved = race.second.store.read_assistant().unwrap();
        assert!(saved.has_consent(race.second_id));
        assert_eq!(saved.active().unwrap().address, online);
    }

    #[test]
    fn service_disk_reload_keeps_draft_and_discard_closes_it() {
        let mut race = ServiceRace::new();
        let online = "https://example.com/v1";
        race.second.view.assist.edit(ADDRESS).field.set_text(online);
        let (pending, key) = race.second.prepare_editor_save().unwrap();
        let a = &mut race.second.model.assist;
        a.dialog = Some(Dialog::Consent(Destination::new(
            pending.consent_endpoint().unwrap(),
            None,
        )));
        a.pending_settings = Some((pending, key));

        race.first.edit_saved_service(race.second_id, false);
        race.first
            .view
            .assist
            .edit(NAME)
            .field
            .set_text("Latest name");
        race.first.view.assist.model_combo.set_text("latest-model");
        let winner = save_editor(&mut race.first, &race.credentials, false)
            .ok()
            .unwrap();
        let disk = race.second.store.read_assistant().unwrap();
        race.second.model.assist.accept_disk_settings(&disk);
        assert!(race.second.finish_assist_settings_reload());

        assert_kept_draft(
            &race.second,
            race.second_id,
            online,
            text::DRAFT_SETTINGS_CHANGED,
            "Reapply and use",
        );
        let a = &race.second.model.assist;
        let stored = a.editor.as_ref().unwrap().stored_endpoint(&a.settings);
        assert_eq!(stored, winner.settings.endpoint(race.second_id));
        assert_eq!(stored.unwrap().name, "Latest name");
        race.second.close_service_editor();
        assert!(race.second.model.assist.editor.is_none());
        assert_eq!(race.second.store.read_assistant().unwrap(), winner.settings);
    }

    #[test]
    fn service_conflict_without_a_typed_key_has_no_reentry_notice() {
        let mut race = ServiceRace::new();
        race.second.view.assist.edit(KEY).field.clear();
        assert!(save_editor(&mut race.first, &race.credentials, false).is_ok());

        race.deliver_stale_save(false);

        let editor = race.second.model.assist.editor.as_ref().unwrap();
        assert_eq!(editor.key_notice(), None);
    }

    #[test]
    fn service_conflict_accepts_a_reentered_key() {
        let mut race = ServiceRace::new();
        assert!(save_editor(&mut race.first, &race.credentials, false).is_ok());
        race.deliver_stale_save(false);
        assert_eq!(
            race.second
                .model
                .assist
                .editor
                .as_ref()
                .unwrap()
                .key_notice(),
            Some(text::DRAFT_KEY_REENTER)
        );

        race.second
            .view
            .assist
            .edit(KEY)
            .field
            .set_text("replacement-test-key");
        race.second.assist_edit_changed(KEY);

        assert_eq!(
            race.second
                .model
                .assist
                .editor
                .as_ref()
                .unwrap()
                .key_notice(),
            None
        );
        let saved = save_editor(&mut race.second, &race.credentials, false)
            .ok()
            .unwrap();
        let endpoint = saved.settings.endpoint(race.second_id).unwrap();
        assert!(endpoint.has_key);
        assert_eq!(
            race.credentials.keys.borrow().get(&credential(endpoint)),
            Some(&"test-key")
        );
    }

    #[test]
    fn service_conflict_reapplies_an_unsaved_service_under_a_fresh_id() {
        let mut race = ServiceRace::new();
        let mut first_draft = race.first.model.assist.settings.clone();
        let first_id = first_draft.add_custom("Added by A", "http://localhost:1000/v1", "winner");
        race.first
            .open_editor(first_draft.endpoint(first_id).unwrap().clone(), false);
        let mut second_draft = race.second.model.assist.settings.clone();
        let second_id = second_draft.add_custom("Added by B", "http://localhost:2000/v1", "draft");
        race.second
            .open_editor(second_draft.endpoint(second_id).unwrap().clone(), false);
        assert_eq!(first_id, second_id);
        set_test_draft(&mut race.second);
        let winner = save_editor(&mut race.first, &race.credentials, false)
            .ok()
            .unwrap();

        race.deliver_stale_save(false);

        assert_kept_draft(
            &race.second,
            second_id,
            DRAFT_ADDRESS,
            text::DRAFT_SETTINGS_CHANGED,
            "Reapply and use",
        );
        let saved = save_editor(&mut race.second, &race.credentials, false)
            .ok()
            .unwrap();
        assert_eq!(
            saved.settings.endpoint(first_id),
            winner.settings.endpoint(first_id)
        );
        let added = saved.settings.active().unwrap();
        assert_ne!(added.id, second_id);
        assert_eq!(added.name, DRAFT_NAME);
    }

    fn open_active_anthropic_removal(race: &mut ServiceRace) -> EndpointId {
        let mut setup = race.first.model.assist.settings.clone();
        let id = setup.add_anthropic();
        setup.on_key_stored(id);
        let binding = race.first.store.assistant_binding().unwrap();
        let owner = setup.credential_profile(&binding).unwrap();
        setup.set_credential_id(id, format!("profile-{owner:016x}/slot-previous"));
        let previous_key = credential(setup.endpoint(id).unwrap());
        race.credentials
            .keys
            .borrow_mut()
            .insert(previous_key, "original-key");
        setup.select(id);
        setup.on_consent(true);
        let saved = commit_saved(&race.first.store, setup, None, &race.credentials)
            .ok()
            .unwrap();
        race.first.model.assist.settings = saved.settings.clone();
        race.second.model.assist.settings = saved.settings;
        race.second.edit_saved_service(id, false);
        let a = &mut race.second.model.assist;
        let editor = a.editor.as_mut().unwrap();
        editor.toggle_key_removal(&a.settings);
        assert!(editor.removes_key());
        id
    }

    #[test]
    fn service_conflict_keeps_key_removal_after_an_unrelated_edit() {
        let mut race = ServiceRace::new();
        let id = open_active_anthropic_removal(&mut race);
        let key_name = credential(race.second.model.assist.settings.endpoint(id).unwrap());
        let (normal, _) = race.second.prepare_editor_save().unwrap();
        assert_eq!(normal.mode(), AssistMode::Off);
        let mut renamed = race.first.model.assist.settings.clone();
        renamed.set_name(race.first_id, "Renamed by A");
        assert!(commit_saved(&race.first.store, renamed, None, &race.credentials).is_ok());

        race.deliver_stale_save(false);

        let a = &race.second.model.assist;
        let editor = a.editor.as_ref().unwrap();
        assert!(editor.removes_key());
        assert_eq!(editor.conflict_action(), Some("Save changes"));
        assert_eq!(editor.key_removal_notice(&a.settings), None);
        let saved = save_editor(&mut race.second, &race.credentials, false)
            .ok()
            .unwrap();
        assert_eq!(saved.settings.mode(), normal.mode());
        assert!(!saved.settings.endpoint(id).unwrap().has_key);
        assert!(!race.credentials.keys.borrow().contains_key(&key_name));
        assert_eq!(
            saved.settings.endpoint(race.first_id).unwrap().name,
            "Renamed by A"
        );
    }

    #[test]
    fn service_conflict_reports_a_key_removal_reset_after_rotation() {
        let mut race = ServiceRace::new();
        let id = open_active_anthropic_removal(&mut race);
        let mut rotated = race.first.model.assist.settings.clone();
        rotated.on_key_stored(id);
        let winner = commit_saved(
            &race.first.store,
            rotated,
            Some((id, &"winning-key")),
            &race.credentials,
        )
        .ok()
        .unwrap();

        race.deliver_stale_save(false);

        let a = &mut race.second.model.assist;
        let editor = a.editor.as_mut().unwrap();
        assert!(!editor.removes_key());
        assert_eq!(
            editor.key_removal_notice(&a.settings),
            Some(text::DRAFT_KEY_REMOVAL_RESET)
        );
        assert_eq!(editor.conflict_action(), Some("Reapply and use"));
        let (reapply, _) = race.second.prepare_editor_save().unwrap();
        assert_eq!(reapply.endpoint(id), winner.settings.endpoint(id));
        assert_eq!(reapply.mode(), AssistMode::Online);
        let a = &mut race.second.model.assist;
        let editor = a.editor.as_mut().unwrap();
        editor.toggle_key_removal(&a.settings);
        assert!(editor.removes_key());
        assert_eq!(editor.key_removal_notice(&a.settings), None);
    }

    #[test]
    fn service_conflict_after_a_same_profile_reset_saves_as_new() {
        let mut race = ServiceRace::new();
        let menu_window = &mut race.second;
        let editor = menu_window.model.assist.editor.take();
        menu_window.model.page = Page::Settings;
        menu_window.view.assist.painted_service_history =
            Some(menu_window.model.assist.settings.service_identity());
        let kind = crate::view::MenuKind::AssistService(race.second_id.0);
        menu_window.open_menu(
            kind,
            None,
            crate::view::MenuPlacement::Pointer(10.0, 10.0),
            Id("AssistServiceMenu", race.second_id.0),
        );
        assert!(menu_window.view.menu.is_some());
        menu_window.model.assist.editor = editor;
        let binding = race.first.store.assistant_binding().unwrap();
        let owner = race
            .first
            .model
            .assist
            .settings
            .credential_profile(&binding)
            .unwrap();
        let mut reset = AssistSettings::reset_at(100);
        reset.set_credential_profile(owner, binding);
        reset.add_custom("New first service", DRAFT_ADDRESS, "first");
        let replacement = reset.add_custom("New second service", DRAFT_ADDRESS, "second");
        assert_eq!(replacement, race.second_id);
        race.first.store.save_assistant(&reset).unwrap();

        race.deliver_stale_save(false);
        let editor = race.second.model.assist.editor.take();
        race.second.sync_program_menu();
        assert!(race.second.view.menu.is_none());
        race.second.model.assist.editor = editor;

        assert_kept_draft(
            &race.second,
            replacement,
            DRAFT_ADDRESS,
            text::DRAFT_SERVICE_REMOVED,
            "Save as new",
        );
        let saved = save_editor(&mut race.second, &race.credentials, false)
            .ok()
            .unwrap();
        assert_ne!(saved.settings.active().unwrap().id, replacement);
        assert_eq!(
            saved.settings.endpoint(replacement),
            reset.endpoint(replacement)
        );
    }

    #[test]
    fn use_refuses_a_same_id_service_from_a_reset_since_the_paint() {
        let profile = crate::mcp_bridge::tests::Profile::new();
        let path = profile.outbox().with_file_name("ui-settings.ini");
        let store = crate::prefs::Store::at(path.clone());
        let mut initial = store.load_assistant();
        let id = initial.add_custom("First", "http://localhost:1234/v1", "first");
        commit_saved(&store, initial, None, &MemoryStore::default())
            .ok()
            .expect("seed settings");
        let mut app = editor_window(store, &path);
        app.view.assist.painted_service_history =
            Some(app.model.assist.settings.service_identity());
        assert!(
            app.use_saved_service(id).is_some(),
            "Use must work on the painted service"
        );

        let binding = app.store.assistant_binding().unwrap();
        let owner = app
            .model
            .assist
            .settings
            .credential_profile(&binding)
            .unwrap();
        let mut reset = AssistSettings::reset_at(app.model.assist.settings.revision() + 100);
        reset.set_credential_profile(owner, binding);
        let replacement = reset.add_custom("Replacement", DRAFT_ADDRESS, "replacement");
        assert_eq!(replacement, id);
        app.store.save_assistant(&reset).unwrap();
        let reloaded = app.store.read_assistant().unwrap();
        app.model.assist.service_settings_changed(reloaded.clone());

        assert!(
            app.use_saved_service(id).is_none(),
            "Use acted on the replacement painted under the old history"
        );
        assert_eq!(app.model.assist.settings, reloaded);
        assert_eq!(
            app.model.assist.message.as_deref(),
            Some(text::SETTINGS_CHANGED_ELSEWHERE)
        );

        app.view.assist.painted_service_history =
            Some(app.model.assist.settings.service_identity());
        assert!(
            app.use_saved_service(id)
                .is_some_and(|next| next.active().is_some_and(|e| e.id == replacement)
                    || next.consent_pending()),
            "Use must work once the replacement is painted"
        );
    }

    #[derive(Default)]
    struct MemoryStore {
        settings: RefCell<AssistSettings>,
        keys: RefCell<HashMap<String, &'static str>>,
        fail_key: bool,
        fail_settings: Cell<bool>,
        fail_cleanup: Cell<bool>,
        enumerations: Cell<usize>,
        before_slot: Option<Box<dyn Fn()>>,
    }

    impl ServiceStorage for MemoryStore {
        type Key = &'static str;

        fn fresh_slot(&self) -> Result<String, &'static str> {
            if let Some(before_slot) = &self.before_slot {
                before_slot();
            }
            Ok("00000000000000000000000000000001".into())
        }

        fn write_key(&self, name: &str, key: &Self::Key) -> Result<(), &'static str> {
            if self.fail_key {
                return Err(text::KEY_SAVE_FAILED);
            }
            self.keys.borrow_mut().insert(name.to_owned(), key);
            Ok(())
        }

        fn remove_key(&self, name: &str) -> Result<bool, purge_assist::CredError> {
            if self.fail_cleanup.get() {
                return Err(purge_assist::CredError::Win32 {
                    op: "CredDeleteW",
                    code: 5,
                });
            }
            Ok(self.keys.borrow_mut().remove(name).is_some())
        }

        fn key_names(&self, _profile: u64) -> Result<Vec<String>, purge_assist::CredError> {
            self.enumerations.set(self.enumerations.get() + 1);
            Ok(self.keys.borrow().keys().cloned().collect())
        }
    }

    impl MemoryStore {
        fn save(&self, settings: &AssistSettings) -> Result<(), &'static str> {
            if self.fail_settings.get() {
                return Err(text::SAVE_SETTINGS_FAILED);
            }
            self.settings.replace(settings.clone());
            Ok(())
        }
    }

    fn attempt(
        fail_key: bool,
        fail_settings: bool,
        fail_cleanup: bool,
    ) -> (Result<(), &'static str>, MemoryStore, String, String) {
        let mut current = AssistSettings::new();
        let id = current.add_custom("Current", "http://localhost:1234/v1", "old-model");
        current.on_key_stored(id);
        own_test_slot(&mut current, id);
        current.select(id);
        let old = current.active().unwrap().clone();
        let old_name = credential(&old);
        let mut next = current.clone();
        next.set_model(id, "new-model");
        next.on_key_stored(id);
        let store = MemoryStore {
            settings: RefCell::new(current.clone()),
            keys: RefCell::new(HashMap::from([(old_name.clone(), "old-key")])),
            fail_key,
            fail_settings: Cell::new(fail_settings),
            fail_cleanup: Cell::new(fail_cleanup),
            enumerations: Cell::new(0),
            before_slot: None,
        };
        let result = persist(
            &store,
            1,
            &mut next,
            Some((id, &"draft-key")),
            || Ok(()),
            |next| store.save(next),
        );
        if result.is_ok() {
            reconcile_credentials(&store, &next, 1, || true);
        }
        (result, store, old_name, credential(next.active().unwrap()))
    }

    fn own_test_slot(settings: &mut AssistSettings, id: EndpointId) {
        settings.set_credential_id(id, "profile-0000000000000001/slot-previous".into());
    }

    fn create_fixture_binding(store: &crate::prefs::Store) -> String {
        let _lock = store.assistant_lock(true).unwrap();
        store.assistant_binding().unwrap()
    }

    fn junction(link: &std::path::Path, target: &std::path::Path) {
        use std::os::windows::process::CommandExt;

        assert!(
            std::process::Command::new("cmd")
                .args(["/c", "mklink", "/J"])
                .arg(link)
                .arg(target)
                .creation_flags(0x0800_0000)
                .stdout(std::process::Stdio::null())
                .status()
                .unwrap()
                .success()
        );
    }

    #[test]
    fn retargeting_a_junction_after_the_lock_prevents_key_writes_and_sweeps() {
        let fixture = crate::mcp_bridge::tests::Profile::new();
        let parent = fixture.outbox().parent().unwrap().to_owned();
        let original = parent.join("original");
        let replacement = parent.join("replacement");
        let alias = parent.join("redirect");
        std::fs::create_dir_all(&original).unwrap();
        std::fs::create_dir_all(&replacement).unwrap();
        junction(&alias, &original);
        let store = crate::prefs::Store::at(alias.join("ui-settings.ini"));
        let mut draft = store.load_assistant();
        let id = draft.add_custom("New", "http://localhost:1234/v1", "model");
        draft.on_key_stored(id);
        let replace_alias = alias.clone();
        let replace_target = replacement.clone();
        let credentials = MemoryStore {
            before_slot: Some(Box::new(move || {
                std::fs::remove_dir(&replace_alias).unwrap();
                junction(&replace_alias, &replace_target);
            })),
            ..MemoryStore::default()
        };
        assert!(matches!(
            commit_saved(&store, draft, Some((id, &"key")), &credentials),
            Err(ServiceSaveError::FailedAfterPublish(
                text::SETTINGS_DIRECTORY_REPLACED,
                _
            ))
        ));
        assert!(credentials.keys.borrow().is_empty());
        assert_eq!(credentials.enumerations.get(), 0);
        assert!(original.join("assistant-settings.json").exists());
        assert!(!replacement.join("assistant-settings.json").exists());
        assert!(!replacement.join("assistant-settings.lock").exists());
        std::fs::remove_dir(alias).unwrap();
    }

    #[test]
    fn retargeting_after_first_editor_open_cannot_redirect_history_save_or_bridge_cleanup() {
        use std::time::{Duration, Instant};

        let fixture = crate::mcp_bridge::tests::Profile::new();
        let parent = fixture.outbox().parent().unwrap().to_owned();
        let a = parent.join("a");
        let b = parent.join("b");
        let alias = parent.join("redirect");
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(b.join("assistant")).unwrap();
        junction(&alias, &a);

        let store = crate::prefs::Store::at(alias.join("ui-settings.ini"));
        let mut draft = store.read_assistant().unwrap();
        let id = draft.add_custom("Draft", "http://localhost:1234/v1", "model");
        draft.on_key_stored(id);
        let root = store.assistant_directory().unwrap();
        let outbox = purge_assist::Outbox::with_files("outbox.jsonl", 640, root.clone());
        for n in 0..9 {
            outbox
                .begin_outside("bridge.test", format!("{n} request"))
                .unwrap();
        }
        assert!(
            outbox.entries().unwrap().len() < 9,
            "the pinned outbox trimmed its history"
        );
        let host =
            crate::mcp_bridge::Host::start(root.clone(), std::sync::Arc::new(|| {})).unwrap();
        let a_descriptor = a.join("assistant").join(purge_rpc::assist::BRIDGE_FILE);
        let b_descriptor = b.join("assistant").join(purge_rpc::assist::BRIDGE_FILE);
        let b_history = b.join("assistant/outbox.jsonl");
        let b_tmp = b.join("assistant/outbox.jsonl.tmp");
        for file in [&b_descriptor, &b_history, &b_tmp] {
            std::fs::write(file, b"belongs to B").unwrap();
        }
        assert!(a_descriptor.exists());
        std::fs::remove_dir(&alias).unwrap();
        junction(&alias, &b);

        let credentials = MemoryStore::default();
        assert!(matches!(
            commit_saved(&store.clone(), draft, Some((id, &"test key")), &credentials),
            Err(ServiceSaveError::Failed(text::SETTINGS_DIRECTORY_REPLACED))
        ));
        assert!(credentials.keys.borrow().is_empty());
        assert_eq!(credentials.enumerations.get(), 0);
        assert!(!b.join("assistant-settings.json").exists());
        assert!(!b.join("assistant-settings.lock").exists());
        assert!(
            outbox
                .begin_outside("bridge.test", "after retarget".into())
                .is_err()
        );
        assert!(outbox.entries().is_err());
        assert_eq!(
            history_failure(outbox.clear().unwrap_err(), "fallback"),
            text::SETTINGS_DIRECTORY_REPLACED
        );
        assert!(crate::mcp_bridge::Host::start(root, std::sync::Arc::new(|| {})).is_err());

        drop(host);
        let deadline = Instant::now() + Duration::from_secs(5);
        while a_descriptor.exists() {
            assert!(
                Instant::now() < deadline,
                "the original descriptor was not removed"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        for file in [b_descriptor, b_history, b_tmp] {
            assert_eq!(std::fs::read(file).unwrap(), b"belongs to B");
        }
        assert!(!b.join("assistant/bridge.lock").exists());
        assert!(a.join("assistant/outbox.jsonl").exists());
        std::fs::remove_dir(&alias).unwrap();
        junction(&alias, &a);
        let mut assistant = crate::link::assist::AssistantUi::new(false);
        assistant.note_settings_failure(&store.read_assistant().unwrap_err());
        assert_eq!(
            assistant.settings_unavailable,
            Some(text::SETTINGS_DIRECTORY_REPLACED)
        );
        assert!(assistant.reset_target.is_none());
        assert!(
            crate::prefs::Store::at(alias.join("ui-settings.ini"))
                .read_assistant()
                .is_ok()
        );
        std::fs::remove_dir(alias).unwrap();
    }

    #[test]
    fn reset_requires_the_same_directory_and_the_same_unreadable_bytes() {
        let fixture = crate::mcp_bridge::tests::Profile::new();
        let parent = fixture.outbox().parent().unwrap().to_owned();
        let a = parent.join("a");
        let b = parent.join("b");
        let alias = parent.join("redirect");
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        let a_settings = a.join("assistant-settings.json");
        let b_settings = b.join("assistant-settings.json");
        std::fs::write(&a_settings, b"broken A").unwrap();
        std::fs::write(&b_settings, b"new broken A").unwrap();
        junction(&alias, &a);
        let store = crate::prefs::Store::at(alias.join("ui-settings.ini"));
        let root = store.assistant_directory().unwrap();
        let target = root.reset_target().unwrap().unwrap();
        let mut assistant = crate::link::assist::AssistantUi::new(false);
        assistant.note_settings_failure(&store.read_assistant().unwrap_err());
        std::fs::write(&a_settings, b"new broken A").unwrap();
        assert!(assistant.open_reset_dialog());
        assert!(
            matches!(assistant.dialog, Some(Dialog::ResetSettings(ref captured, _)) if *captured == target)
        );
        let credentials = MemoryStore::default();
        assert!(matches!(
            reset_saved(&store, 0, &target, &credentials),
            Err(ServiceSaveError::Unreadable(updated, text::RESET_SETTINGS_CHANGED))
                if updated != target
        ));
        let target = root.reset_target().unwrap().unwrap();
        std::fs::remove_dir(&alias).unwrap();
        junction(&alias, &b);
        assert!(matches!(
            reset_saved(&store, 0, &target, &credentials),
            Err(ServiceSaveError::Failed(text::SETTINGS_DIRECTORY_REPLACED))
        ));
        for dir in [&a, &b] {
            assert!(!std::fs::read_dir(dir).unwrap().any(|file| {
                file.unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with("assistant-settings.invalid-")
            }));
            assert_eq!(
                std::fs::read(dir.join("assistant-settings.json")).unwrap(),
                b"new broken A"
            );
        }
        assert_eq!(credentials.enumerations.get(), 0);
        std::fs::remove_dir(alias).unwrap();
    }

    #[test]
    fn a_temporarily_missing_alias_preserves_the_existing_directory_pin() {
        let fixture = crate::mcp_bridge::tests::Profile::new();
        let parent = fixture.outbox().parent().unwrap().to_owned();
        let original = parent.join("original");
        let alias = parent.join("redirect");
        std::fs::create_dir_all(&original).unwrap();
        junction(&alias, &original);
        let store = crate::prefs::Store::at(alias.join("ui-settings.ini"));
        let snapshot = store.read_assistant().unwrap();
        let pinned = store.assistant_directory().unwrap();
        std::fs::remove_dir(&alias).unwrap();
        assert_eq!(
            folder_failure(&store.read_assistant().unwrap_err(), "other"),
            text::SETTINGS_DIRECTORY_UNAVAILABLE
        );
        junction(&alias, &original);
        assert!(std::sync::Arc::ptr_eq(
            &pinned,
            &store.assistant_directory().unwrap()
        ));
        assert!(snapshot.same_revision(&store.read_assistant().unwrap()));
        std::fs::remove_dir(alias).unwrap();
    }

    #[test]
    fn startup_clears_only_stale_settings_temps_under_the_lock() {
        let fixture = crate::mcp_bridge::tests::Profile::new();
        let store = fixture.store();
        let parent = fixture
            .outbox()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_owned();
        let root = store.assistant_directory().unwrap();
        let stale = parent.join("assistant-settings-0123456789abcdef.tmp");
        let unrelated = [
            "other.tmp",
            "assistant-settings-abcdef.tmp",
            "assistant-settings-0123456789abcdeg.tmp",
            "assistant-settings-1123456789ABcdef.tmp",
        ]
        .map(|name| parent.join(name));
        std::fs::write(&stale, b"partial").unwrap();
        for path in &unrelated {
            std::fs::write(path, b"keep").unwrap();
        }
        startup_reconcile(&store, &MemoryStore::default());
        assert!(root.check_current().is_ok());
        assert!(!stale.exists());
        assert!(unrelated.iter().all(|path| path.exists()));
    }

    #[test]
    fn a_restored_legacy_snapshot_blocks_a_stale_editor_at_the_same_revision() {
        let fixture = crate::mcp_bridge::tests::Profile::new();
        let path = fixture.outbox().with_file_name("assistant-settings.json");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let store = crate::prefs::Store::at(path.clone());
        std::fs::write(&path, br#"{"mode":"Off"}"#).unwrap();
        let mut editor = store.read_assistant().unwrap();
        let id = editor.add_custom("Draft", "http://localhost:1234/v1", "model");
        editor.on_key_stored(id);
        let restored = br#"{"mode":"Local"}"#;
        std::fs::write(&path, restored).unwrap();
        let credentials = MemoryStore::default();
        assert!(
            matches!(commit_saved(&store, editor, Some((id, &"stale key")), &credentials),
            Err(ServiceSaveError::Stale(latest)) if latest.revision() == 0 && latest.mode() == AssistMode::Local)
        );
        assert!(credentials.keys.borrow().is_empty());
        assert_eq!(std::fs::read(path).unwrap(), restored);
    }

    #[test]
    fn a_directory_error_uses_access_guidance_instead_of_enabling_reset() {
        let fixture = crate::mcp_bridge::tests::Profile::new();
        let root = fixture.outbox().with_file_name("file-instead-of-directory");
        std::fs::create_dir_all(root.parent().unwrap()).unwrap();
        std::fs::write(&root, b"fixture").unwrap();
        let store = crate::prefs::Store::at(root.join("ui-settings.ini"));
        let error = store.read_assistant().unwrap_err();
        let mut assistant = crate::link::assist::AssistantUi::new(false);
        assistant.note_settings_failure(&error);
        assert_eq!(
            assistant.settings_unavailable,
            Some(text::SETTINGS_DIRECTORY_UNAVAILABLE)
        );
        assert!(!assistant.settings_unreadable);
        assert_eq!(
            assistant.message.as_deref(),
            Some(text::SETTINGS_DIRECTORY_UNAVAILABLE)
        );
        std::fs::remove_file(&root).unwrap();
        assert!(
            store.clone().read_assistant().is_ok(),
            "the first successful open can pin the folder"
        );
    }

    #[test]
    fn a_key_write_failure_keeps_the_working_service() {
        let (result, store, name, _) = attempt(true, false, false);
        assert_eq!(result, Err(text::KEY_SAVE_FAILED));
        assert_eq!(store.keys.borrow()[&name], "old-key");
    }

    #[test]
    fn interruption_after_the_key_write_keeps_the_old_approval_and_reclaims_the_orphan() {
        let (result, store, name, orphan) = attempt(false, true, false);
        assert_eq!(result, Err(text::SAVE_SETTINGS_FAILED));
        assert_ne!(name, orphan);
        let current = store.settings.borrow().clone();
        assert_eq!(
            credential(current.ready().unwrap().endpoint.as_ref().unwrap()),
            name
        );
        assert_eq!(store.keys.borrow()[&name], "old-key");
        assert_eq!(store.keys.borrow()[&orphan], "draft-key");
        store.fail_settings.set(false);
        persist(
            &store,
            1,
            &mut current.clone(),
            None,
            || Ok(()),
            |next| store.save(next),
        )
        .unwrap();
        reconcile_credentials(&store, &current, 1, || true);
        assert_eq!(store.keys.borrow()[&name], "old-key");
        assert!(!store.keys.borrow().contains_key(&orphan));
    }

    #[test]
    fn a_failed_retirement_cannot_change_the_new_key_and_is_retried() {
        let (result, store, name, fresh) = attempt(false, false, true);
        assert!(result.is_ok());
        assert_eq!(store.keys.borrow()[&fresh], "draft-key");
        assert!(store.keys.borrow().contains_key(&name));
        let current = store.settings.borrow().clone();
        store.fail_cleanup.set(false);
        reconcile_credentials(&store, &current, 1, || true);
        assert_eq!(store.keys.borrow()[&fresh], "draft-key");
        assert!(!store.keys.borrow().contains_key(&name));
    }

    #[test]
    fn another_windows_request_times_out_the_save() {
        let profile = crate::mcp_bridge::tests::Profile::new();
        let path = profile.outbox().with_file_name("ui-settings.ini");
        let reader = crate::prefs::Store::at(path.clone());
        let writer = crate::prefs::Store::at(path);
        drop(writer.assistant_lock(true).unwrap());
        let _in_flight = reader.assistant_lock(false).unwrap();
        assert!(matches!(
            commit_saved(
                &writer,
                AssistSettings::new(),
                None,
                &MemoryStore::default()
            ),
            Err(ServiceSaveError::Failed(text::SAVE_LOCK_BUSY))
        ));
        assert_eq!(writer.load_assistant().revision(), 0);
    }

    #[test]
    fn reset_backs_up_unknown_settings_before_publishing_defaults() {
        let profile = crate::mcp_bridge::tests::Profile::new();
        let path = profile.outbox().with_file_name("ui-settings.ini");
        let store = crate::prefs::Store::at(path.clone());
        let binding = create_fixture_binding(&store);
        let bad = format!(
            r#"{{"unknown_field":true,"credential_profile":1,"credential_binding":"{binding}"}}"#
        );
        let mut current = AssistSettings::new();
        current.set_credential_profile(1, binding.clone());
        let id = current.add_custom("Existing", "http://localhost:1234/v1", "model");
        current.on_key_stored(id);
        own_test_slot(&mut current, id);
        let name = credential(current.endpoint(id).unwrap());
        store.save_assistant(&current).unwrap();
        let credentials = MemoryStore::default();
        credentials
            .keys
            .borrow_mut()
            .insert(name.clone(), "fixture");
        std::fs::write(path.with_file_name("assistant-settings.json"), &bad).unwrap();
        assert!(matches!(
            commit_saved(&store, AssistSettings::new(), None, &credentials),
            Err(ServiceSaveError::Unreadable(_, text::SETTINGS_UNREADABLE))
        ));
        let target = store
            .assistant_directory()
            .unwrap()
            .reset_target()
            .unwrap()
            .unwrap();
        let Ok(fresh) = reset_saved(&store, 10, &target, &credentials) else {
            panic!("the bad settings should be recoverable");
        };
        assert_eq!(fresh.settings.mode(), AssistMode::Off);
        assert!(fresh.settings.revision() > 10);
        assert_eq!(fresh.settings.credential_profile(&binding), Some(1));
        assert!(!fresh.cleanup_pending);
        let backup = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|file| file.unwrap().path())
            .find(|file| {
                file.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("assistant-settings.invalid-")
            })
            .unwrap();
        assert_eq!(std::fs::read_to_string(backup).unwrap(), bad);
        assert!(!credentials.keys.borrow().contains_key(&name));
    }

    #[test]
    fn startup_keeps_published_slots_and_removes_only_unused_assistant_slots() {
        let profile = crate::mcp_bridge::tests::Profile::new();
        let path = profile.outbox().with_file_name("ui-settings.ini");
        let store = crate::prefs::Store::at(path.clone());
        let mut current = AssistSettings::new();
        current.set_credential_profile(1, create_fixture_binding(&store));
        let id = current.add_custom("Existing", "http://localhost:1234/v1", "model");
        current.on_key_stored(id);
        own_test_slot(&mut current, id);
        let live = credential(current.endpoint(id).unwrap()).to_ascii_lowercase();
        store.save_assistant(&current).unwrap();
        let orphan = format!("{}slot-abandoned", purge_assist::key_namespace(1));
        let legacy = purge_assist::key_name("legacy-key");
        let credentials = MemoryStore {
            keys: RefCell::new(HashMap::from([
                (live.clone(), "current"),
                (orphan, "abandoned"),
                (legacy.clone(), "legacy"),
                ("Other/application".into(), "unrelated"),
            ])),
            ..MemoryStore::default()
        };
        let journal = path.with_file_name("assistant-credential-retirements.json");
        std::fs::write(&journal, b"corrupt journal").unwrap();
        startup_reconcile(&store, &credentials);
        assert_eq!(
            *credentials.keys.borrow(),
            HashMap::from([
                (live, "current"),
                (legacy, "legacy"),
                ("Other/application".into(), "unrelated")
            ])
        );
        assert!(!journal.exists());
    }

    #[test]
    fn a_new_key_belongs_to_the_edited_endpoint_even_when_another_is_active() {
        let mut next = AssistSettings::new();
        let active = next.add_custom("Active", "http://localhost:1234/v1", "one");
        let edited = next.add_custom("Edited", "http://localhost:1235/v1", "two");
        next.select(active);
        next.on_key_stored(edited);
        let credentials = MemoryStore::default();
        persist(
            &credentials,
            1,
            &mut next,
            Some((edited, &"fixture")),
            || Ok(()),
            |next| credentials.save(next),
        )
        .unwrap();
        assert_eq!(next.active().unwrap().id, active);
        assert!(next.endpoint(active).unwrap().credential_id.is_none());
        assert_eq!(
            credentials.keys.borrow()[&credential(next.endpoint(edited).unwrap())],
            "fixture"
        );
    }

    #[test]
    fn different_settings_roots_keep_distinct_stable_namespaces() {
        let first = crate::mcp_bridge::tests::Profile::new();
        let second = crate::mcp_bridge::tests::Profile::new();
        let first = crate::prefs::Store::at(first.outbox().with_file_name("ui-settings.ini"));
        let second = crate::prefs::Store::at(second.outbox().with_file_name("ui-settings.ini"));
        let credentials = MemoryStore::default();
        let Ok(a) = commit_saved(&first, first.load_assistant(), None, &credentials) else {
            panic!("first settings save failed");
        };
        let Ok(b) = commit_saved(&second, second.load_assistant(), None, &credentials) else {
            panic!("second settings save failed");
        };
        let a_binding = first.assistant_binding().unwrap();
        let b_binding = second.assistant_binding().unwrap();
        let a_id = a.settings.credential_profile(&a_binding).unwrap();
        let b_id = b.settings.credential_profile(&b_binding).unwrap();
        assert_ne!(a_id, b_id);
        let a_slot = format!("{}slot-old", purge_assist::key_namespace(a_id));
        let b_slot = format!("{}slot-old", purge_assist::key_namespace(b_id));
        *credentials.keys.borrow_mut() = HashMap::from([(a_slot, "a"), (b_slot.clone(), "b")]);
        let Ok(saved) = commit_saved(&first, a.settings, None, &credentials) else {
            panic!("subsequent settings save failed");
        };
        assert_eq!(saved.settings.credential_profile(&a_binding), Some(a_id));
        assert_eq!(*credentials.keys.borrow(), HashMap::from([(b_slot, "b")]));
    }

    #[test]
    fn a_copied_profile_cannot_use_or_sweep_the_original_slots() {
        let original_root = crate::mcp_bridge::tests::Profile::new();
        let copy_root = crate::mcp_bridge::tests::Profile::new();
        let original_path = original_root
            .outbox()
            .with_file_name("assistant-settings.json");
        let copy_path = copy_root.outbox().with_file_name("assistant-settings.json");
        let original = crate::prefs::Store::at(original_path.clone());
        let copy = crate::prefs::Store::at(copy_path.clone());
        let credentials = MemoryStore::default();
        let mut draft = original.load_assistant();
        let id = draft.add_custom("Original", "http://localhost:1234/v1", "model");
        let legacy = draft.add_custom("Legacy", "http://localhost:1235/v1", "model");
        draft.select(id);
        draft.on_key_stored(id);
        draft.on_key_stored(legacy);
        let Ok(original_saved) =
            commit_saved(&original, draft, Some((id, &"original")), &credentials)
        else {
            panic!("could not save original profile");
        };
        let original_binding = original.assistant_binding().unwrap();
        let copy_binding = create_fixture_binding(&copy);
        let original_id = original_saved
            .settings
            .credential_profile(&original_binding)
            .unwrap();
        let original_slot = credential(original_saved.settings.endpoint(id).unwrap());
        let original_orphan = format!("{}slot-orphan", purge_assist::key_namespace(original_id));
        credentials
            .keys
            .borrow_mut()
            .insert(original_orphan.clone(), "original orphan");
        std::fs::copy(original_path, copy_path).unwrap();
        let enumerations = credentials.enumerations.get();
        startup_reconcile(&copy, &credentials);
        assert_eq!(credentials.enumerations.get(), enumerations);
        assert!(credentials.keys.borrow().contains_key(&original_orphan));

        let loaded = copy.read_assistant().unwrap();
        assert_eq!(loaded.credential_profile(&copy_binding), None);
        let endpoint = loaded.endpoint(id).unwrap();
        assert!(!endpoint.has_key);
        assert!(
            endpoint.credential_id.is_some(),
            "the editor can explain re-entry"
        );
        assert!(loaded.endpoint(legacy).unwrap().has_key);
        let Ok(saved) = commit_saved(&copy, loaded, None, &credentials) else {
            panic!("could not publish the copied profile's own identity");
        };
        let copy_id = saved.settings.credential_profile(&copy_binding).unwrap();
        assert_ne!(copy_id, original_id);
        let mut draft = copy.read_assistant().unwrap();
        assert!(!draft.endpoint(id).unwrap().has_key);
        draft.on_key_stored(id);
        let Ok(saved) = commit_saved(&copy, draft, Some((id, &"copy")), &credentials) else {
            panic!("could not save a key after re-entry");
        };
        let copy_slot = credential(saved.settings.endpoint(id).unwrap());
        let copy_orphan = format!("{}slot-orphan", purge_assist::key_namespace(copy_id));
        credentials
            .keys
            .borrow_mut()
            .insert(copy_orphan.clone(), "copy orphan");
        assert_eq!(credentials.keys.borrow()[&original_slot], "original");
        assert!(credentials.keys.borrow().contains_key(&original_orphan));
        startup_reconcile(&original, &credentials);
        assert!(!credentials.keys.borrow().contains_key(&original_orphan));
        assert_eq!(credentials.keys.borrow()[&copy_slot], "copy");
        assert!(credentials.keys.borrow().contains_key(&copy_orphan));
        assert!(
            original
                .read_assistant()
                .unwrap()
                .endpoint(id)
                .unwrap()
                .has_key
        );
        assert!(copy.read_assistant().unwrap().endpoint(id).unwrap().has_key);
    }

    #[test]
    fn moving_and_saving_a_profile_does_not_restore_its_old_key_on_moving_back() {
        let fixture = crate::mcp_bridge::tests::Profile::new();
        let parent = fixture.outbox().parent().unwrap().to_owned();
        let original = parent.join("original");
        let moved = parent.join("moved");
        let store = crate::prefs::Store::at(original.join("ui-settings.ini"));
        let moved_store = crate::prefs::Store::at(moved.join("ui-settings.ini"));
        let credentials = MemoryStore::default();
        let mut draft = store.load_assistant();
        let id = draft.add_custom("Original", "http://localhost:1234/v1", "model");
        draft.on_key_stored(id);
        let Ok(saved) = commit_saved(&store, draft, Some((id, &"original")), &credentials) else {
            panic!("could not save the original directory profile");
        };
        let slot = credential(saved.settings.endpoint(id).unwrap());
        drop(store);
        std::fs::rename(&original, &moved).unwrap();
        let moved_snapshot = moved_store.read_assistant().unwrap();
        assert!(!moved_snapshot.endpoint(id).unwrap().has_key);
        assert!(commit_saved(&moved_store, moved_snapshot, None, &credentials).is_ok());
        drop(moved_store);
        std::fs::rename(&moved, &original).unwrap();
        let store = crate::prefs::Store::at(original.join("ui-settings.ini"));
        startup_reconcile(&store, &credentials);
        assert!(
            !store
                .read_assistant()
                .unwrap()
                .endpoint(id)
                .unwrap()
                .has_key
        );
        assert_eq!(credentials.keys.borrow()[&slot], "original");
    }

    #[test]
    fn an_editor_with_the_same_revision_but_a_different_profile_cannot_write_a_key() {
        let root = crate::mcp_bridge::tests::Profile::new();
        let store = crate::prefs::Store::at(root.outbox().with_file_name("ui-settings.ini"));
        let binding = create_fixture_binding(&store);
        let credentials = MemoryStore::default();
        let mut disk = AssistSettings::new();
        disk.set_credential_profile(1, binding.clone());
        let id = disk.add_custom("Saved", "http://localhost:1234/v1", "model");
        store.save_assistant(&disk).unwrap();
        let disk = store.read_assistant().unwrap();
        for (profile, binding) in [(2, binding.clone()), (1, "other root".into())] {
            let mut editor = disk.clone();
            editor.set_credential_profile(profile, binding);
            editor.on_key_stored(id);
            assert!(matches!(
                commit_saved(&store, editor, Some((id, &"stale key")), &credentials),
                Err(ServiceSaveError::Stale(latest)) if latest.same_revision(&disk)
            ));
        }
        assert!(credentials.keys.borrow().is_empty());
        assert_eq!(store.read_assistant().unwrap(), disk);

        let path = root.outbox().with_file_name("ui-settings.ini");
        let mut window = editor_window(store.clone(), &path);
        window.edit_saved_service(id, false);
        set_test_draft(&mut window);
        let mut restored = disk.clone();
        restored.set_credential_profile(2, binding);
        restored.set_name(id, "Same ID from another profile");
        restored.on_key_stored(id);
        restored.set_credential_id(id, "profile-0000000000000002/slot-restored".into());
        let restored_key_name = credential(restored.endpoint(id).unwrap());
        credentials
            .keys
            .borrow_mut()
            .insert(restored_key_name.clone(), "other-profile-key");
        store.save_assistant(&restored).unwrap();

        let Err(ServiceSaveError::Stale(latest)) = save_editor(&mut window, &credentials, false)
        else {
            panic!("the old profile's save must conflict");
        };
        window.model.assist.service_settings_changed(*latest);
        assert!(window.finish_assist_settings_reload());
        assert_kept_draft(
            &window,
            id,
            DRAFT_ADDRESS,
            text::DRAFT_SERVICE_REMOVED,
            "Save as new",
        );
        let saved = save_editor(&mut window, &credentials, false).ok().unwrap();
        assert_ne!(saved.settings.active().unwrap().id, id);
        assert_eq!(saved.settings.endpoint(id), restored.endpoint(id));
        assert_eq!(
            credentials.keys.borrow()[&restored_key_name],
            "other-profile-key"
        );
    }

    #[test]
    fn the_owner_publication_advances_revision_before_the_first_key_write() {
        let root = crate::mcp_bridge::tests::Profile::new();
        let store = crate::prefs::Store::at(root.outbox().with_file_name("ui-settings.ini"));
        let mut draft = store.load_assistant();
        let id = draft.add_custom("Draft", "http://localhost:1234/v1", "model");
        draft.on_key_stored(id);
        let credentials = MemoryStore {
            fail_key: true,
            ..MemoryStore::default()
        };
        let Err(ServiceSaveError::FailedAfterPublish(text::KEY_SAVE_FAILED, current)) =
            commit_saved(&store, draft, Some((id, &"fixture")), &credentials)
        else {
            panic!("expected the failure to include the published snapshot")
        };
        assert!(current.same_revision(&store.read_assistant().unwrap()));
        assert_eq!(current.revision(), 1);
        assert!(
            current
                .credential_profile(&store.assistant_binding().unwrap())
                .is_some()
        );
        assert!(current.endpoints().is_empty());
        assert!(commit_saved(&store, *current, None, &credentials).is_ok());
    }

    #[test]
    fn forgetting_a_legacy_key_keeps_its_read_only_stored_credential() {
        let root = crate::mcp_bridge::tests::Profile::new();
        let store = crate::prefs::Store::at(root.outbox().with_file_name("ui-settings.ini"));
        let mut draft = AssistSettings::new();
        let id = draft.add_custom("Legacy", "http://localhost:1234/v1", "model");
        draft.on_key_stored(id);
        store.save_assistant(&draft).unwrap();
        let mut saved = store.read_assistant().unwrap();
        let endpoint = saved.endpoint(id).unwrap();
        assert!(endpoint.has_key);
        let legacy_slot = credential(endpoint);
        let credentials = MemoryStore {
            keys: RefCell::new(HashMap::from([(legacy_slot.clone(), "fixture")])),
            ..MemoryStore::default()
        };
        saved.remove_key(id);
        let Ok(forgotten) = commit_saved(&store, saved, None, &credentials) else {
            panic!("could not forget the key");
        };
        assert!(!forgotten.settings.endpoint(id).unwrap().has_key);
        assert_eq!(credentials.keys.borrow()[&legacy_slot], "fixture");
    }

    #[test]
    fn starting_without_published_settings_never_enumerates_credentials() {
        let profile = crate::mcp_bridge::tests::Profile::new();
        let store = crate::prefs::Store::at(profile.outbox().with_file_name("ui-settings.ini"));
        let slot = format!("{}slot-live", purge_assist::key_namespace(1));
        let credentials = MemoryStore {
            keys: RefCell::new(HashMap::from([(slot.clone(), "fixture")])),
            ..MemoryStore::default()
        };
        startup_reconcile(&store, &credentials);
        assert_eq!(credentials.enumerations.get(), 0);
        assert_eq!(credentials.keys.borrow()[&slot], "fixture");
    }

    #[test]
    fn explicit_removal_publishes_the_settings_and_reports_pending_cleanup() {
        let profile = crate::mcp_bridge::tests::Profile::new();
        let store = crate::prefs::Store::at(profile.outbox().with_file_name("ui-settings.ini"));
        let mut next = AssistSettings::new();
        next.set_credential_profile(1, create_fixture_binding(&store));
        let id = next.add_custom("Existing", "http://localhost:1234/v1", "model");
        next.on_key_stored(id);
        own_test_slot(&mut next, id);
        store.save_assistant(&next).unwrap();
        let mut next = store.read_assistant().unwrap();
        let name = credential(next.endpoint(id).unwrap());
        let credentials = MemoryStore {
            keys: RefCell::new(HashMap::from([(name.clone(), "fixture")])),
            fail_cleanup: Cell::new(true),
            ..MemoryStore::default()
        };
        next.remove_key(id);
        let Ok(saved) = commit_saved(&store, next, None, &credentials) else {
            panic!("the settings should be committed");
        };
        assert!(saved.cleanup_pending);
        assert!(
            !store
                .read_assistant()
                .unwrap()
                .endpoint(id)
                .unwrap()
                .has_key
        );
        assert_eq!(credentials.keys.borrow()[&name], "fixture");
        credentials.fail_cleanup.set(false);
        startup_reconcile(&store, &credentials);
        assert!(!credentials.keys.borrow().contains_key(&name));
    }
}
