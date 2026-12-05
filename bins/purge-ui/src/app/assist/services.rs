//! Service setup, from an in-memory draft to a consented, persisted configuration.

use mdshared_ui::host::Cx;
use purge_assist::Secret;
use purge_ui_model::assist::{
    AssistMode, AssistSettings, Endpoint, EndpointId, ProviderKind, Reach, text,
};
use std::sync::mpsc::{Receiver, TryRecvError, channel};

use super::PurgeApp;
use crate::link::assist::{
    Catalogue, CatalogueRequest, Destination, Dialog, ServiceEditor, ServiceSave, ServiceSaveError,
    credential, test_ready,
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

    fn open_editor(&mut self, settings: AssistSettings, id: EndpointId) {
        self.model.assist.editor_generation += 1;
        self.view.assist.service_browse = None;
        let editor = ServiceEditor {
            destination: settings
                .endpoint(id)
                .expect("new editor endpoint")
                .consent_key(),
            settings,
            id,
            remove_key: false,
        };
        let e = editor.endpoint();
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

    pub(super) fn remove_service(&mut self, cx: &mut Cx<'_, ()>, endpoint: &Endpoint) {
        let mut next = self.model.assist.settings.clone();
        if next.endpoint(endpoint.id) != Some(endpoint) {
            return;
        }
        next.remove_endpoint(endpoint.id);
        self.persist_services(cx, next, Some(endpoint.clone()), None, None);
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
        let model = self.view.assist.text(MODEL).trim();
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

    fn apply_or_ask(&mut self, cx: &mut Cx<'_, ()>, next: AssistSettings, key: Option<Secret>) {
        if next.consent_pending() {
            self.model.assist.dialog = Some(next.consent_endpoint().map_or_else(
                || Dialog::OutsideConsent(Default::default()),
                |endpoint| Dialog::Consent(Destination::new(endpoint, None)),
            ));
            self.model.assist.pending_settings = Some((next, key));
        } else {
            self.commit_services(cx, next, key);
        }
    }

    pub(super) fn finish_service_consent(&mut self, cx: &mut Cx<'_, ()>, allow: bool) {
        if let Some((mut next, key)) = self.model.assist.pending_settings.take()
            && allow
        {
            next.on_consent(true);
            self.commit_services(cx, next, key);
        }
    }

    fn commit_services(&mut self, cx: &mut Cx<'_, ()>, next: AssistSettings, key: Option<Secret>) {
        let edit = self.model.assist.editor.as_ref().map(|editor| editor.id);
        let old = edit
            .and_then(|id| self.model.assist.settings.endpoint(id))
            .cloned();
        let updated = edit.and_then(|id| next.endpoint(id)).cloned();
        self.persist_services(cx, next, old, updated, key);
    }

    fn persist_services(
        &mut self,
        cx: &mut Cx<'_, ()>,
        next: AssistSettings,
        old: Option<Endpoint>,
        updated: Option<Endpoint>,
        key: Option<Secret>,
    ) {
        let a = &mut self.model.assist;
        if a.saving {
            self.toast(cx, text::SAVING_SETTINGS);
            return;
        }
        let generation = a.editor_generation;
        let close_editor = a.editor.is_some();
        let sample = a.sample;
        let store = self.store.clone();
        match job(cx, "purge-service-save", move || {
            if sample {
                Ok(next)
            } else {
                commit_saved(&store, next, old.as_ref(), updated.as_ref(), key.as_ref())
            }
        }) {
            Ok(result) => {
                a.saving = true;
                a.message = Some(text::SAVING_SETTINGS.into());
                a.service_save = Some(ServiceSave {
                    generation,
                    close_editor,
                    result,
                });
            }
            Err(_) => a.message = Some(text::SAVE_SETTINGS_FAILED.into()),
        }
    }

    pub(in crate::app) fn leave_assist_settings(&mut self) {
        self.view.assist.edit(KEY).field.clear();
        self.view.assist.service_browse = None;
        self.model.assist.editor_generation += 1;
        self.invalidate_catalogue();
    }

    pub(super) fn show_assist_history(&mut self, cx: &mut Cx<'_, ()>, clear: bool) {
        let a = &mut self.model.assist;
        a.entry = None;
        a.entries.clear();
        a.history_message = None;
        a.dialog = Some(Dialog::Outbox);
        self.view.assist.reset_modal();
        let outbox = a.outbox.clone();
        match job(cx, "purge-request-history", move || {
            let outbox = outbox.ok_or(text::OUTBOX_READ_FAILED)?;
            if clear {
                outbox.clear().map_err(|_| text::OUTBOX_CLEAR_FAILED)?;
            }
            outbox.entries().map_err(|_| text::OUTBOX_READ_FAILED)
        }) {
            Ok(result) => {
                a.history_loading = true;
                a.history_job = Some(result);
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
            a.service_save = None;
            a.saving = false;
            let close_window = std::mem::take(&mut self.close_after_assist_save);
            match result {
                Ok(settings) => {
                    a.settings = settings;
                    a.message = None;
                    if close {
                        self.close_service_editor();
                        self.focus.focus(id("AssistServiceBox"));
                    } else if !current {
                        // A draft left open on navigation cannot overwrite the completed save.
                        self.model.assist.editor = None;
                    }
                    if close_window {
                        self.close(cx);
                        return;
                    }
                }
                Err(ServiceSaveError::Stale(settings)) => {
                    a.settings = settings;
                    self.close_service_editor();
                    self.model.assist.message = Some(text::SETTINGS_CHANGED_ELSEWHERE.into());
                    self.toast(cx, text::SETTINGS_CHANGED_ELSEWHERE);
                }
                Err(ServiceSaveError::Failed(message)) => {
                    a.message = Some(message.into());
                    if !current || close_window {
                        self.toast(cx, message);
                    }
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
                    Ok(entries) => a.entries = entries,
                    Err(message) => a.history_message = Some(message),
                }
                self.view.page_dirty = true;
                cx.request_redraw_all();
            }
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
        if request.endpoint.kind.is_cli() {
            self.dispatch_catalogue(request);
        } else {
            self.model.assist.dialog = Some(Dialog::LoadModels {
                destination,
                request,
            });
        }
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
        let proxy = cx.proxy();
        if mdshared_ui::platform::pick_files_async(
            None,
            "Windows executables",
            &["exe"],
            move |files| {
                let _ = tx.send(Ok(files.into_iter().next()));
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

    pub(super) fn assist_setting(&mut self, cx: &mut Cx<'_, ()>, control: Id) -> bool {
        let a = &mut self.model.assist;
        if a.saving && control.0.starts_with("Assist") {
            self.toast(cx, text::SAVING_SETTINGS);
            return true;
        }
        match control.0 {
            "AssistModeOff" => {
                let mut next = a.settings.clone();
                next.set_mode(AssistMode::Off);
                self.persist_services(cx, next, None, None, None);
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
                    self.apply_or_ask(cx, next, None);
                }
            }
            "AssistUse" => match self.read_editor(false) {
                Ok((mut next, e, key)) => {
                    next.select(e.id);
                    self.apply_or_ask(cx, next, key);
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
                    let sample = a.sample;
                    self.invalidate_catalogue();
                    match job(cx, "purge-find-cli", move || {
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
    cx: &Cx<'_, ()>,
    name: &str,
    run: impl FnOnce() -> T + Send + 'static,
) -> std::io::Result<Receiver<T>> {
    let (sender, receiver) = channel();
    let proxy = cx.proxy();
    std::thread::Builder::new()
        .name(name.into())
        .spawn(move || {
            let _ = sender.send(run());
            drop(sender);
            proxy.send(());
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

const RESTORE_FAILED: &str =
    "Credential Manager could not restore a key. Check the saved service before using it.";

fn commit_saved(
    store: &crate::prefs::Store,
    mut next: AssistSettings,
    old: Option<&Endpoint>,
    updated: Option<&Endpoint>,
    key: Option<&Secret>,
) -> Result<AssistSettings, ServiceSaveError> {
    let failed = |_| ServiceSaveError::Failed(text::SAVE_SETTINGS_FAILED);
    let _lock = store.assistant_lock(true).map_err(failed)?;
    let current = store.read_assistant().map_err(failed)?;
    if current.revision() != next.revision() {
        return Err(ServiceSaveError::Stale(current));
    }
    next.advance_revision();
    persist(store, &next, old, updated, key).map_err(ServiceSaveError::Failed)?;
    Ok(next)
}

trait ServiceStorage {
    type Key;

    fn key(&self, name: &str) -> Result<Option<Self::Key>, &'static str>;
    fn set_key(&self, name: &str, key: Option<&Self::Key>) -> Result<(), &'static str>;
    fn save(&self, settings: &AssistSettings) -> Result<(), &'static str>;
}

impl ServiceStorage for crate::prefs::Store {
    type Key = Secret;

    fn key(&self, name: &str) -> Result<Option<Secret>, &'static str> {
        purge_assist::read_key(name).map_err(|_| text::KEY_SAVE_FAILED)
    }

    fn set_key(&self, name: &str, key: Option<&Secret>) -> Result<(), &'static str> {
        if let Some(key) = key {
            purge_assist::save_key(name, key).map_err(|_| text::KEY_SAVE_FAILED)
        } else {
            purge_assist::remove_key(name)
                .map(|_| ())
                .map_err(|_| text::KEY_REMOVE_FAILED)
        }
    }

    fn save(&self, settings: &AssistSettings) -> Result<(), &'static str> {
        self.save_assistant(settings)
            .map_err(|_| text::SAVE_SETTINGS_FAILED)
    }
}

/// Back up only the affected credentials. Apply the configuration only after the worker succeeds.
fn persist<S: ServiceStorage>(
    storage: &S,
    next: &AssistSettings,
    old: Option<&Endpoint>,
    updated: Option<&Endpoint>,
    key: Option<&S::Key>,
) -> Result<(), &'static str> {
    let old = old.filter(|e| e.has_key).map(credential);
    let current = updated.filter(|e| e.has_key).map(credential);
    let writes = current
        .as_deref()
        .zip(key)
        .map(|(name, key)| (name, Some(key)));
    let remove = old
        .as_deref()
        .filter(|old| Some(*old) != current.as_deref());
    let mut applied = Vec::new();
    let result = (|| {
        for (name, value) in writes.into_iter().chain(remove.map(|name| (name, None))) {
            let previous = storage.key(name)?;
            storage.set_key(name, value)?;
            applied.push((name, previous));
        }
        storage.save(next)
    })();
    if result.is_err() {
        let mut restored = true;
        for (name, previous) in applied.into_iter().rev() {
            restored &= storage.set_key(name, previous.as_ref()).is_ok();
        }
        if !restored {
            return Err(RESTORE_FAILED);
        }
    }
    result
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
        let mut online = first.load_assistant();
        online.set_mode(AssistMode::OutsideClient);
        online.on_consent(true);
        assert!(commit_saved(&first, online, None, None, None).is_ok());
        let stale = other.load_assistant();
        let mut off = first.load_assistant();
        off.set_mode(AssistMode::Off);
        assert!(commit_saved(&first, off, None, None, None).is_ok());
        assert!(matches!(
            commit_saved(&other, stale, None, None, None),
            Err(ServiceSaveError::Stale(latest)) if latest.mode() == AssistMode::Off
        ));
        assert_eq!(first.load_assistant().mode(), AssistMode::Off);
    }

    struct MemoryStore {
        settings: RefCell<AssistSettings>,
        keys: RefCell<HashMap<String, &'static str>>,
        calls: Cell<usize>,
        fail_keys: Vec<usize>,
        fail_settings: bool,
    }

    impl ServiceStorage for MemoryStore {
        type Key = &'static str;

        fn key(&self, name: &str) -> Result<Option<Self::Key>, &'static str> {
            Ok(self.keys.borrow().get(name).copied())
        }

        fn set_key(&self, name: &str, key: Option<&Self::Key>) -> Result<(), &'static str> {
            let call = self.calls.get() + 1;
            self.calls.set(call);
            if self.fail_keys.contains(&call) {
                return Err(text::KEY_SAVE_FAILED);
            }
            if let Some(key) = key {
                self.keys.borrow_mut().insert(name.to_owned(), key);
            } else {
                self.keys.borrow_mut().remove(name);
            }
            Ok(())
        }

        fn save(&self, settings: &AssistSettings) -> Result<(), &'static str> {
            if self.fail_settings {
                return Err(text::SAVE_SETTINGS_FAILED);
            }
            self.settings.replace(settings.clone());
            Ok(())
        }
    }

    fn attempt(
        fail_keys: Vec<usize>,
        fail_settings: bool,
    ) -> (Result<(), &'static str>, MemoryStore, String) {
        let mut current = AssistSettings::new();
        let id = current.add_custom("Current", "http://localhost:1234/v1", "old-model");
        current.on_key_stored(id);
        current.select(id);
        let old = current.active().unwrap().clone();
        let old_name = credential(&old);
        let mut next = current.clone();
        next.set_model(id, "new-model");
        let store = MemoryStore {
            settings: RefCell::new(current),
            keys: RefCell::new(HashMap::from([(old_name.clone(), "old-key")])),
            calls: Cell::new(0),
            fail_keys,
            fail_settings,
        };
        let key = "draft-key";
        let result = persist(&store, &next, Some(&old), next.active(), Some(&key));
        assert_eq!(
            store
                .settings
                .borrow()
                .ready()
                .unwrap()
                .endpoint
                .unwrap()
                .model,
            "old-model"
        );
        (result, store, old_name)
    }

    #[test]
    fn a_key_write_failure_keeps_the_working_service() {
        let (result, store, name) = attempt(vec![1], false);
        assert_eq!(result, Err(text::KEY_SAVE_FAILED));
        assert_eq!(store.keys.borrow()[&name], "old-key");
    }

    #[test]
    fn a_settings_write_failure_rolls_the_key_back() {
        let (result, store, name) = attempt(vec![], true);
        assert_eq!(result, Err(text::SAVE_SETTINGS_FAILED));
        assert_eq!(store.keys.borrow()[&name], "old-key");
        assert_eq!(store.calls.get(), 2);
    }

    #[test]
    fn a_failed_rollback_has_its_own_error() {
        let (result, store, name) = attempt(vec![2], true);
        assert_eq!(result, Err(RESTORE_FAILED));
        assert_eq!(store.keys.borrow()[&name], "draft-key");
    }
}
