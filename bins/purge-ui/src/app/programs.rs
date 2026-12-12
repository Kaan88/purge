//! Host input of the Programs page's step-3 parts (docs/DESIGN_1_0.md, "Programs and scan
//! intake"): its menus (TK-15 glyph rows: the page's More, the details pane's More, Filter), the
//! dialogs and the sheet over it ("Selected programs", the dropped-target sheet, a list to
//! inspect), the List | Footprint choice and the Footprint's tiles, the drop of a file on the
//! window (TK-13) and "Scan a folder…".

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use mdshared_ui::a11y::{self, accesskit::NodeId};
use mdshared_ui::controls::checkbox::State;
use mdshared_ui::gfx::Rect;
use mdshared_ui::host::Cx;
use mdshared_ui::keys::KeyName;
use mdshared_ui::menu::{Item, MarkedItem, Menu};
use mdshared_ui::{glyph, platform};

use purge_model::ProgramId;
use purge_ui_model::programs::intake::{self, DropFs, IntakeMatch};
use purge_ui_model::programs::{Filter, ProgramCommand};

use super::PurgeApp;
use crate::model::{Page, Programs, SortKey};
use crate::screens;
use crate::ui::{Id, Key};
use crate::view::{MenuKind, MenuPlacement, PageMenu, ProgramsModal};

/// Keys assigned when the window exposes a program. Keep them across refreshes, including when
/// the program leaves the inventory, so an old node can never address a different program.
#[derive(Default)]
pub(super) struct ProgramListNodes {
    keys: HashMap<ProgramId, usize>,
    by_node: HashMap<NodeId, (ProgramId, bool)>,
}

impl ProgramListNodes {
    pub(super) fn key(&mut self, id: &ProgramId) -> usize {
        if let Some(&key) = self.keys.get(id) {
            return key;
        }
        let key = self.keys.len();
        self.keys.insert(id.clone(), key);
        let row = a11y::item_id(a11y::id(super::LIST.0), key);
        self.by_node.insert(row, (id.clone(), false));
        self.by_node.insert(Self::tick(key), (id.clone(), true));
        key
    }

    pub(super) fn tick(key: usize) -> NodeId {
        a11y::id(&format!("{}.Tick.{key}", super::LIST.0))
    }
}

fn loaded_uninstall_command(programs: &Programs) -> Option<&str> {
    use purge_ui_model::programs::strings::details::{ELLIPSIS, NONE};

    let command = programs.view.details.as_ref()?.uninstall_command.as_str();
    match command {
        "" | NONE | ELLIPSIS => None,
        _ => Some(command),
    }
}

/// The menus' item ids.
mod item {
    pub const FORCE_FOLDER: u32 = 1;
    pub const REFRESH: u32 = 2;
    pub const RECORD_NOW: u32 = 3;
    /// The five sorts: 10 + `SortKey::index`.
    pub const SORT: u32 = 10;
    pub const WEB: u32 = 20;
    pub const COPY_COMMAND: u32 = 21;
    pub const FORCE_REMOVE: u32 = 22;
    /// The three filters: 30 + their place in `Filter::MENU`.
    pub const FILTER: u32 = 30;
    pub const CLEAR_FILTERS: u32 = 39;
}

/// The author ids the menus' nodes have (TK-5).
fn menu_author(kind: MenuKind) -> &'static str {
    match kind {
        MenuKind::PageMore => "CommandsMenu",
        MenuKind::DetailMore => "DMoreMenu",
        MenuKind::Filter => "FilterMenu",
        MenuKind::AssistService(_) => "AssistServiceActions",
        MenuKind::AssistText => "AssistTextActions",
    }
}

/// The menus' names.
pub fn menu_label(kind: MenuKind) -> &'static str {
    match kind {
        MenuKind::PageMore => "More commands",
        MenuKind::DetailMore => "More actions",
        MenuKind::Filter => "Filter",
        MenuKind::AssistService(_) => "Saved service actions",
        MenuKind::AssistText => "Text actions",
    }
}

/// The file system as the intake reads it: kinds by metadata, shortcuts by their file
/// (`purge_win::shelllink`, which never resolves through the shell).
struct RealFs;

impl DropFs for RealFs {
    fn kind(&self, path: &str) -> Option<bool> {
        std::fs::metadata(path).ok().map(|m| m.is_dir())
    }

    fn shortcut_target(&self, path: &str) -> Result<String, String> {
        let info =
            purge_win::shelllink::read_shell_link(Path::new(path)).map_err(|e| e.to_string())?;
        match info.raw_path {
            Some(p) => Ok(expand(&p)),
            None if info.aumid.is_some() => Err("it opens a Store app".into()),
            None => Err("it does not point to a file".into()),
        }
    }

    /// A UNC path, or a drive letter Windows maps to a network share (`GetDriveTypeW`, which
    /// reads the drive's mapping and does not contact the share), a long path's (`\\?\Z:\`) too.
    fn remote(&self, path: &str) -> bool {
        if intake::unc(path) {
            return true;
        }
        let Some(d) = intake::drive_letter(path) else {
            return false;
        };
        let root: Vec<u16> = format!("{d}:\\").encode_utf16().chain(Some(0)).collect();
        // SAFETY: `root` is NUL-terminated and outlives the call.
        let kind = unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(root.as_ptr()) };
        // `DRIVE_REMOTE` (as `purge_win::fs` spells its `DRIVE_FIXED`, 3).
        kind == 4
    }
}

/// `%VAR%` in a shortcut's raw path, from this process's environment (the link is never resolved).
fn expand(raw: &str) -> String {
    let mut out = String::new();
    let mut rest = raw;
    while let Some(a) = rest.find('%') {
        out.push_str(&rest[..a]);
        let after = &rest[a + 1..];
        match after.find('%') {
            Some(b) => {
                let name = &after[..b];
                match std::env::var(name) {
                    Ok(v) if !name.is_empty() => out.push_str(&v),
                    _ => {
                        out.push('%');
                        out.push_str(name);
                        out.push('%');
                    }
                }
                rest = &after[b + 1..];
            }
            None => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// The sample data's own file system: the mockup's shortcut, its portable program and folder,
/// over the real one for anything else.
struct SampleFs;

/// The sample shortcut (mockup rev 4's "Scan a drop").
pub const SAMPLE_LINK: &str = r"C:\Users\Sample\Desktop\Process Explorer.lnk";
/// Its target.
pub const SAMPLE_EXE: &str = r"D:\Portable\ProcessExplorer\procexp64.exe";
const SAMPLE_DIR: &str = r"D:\Portable\ProcessExplorer";

impl DropFs for SampleFs {
    fn kind(&self, path: &str) -> Option<bool> {
        let p = path.trim_end_matches('\\');
        if p.eq_ignore_ascii_case(SAMPLE_LINK) || p.eq_ignore_ascii_case(SAMPLE_EXE) {
            Some(false)
        } else if p.eq_ignore_ascii_case(SAMPLE_DIR) {
            Some(true)
        } else {
            RealFs.kind(path)
        }
    }

    fn shortcut_target(&self, path: &str) -> Result<String, String> {
        if path.eq_ignore_ascii_case(SAMPLE_LINK) {
            Ok(SAMPLE_EXE.to_owned())
        } else {
            RealFs.shortcut_target(path)
        }
    }

    fn remote(&self, path: &str) -> bool {
        // The sample's own paths are local whatever this PC's drives are.
        let p = path.trim_end_matches('\\');
        let sample = [SAMPLE_LINK, SAMPLE_EXE, SAMPLE_DIR]
            .iter()
            .any(|s| p.eq_ignore_ascii_case(s));
        !sample && RealFs.remote(path)
    }
}

impl PurgeApp {
    fn drop_fs(&self) -> Box<dyn DropFs> {
        if self.model.sample() {
            Box::new(SampleFs)
        } else {
            Box::new(RealFs)
        }
    }

    // ---- the menus ----------------------------------------------------------------------------

    pub(crate) fn open_button_menu(&mut self, kind: MenuKind, button: Id) {
        let Some(at) = self.ctl(button).map(|c| c.rect) else {
            return;
        };
        let program = if kind == MenuKind::DetailMore {
            let Some(id) = self.view.painted_details.clone() else {
                return;
            };
            Some(id)
        } else {
            None
        };
        self.open_menu(kind, program, MenuPlacement::Button(at), button);
    }

    pub(super) fn open_menu(
        &mut self,
        kind: MenuKind,
        program: Option<ProgramId>,
        placement: MenuPlacement,
        return_focus: Id,
    ) {
        if program
            .as_ref()
            .is_some_and(|id| !self.detail_menu_target_is_current(id))
        {
            return;
        }
        if !self.menu_surface_live(kind) {
            return;
        }
        let service_history = if matches!(kind, MenuKind::AssistService(_)) {
            let Some(history) =
                self.view
                    .assist
                    .painted_service_history
                    .as_ref()
                    .filter(|history| {
                        self.model
                            .assist
                            .settings
                            .continues_service_history(history)
                    })
            else {
                return;
            };
            Some(history.clone())
        } else {
            None
        };
        self.close_dropdowns();
        let pr = &self.model.programs;
        let c = &pr.view.commands;
        let items: Vec<MarkedItem<u32>> = match kind {
            MenuKind::PageMore => {
                let force = self.model.sample() || c.force_enabled;
                let mut v: Vec<MarkedItem<u32>> = vec![
                    Item::new(item::FORCE_FOLDER, "Force remove a folder\u{2026}")
                        .icon(glyph::FOLDER)
                        .enabled(force)
                        .into(),
                    Item::new(item::REFRESH, "Refresh the list")
                        .icon(glyph::RELOAD)
                        .into(),
                    Item::new(item::RECORD_NOW, "Record installed programs now")
                        .icon(glyph::SAVE)
                        .into(),
                ];
                // The five sorts (Publisher has no column), as radio rows.
                for (k, key) in SortKey::ALL.iter().enumerate() {
                    let mut it =
                        Item::new(item::SORT + k as u32, format!("Sort by {}", key.title()));
                    if k == 0 {
                        it = it.sep();
                    }
                    v.push(it.radio(pr.sort == *key));
                }
                v
            }
            MenuKind::DetailMore => {
                let has_command = loaded_uninstall_command(pr).is_some();
                vec![
                    Item::new(item::WEB, "Look up on the web")
                        .icon(glyph::GLOBE)
                        .enabled(c.web_enabled)
                        .into(),
                    Item::new(item::COPY_COMMAND, "Copy uninstall command")
                        .icon(glyph::COPY)
                        .enabled(has_command)
                        .into(),
                    Item::new(item::FORCE_REMOVE, "Force remove\u{2026}")
                        .icon(glyph::WARN)
                        .enabled(self.model.sample() || c.force_enabled)
                        .into(),
                ]
            }
            MenuKind::Filter => {
                let f = pr.view.filters;
                let on = [f.only_leftovers, f.only_per_user, f.only_32];
                let mut v: Vec<MarkedItem<u32>> = Filter::MENU
                    .iter()
                    .enumerate()
                    .map(|(k, (_, text))| {
                        Item::new(item::FILTER + k as u32, *text)
                            .checked(on[k])
                            .into()
                    })
                    .collect();
                v.push(
                    Item::new(item::CLEAR_FILTERS, "Clear all")
                        .sep()
                        .enabled(f.count() > 0)
                        .into(),
                );
                v
            }
            MenuKind::AssistService(_) => vec![
                Item::new(1, "Edit…").icon(glyph::EDIT).into(),
                Item::new(2, "Rename…").icon(glyph::EDIT).into(),
                Item::new(3, "Remove…").icon(glyph::DELETE).sep().into(),
            ],
            MenuKind::AssistText => vec![
                Item::new(1, "Copy")
                    .hint("Ctrl+C")
                    .enabled(self.view.assist.body.has_selection())
                    .into(),
                Item::new(2, "Select all")
                    .hint("Ctrl+A")
                    .enabled(!self.view.assist.body.text().is_empty())
                    .into(),
            ],
        };
        let mut menu = match placement {
            MenuPlacement::Pointer(x, y) => Menu::new_marked(items, x, y, false),
            MenuPlacement::Anchor(at) => Menu::new_marked(items, at.x, at.bottom() + 4.0, false)
                .around(at)
                .min_width(200.0),
            MenuPlacement::Button(at) => Menu::new_marked(items, at.x, at.bottom() + 4.0, false)
                .around(at)
                .min_width(at.w.max(200.0)),
        };
        menu.step(true);
        self.menu_opening += 1;
        self.view.menu = Some(PageMenu {
            author: format!("{}.{}", menu_author(kind), self.menu_opening),
            kind,
            service_history,
            row_inventory: (return_focus == super::LIST).then(|| pr.page.inventory_generation()),
            program,
            menu,
            return_focus,
        });
    }

    /// Opens the menu for a painted row or the object with keyboard focus.
    pub(super) fn object_menu(&mut self, point: Option<(f32, f32)>) -> bool {
        if self.overlay() || self.view.dds.open().is_some() || self.view.menu.is_some() {
            return false;
        }
        let control = match point {
            Some((x, y)) => self.hit(x, y).map(|c| c.id),
            None => self.focus.focused(),
        };
        let (kind, program, bounds, invoker) = match control {
            Some(super::LIST) if self.model.page == Page::Programs && !self.view.footprint => {
                let list = &self.view.list;
                let pr = &self.model.programs;
                if list.painted_inventory != pr.page.inventory_generation() {
                    return false;
                }
                let row = match point {
                    Some((x, y)) => list.row_at(x, y).and_then(|i| list.painted.get(i)),
                    None => {
                        let current = pr
                            .sel()
                            .cursor()
                            .and_then(|i| pr.rows.get(i))
                            .map(|&i| &pr.all[i].id);
                        list.painted_cursor
                            .as_ref()
                            .filter(|id| Some(*id) == current)
                    }
                };
                let Some(id) = row.cloned() else { return false };
                let Some(painted) = list.painted.iter().position(|p| p == &id) else {
                    return false;
                };
                if self.model.programs.row_of(&id).is_none() {
                    return false;
                }
                let mut bounds = crate::ui::within(list.rows().rect(list.area, painted), list.area);
                if point.is_none() && bounds.h <= 0.0 {
                    let list = &mut self.view.list;
                    list.jump_reveal(painted);
                    bounds = crate::ui::within(list.rows().rect(list.area, painted), list.area);
                }
                if bounds.w <= 0.0 || bounds.h <= 0.0 {
                    return false;
                }
                self.model.programs.inspect(&id);
                (MenuKind::DetailMore, Some(id), bounds, super::LIST)
            }
            Some(Id("AssistServiceRow" | "AssistServiceMenu" | "AssistUseSaved", id))
                if self.model.page == Page::Settings =>
            {
                let row = Id("AssistServiceRow", id);
                let kind = MenuKind::AssistService(id);
                if !self.menu_surface_live(kind) {
                    return false;
                }
                let Some(mut bounds) = self.ctl(row).map(|c| c.rect) else {
                    return false;
                };
                if point.is_none() && bounds.h <= 0.0 {
                    let Some(revealed) = self.reveal_control(row) else {
                        return false;
                    };
                    bounds = revealed;
                }
                if bounds.w <= 0.0 || bounds.h <= 0.0 {
                    return false;
                }
                let invoker = if point.is_some() {
                    Id("AssistServiceMenu", id)
                } else {
                    control.unwrap()
                };
                (kind, None, bounds, invoker)
            }
            _ => return false,
        };
        let placement = point.map_or(MenuPlacement::Anchor(bounds), |(x, y)| {
            self.pointer = (x, y);
            self.focus.pointer_used();
            self.pressed = None;
            MenuPlacement::Pointer(x, y)
        });
        self.open_menu(kind, program, placement, invoker);
        if self.view.menu.is_some() {
            self.focus.focus(invoker);
            true
        } else {
            false
        }
    }

    pub(super) fn close_stale_menu(&mut self) -> bool {
        if self
            .view
            .menu
            .as_ref()
            .is_some_and(|pm| !self.menu_is_live(pm))
        {
            return self.close_menu(false);
        }
        false
    }

    /// The engine's details reply can arrive while a row's menu is open.
    pub(super) fn sync_program_menu(&mut self) {
        self.close_stale_menu();
        let Some(pm) = self.view.menu.as_mut().filter(|pm| pm.program.is_some()) else {
            return;
        };
        let pr = &self.model.programs;
        for item in &mut pm.menu.items {
            item.enabled = match item.id {
                item::COPY_COMMAND => loaded_uninstall_command(pr).is_some(),
                item::FORCE_REMOVE => self.model.sample() || pr.view.commands.force_enabled,
                _ => item.enabled,
            };
        }
    }

    /// Closes the open menu; `refocus` gives the keyboard back to its invoker.
    pub(crate) fn close_menu(&mut self, refocus: bool) -> bool {
        match self.view.menu.take() {
            Some(pm) => {
                if self.pressed == Some(super::PAGE_MENU) {
                    self.pressed = None;
                }
                if refocus {
                    self.focus.focus(pm.return_focus);
                }
                true
            }
            None => false,
        }
    }

    /// The menu's keys: the arrows, Home and End move; Enter or Space choose; Escape and Tab
    /// close. True when the menu took the key.
    pub(crate) fn menu_key(&mut self, cx: &mut Cx<'_, ()>, name: &KeyName) -> bool {
        let Some(pm) = &mut self.view.menu else {
            return false;
        };
        match name {
            KeyName::Down => pm.menu.step(true),
            KeyName::Up => pm.menu.step(false),
            KeyName::Home => {
                let first = (0..pm.menu.items.len()).find(|i| pm.menu.items[*i].enabled);
                if let Some(i) = first {
                    pm.menu.highlight(i);
                }
            }
            KeyName::End => {
                let last = (0..pm.menu.items.len())
                    .rev()
                    .find(|i| pm.menu.items[*i].enabled);
                if let Some(i) = last {
                    pm.menu.highlight(i);
                }
            }
            KeyName::Enter | KeyName::Space | KeyName::Char(' ') => {
                if let Some(chosen) = pm.menu.chosen() {
                    self.choose_menu(cx, chosen);
                }
            }
            KeyName::Escape => {
                self.close_menu(true);
            }
            KeyName::Tab => {
                self.close_menu(false);
                return false;
            }
            _ => {}
        }
        cx.request_redraw_all();
        true
    }

    fn detail_menu_target_is_current(&self, id: &ProgramId) -> bool {
        let pr = &self.model.programs;
        self.model.page == Page::Programs
            && pr.page.current() == Some(id)
            && pr.index_of(id).is_some()
    }

    fn menu_surface_live(&self, kind: MenuKind) -> bool {
        match kind {
            MenuKind::AssistText => self.assist_body_live(),
            MenuKind::AssistService(id) => {
                !self.overlay()
                    && self.model.page == Page::Settings
                    && !self.model.assist.saving
                    && self.model.assist.editor.is_none()
                    && self
                        .model
                        .assist
                        .settings
                        .endpoint(purge_ui_model::assist::EndpointId(id))
                        .is_some()
            }
            _ => !self.overlay() && self.model.page == Page::Programs,
        }
    }

    fn menu_is_live(&self, pm: &PageMenu) -> bool {
        self.menu_surface_live(pm.kind)
            && pm
                .program
                .as_ref()
                .is_none_or(|id| self.detail_menu_target_is_current(id))
            && pm.row_inventory.is_none_or(|generation| {
                let pr = &self.model.programs;
                generation == pr.page.inventory_generation()
                    && pm
                        .program
                        .as_ref()
                        .is_some_and(|id| pr.row_of(id).is_some())
            })
            && pm.service_history.as_ref().is_none_or(|history| {
                self.model
                    .assist
                    .settings
                    .continues_service_history(history)
            })
    }

    /// Closes the menu and runs its chosen row if the details still show its program.
    pub(super) fn choose_menu(&mut self, cx: &mut Cx<'_, ()>, chosen: u32) {
        let Some(pm) = self.view.menu.take() else {
            return;
        };
        cx.request_redraw_all();
        if pm.program.is_some() {
            self.model.programs.commit_sel();
        }
        if !self.menu_is_live(&pm) {
            return;
        }
        self.focus.focus(pm.return_focus);
        match (pm.kind, chosen) {
            (MenuKind::AssistText, 1 | 2) => self.assist_text_menu_choice(chosen),
            (MenuKind::AssistService(id), 1 | 2) => {
                self.edit_saved_service(purge_ui_model::assist::EndpointId(id), chosen == 2)
            }
            (MenuKind::AssistService(id), 3) => {
                self.ask_remove_service(purge_ui_model::assist::EndpointId(id))
            }
            (MenuKind::PageMore, item::FORCE_FOLDER) => self.ask_force(cx, true),
            (MenuKind::PageMore, item::REFRESH) => {
                self.model.programs.command(ProgramCommand::Refresh)
            }
            (MenuKind::PageMore, item::RECORD_NOW) => {
                let r = self.model.records.page.record_now();
                self.model.records.take(r);
                self.records_bar_answered(cx);
                // The card in Settings shows the run's progress.
                self.go(Page::Settings);
                self.view.settings_anchor = Some(screens::Anchor::Records);
            }
            (MenuKind::PageMore, n) if (item::SORT..item::SORT + 5).contains(&n) => {
                let key = SortKey::ALL[(n - item::SORT) as usize];
                if self.model.programs.sort != key {
                    self.model.programs.sort_menu(key);
                    self.sort_changed(cx);
                }
            }
            (MenuKind::DetailMore, item::WEB) => self.model.programs.command(ProgramCommand::Web),
            (MenuKind::DetailMore, item::COPY_COMMAND) => {
                if let Some(command) = loaded_uninstall_command(&self.model.programs) {
                    let copied = if self.scripted {
                        if self.script_clipboard_ok {
                            self.script_copied_command = Some(command.to_owned());
                        }
                        self.script_clipboard_ok
                    } else {
                        platform::set_clipboard_text(command)
                    };
                    self.toast(
                        cx,
                        if copied {
                            "Uninstall command copied"
                        } else {
                            "Purge could not copy the uninstall command."
                        },
                    );
                }
            }
            (MenuKind::DetailMore, item::FORCE_REMOVE) => self.ask_force(cx, false),
            (MenuKind::Filter, n) if (item::FILTER..item::FILTER + 3).contains(&n) => {
                let (filter, _) = Filter::MENU[(n - item::FILTER) as usize];
                let f = self.model.programs.view.filters;
                let on = match filter {
                    Filter::Leftovers => f.only_leftovers,
                    Filter::PerUser => f.only_per_user,
                    Filter::Bits32 => f.only_32,
                };
                self.model.programs.set_filter(filter, !on);
                self.view.list.jump_top();
            }
            (MenuKind::Filter, item::CLEAR_FILTERS) => {
                for (filter, _) in Filter::MENU {
                    self.model.programs.set_filter(filter, false);
                }
                self.view.list.jump_top();
            }
            _ => {}
        }
    }

    // ---- the page's own controls ----------------------------------------------------------------

    /// A click, Enter or Space on one of step 3's controls; false for any other.
    pub(crate) fn programs_activate(&mut self, cx: &mut Cx<'_, ()>, cid: Id) -> bool {
        let n = cid.1 as usize;
        match cid.0 {
            "Commands" => self.open_button_menu(MenuKind::PageMore, cid),
            "DMoreButton" => self.open_button_menu(MenuKind::DetailMore, cid),
            "FilterButton" => self.open_button_menu(MenuKind::Filter, cid),
            "DFolderButton" => self.model.programs.command(ProgramCommand::OpenFolder),
            "ScanFolderButton" => self.scan_folder(cx),
            screens::VIEW_CHOICE if n > 0 => {
                self.view.footprint = n == 2;
                self.view.details_scroll = mdshared_ui::scroll::SmoothScroll::new();
            }
            "TickAll" => {
                // TK-7: mixed and off become on (every shown row), on becomes off.
                let pr = &mut self.model.programs;
                let all = pr.rows.len();
                let now = screens::tick_state(pr.sel().len().min(all), all);
                match now.toggled() {
                    State::Checked => pr.with_sel(|s| s.select_all(all)),
                    _ => pr.with_sel(|s| s.clear()),
                }
            }
            "StatQuarantine" => self.open_history_top(),
            "SelectionLink" => self.open_modal(ProgramsModal::Selected),
            "ClearFiltersButton" => {
                self.view.search.clear();
                self.model.programs.clear_filters();
                self.view.list.jump_top();
                self.focus
                    .focus(screens::programs_tab_id(crate::model::Tab::Apps));
            }
            "AttnShowAll" => {
                let pr = &mut self.model.programs;
                pr.commit_removed_sel();
                let on = !pr.page.removed_all();
                let r = pr.page.show_all_removed(on);
                pr.take(r);
            }
            "RemovedSelectAll" => {
                self.model.programs.select_all_removed();
            }
            "RemovedClear" => {
                self.model.programs.clear_removed_selection();
                if self.focus.is_focused(cid) {
                    self.focus_after_removed_bulk();
                }
            }
            "RemovedDismissSelected" => {
                self.model.programs.dismiss_selected_removed();
                if self.focus.is_focused(cid) {
                    self.focus_after_removed_bulk();
                }
            }
            "RemovedRow" | "RemovedTick" => {
                let mods = self.fake_mods.unwrap_or(cx.mods());
                self.toggle_removed_ctl(cid, mods);
            }
            "RetentionReview" => self.open_history_top(),
            "RetentionDismiss" => {
                if let Some(Key::Bar(name)) = self.key_of(cid) {
                    self.model.programs.attn_dismissed.push(name);
                }
            }
            "Tile" | "ListItem" => {
                if let Some(Key::Program(p)) = self.key_of(cid) {
                    self.model.programs.inspect(&p);
                    if cid.0 == "ListItem" {
                        self.close_modal();
                    }
                }
            }
            "TileRest" => {
                let f = self.model.programs.footprint();
                if let Some(rest) = f.rest {
                    self.open_modal(ProgramsModal::Programs {
                        title: rest.label,
                        ids: rest.ids,
                    });
                }
            }
            "UnknownSizes" => {
                let f = self.model.programs.footprint();
                let n = f.unknown.len();
                self.open_modal(ProgramsModal::Programs {
                    title: if n == 1 {
                        "1 program with no measured size".to_string()
                    } else {
                        format!("{n} programs with no measured size")
                    },
                    ids: f.unknown.into_iter().map(|(p, _)| p).collect(),
                });
            }
            "ListClose" | "SelectedBack" | "SheetCancel" if self.view.pmodal.is_some() => {
                self.close_modal()
            }
            "SelectedTick" => {
                if let Some(Key::Program(p)) = self.key_of(cid) {
                    self.model.programs.untick(&p);
                    if self.model.programs.page.ticked().is_empty() {
                        self.close_modal();
                    }
                }
            }
            "SelectedReview" => {
                self.close_modal();
                self.ask_uninstall(cx);
            }
            "SheetChoice" => {
                if let (Some(Key::Program(p)), Some(ProgramsModal::Drop(plan))) =
                    (self.key_of(cid), &mut self.view.pmodal)
                {
                    plan.choose(&p);
                }
            }
            "SheetChange" => {
                self.picking_for_intake = true;
                self.browse_folder(cx);
            }
            "SheetPrimary" => self.sheet_primary(cx),
            _ => return false,
        }
        cx.request_redraw_all();
        true
    }

    pub(crate) fn open_modal(&mut self, m: ProgramsModal) {
        self.close_menu(false);
        self.close_dropdowns();
        self.let_go();
        self.view.pmodal = Some(m);
        self.view.pdialog_scroll = mdshared_ui::scroll::SmoothScroll::new();
        self.view.pdialog_area = Rect::default();
        self.sync_scope();
    }

    /// The keys of a dialog's list over Programs ("Selected programs"' ticks, a list of programs
    /// to inspect, the sheet's candidates): Up and Down move to the row before or after, Home
    /// and End to the first and last, Page Up and Page Down by the rows that show; the keyboard
    /// moves and nothing is chosen (Enter or Space chooses). The body scrolls the row into view
    /// (`screens::intake`). True when the key was taken.
    pub(crate) fn dialog_list_key(&mut self, from: Id, name: &KeyName) -> bool {
        if self.view.pmodal.is_none()
            || !matches!(from.0, "SelectedTick" | "ListItem" | "SheetChoice")
        {
            return false;
        }
        let same: Vec<Id> = self
            .ctls
            .iter()
            .filter(|c| c.id.0 == from.0)
            .map(|c| c.id)
            .collect();
        let Some(at) = same.iter().position(|c| *c == from) else {
            return false;
        };
        let page = ((self.view.pdialog_area.h / screens::DIALOG_ROW_H).floor() as usize).max(1);
        let last = same.len() - 1;
        let to = match name {
            KeyName::Up => at.saturating_sub(1),
            KeyName::Down => (at + 1).min(last),
            KeyName::Home => 0,
            KeyName::End => last,
            KeyName::PageUp => at.saturating_sub(page),
            KeyName::PageDown => (at + page).min(last),
            _ => return false,
        };
        self.focus.focus(same[to]);
        self.focus.key_used();
        true
    }

    pub(crate) fn close_modal(&mut self) {
        if self.view.pmodal.take().is_some() {
            self.sync_scope();
        }
    }

    /// The sheet's primary: a registered program is shown in the list; a portable target opens
    /// the forced scan's folder review with the folder in it (its box and its delay as ever).
    fn sheet_primary(&mut self, cx: &mut Cx<'_, ()>) {
        let Some(ProgramsModal::Drop(plan)) = &self.view.pmodal else {
            return;
        };
        if !plan.can_continue() {
            return;
        }
        let plan = plan.clone();
        self.close_modal();
        match &plan.matched {
            IntakeMatch::Registered { id, .. } => {
                self.view.footprint = false;
                let pr = &mut self.model.programs;
                let r = pr.page.reveal(id);
                pr.take(r);
                pr.inspect(id);
                if let Some(row) = pr.row_of(id) {
                    self.view.list.reveal(row);
                }
                self.focus.focus(screens::LIST_ID);
            }
            IntakeMatch::Portable => {
                let folder = plan.folder.clone().unwrap_or_default();
                if let Err(said) = self.model.ask_force_folder_at(&folder)
                    && !said.is_empty()
                {
                    self.toast(cx, &said);
                }
            }
            _ => {}
        }
    }

    /// "Scan a folder…": the folder dialog, then the same sheet as a drop.
    fn scan_folder(&mut self, cx: &mut Cx<'_, ()>) {
        self.picking_for_intake = true;
        self.browse_folder(cx);
    }

    /// A folder picked for the intake: the sheet's folder when it is open, else a new sheet.
    pub(crate) fn intake_picked(&mut self, path: PathBuf) {
        let path = path.to_string_lossy().to_string();
        let fs = self.drop_fs();
        if let Some(ProgramsModal::Drop(plan)) = &mut self.view.pmodal {
            // Remote as for a drop: a mapped network drive too.
            plan.set_folder(&path, fs.as_ref());
            return;
        }
        let known = self.model.programs.page.known_programs();
        if let Some(plan) = intake::plan_folder(&path, fs.as_ref(), &known) {
            self.go(Page::Programs);
            self.open_modal(ProgramsModal::Drop(Box::new(plan)));
        }
    }

    // ---- the drop (TK-13) ------------------------------------------------------------------------

    /// A file came over the window: the overlay names the first, with where a shortcut points.
    pub(crate) fn file_hovered(&mut self, cx: &mut Cx<'_, ()>, path: &Path) {
        // A new drag over the window: an Escape of an earlier one no longer holds.
        self.view.drop_cancelled = false;
        if self.view.file_hover.hover(path) || self.view.drag_target.is_none() {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| path.to_string_lossy().to_string());
            let text = path.to_string_lossy().to_string();
            let fs = self.drop_fs();
            let target = if text.to_ascii_lowercase().ends_with(".lnk") && !fs.remote(&text) {
                fs.shortcut_target(&text).ok().filter(|t| !fs.remote(t))
            } else {
                None
            };
            self.view.drag_target = Some((name, target));
        }
        cx.request_redraw_all();
    }

    /// The drag left the window.
    pub(crate) fn file_hover_ended(&mut self, cx: &mut Cx<'_, ()>) {
        self.view.file_hover.end();
        self.view.drag_target = None;
        self.view.drop_cancelled = false;
        cx.request_redraw_all();
    }

    /// Escape on the overlay: it goes, and the drag's drop is not taken.
    pub(crate) fn cancel_drop(&mut self, cx: &mut Cx<'_, ()>) {
        self.view.file_hover.end();
        self.view.drag_target = None;
        self.view.drop_cancelled = true;
        cx.request_redraw_all();
    }

    /// A file was dropped: kept until the frame takes the drop's files together, unless Escape
    /// cancelled this drag.
    pub(crate) fn file_dropped(&mut self, cx: &mut Cx<'_, ()>, path: PathBuf) {
        self.view.file_hover.end();
        self.view.drag_target = None;
        if !self.view.drop_cancelled {
            self.view.dropped.push(path);
        }
        cx.request_redraw_all();
    }

    /// The files of a drop, together: the sheet over Programs, or why a scan cannot start now.
    pub(crate) fn take_drop(&mut self, cx: &mut Cx<'_, ()>) {
        if self.view.dropped.is_empty() {
            return;
        }
        let paths: Vec<String> = std::mem::take(&mut self.view.dropped)
            .into_iter()
            .map(|p| p.to_string_lossy().to_string())
            .collect();
        if self.overlay() {
            self.toast(cx, "Close what is open first, then drop it again.");
            return;
        }
        if self.model.flow.page.is_busy() {
            self.toast(
                cx,
                "An uninstall is running. Drop it again when it has finished.",
            );
            return;
        }
        let fs = self.drop_fs();
        let known = self.model.programs.page.known_programs();
        if let Some(plan) = intake::plan(&paths, fs.as_ref(), &known) {
            self.go(Page::Programs);
            self.open_modal(ProgramsModal::Drop(Box::new(plan)));
        }
    }

    /// The details of the plan the sheet shows (the walk reads them).
    pub fn drop_plan(&self) -> Option<&intake::DropPlan> {
        match &self.view.pmodal {
            Some(ProgramsModal::Drop(p)) => Some(p),
            _ => None,
        }
    }

    /// The Footprint's arrows: to the nearest tile that way (TK-11).
    pub(crate) fn tile_key(&mut self, from: Id, name: &KeyName) -> bool {
        use mdshared_ui::treemap::{Nav, nav};
        let way = match name {
            KeyName::Left => Nav::Left,
            KeyName::Right => Nav::Right,
            KeyName::Up => Nav::Up,
            KeyName::Down => Nav::Down,
            _ => return false,
        };
        let tiles = &self.view.tiles;
        let at = screens::tile_index(tiles, from);
        if let Some(to) = nav(tiles, at, way).and_then(|i| tiles.get(i))
            && to.has_room()
        {
            self.focus.focus(screens::tile_id(to));
            self.focus.key_used();
        }
        true
    }

    /// Moves focus to an enabled control after Clear or Dismiss selected: Select all if enabled,
    /// else the first remaining enabled removed row, else the Programs list.
    fn focus_after_removed_bulk(&mut self) {
        if let Some(g) = &self.model.programs.view.removed {
            if g.dismissable_count > 0 {
                self.focus.focus(crate::ui::id("RemovedSelectAll"));
                return;
            }
            if let Some(first) = g.rows.iter().find(|r| r.can_dismiss)
                && let Some(k) = self.view.removed_key_of(&first.program_id)
            {
                self.focus.focus(Id("RemovedRow", k));
                return;
            }
        }
        self.focus.focus(super::LIST);
    }

    /// Toggles (or Shift-ranges) the removed row owned by `cid` using explicit `mods`.
    pub(super) fn toggle_removed_ctl(&mut self, cid: Id, mods: mdshared_ui::keys::Mods) {
        if let Some(Key::Program(p)) = self.key_of(cid)
            && let Some(row) = self.model.programs.removed_row_of(&p)
        {
            self.model.programs.click_removed(row, mods);
        }
    }

    /// Syncs `removed_sel` cursor and anchor to the removed row that just received focus.
    pub(super) fn sync_removed_focus(&mut self, cid: Id) {
        if cid.0 == "RemovedRow"
            && let Some(Key::Program(p)) = self.key_of(cid)
            && let Some(row) = self.model.programs.removed_row_of(&p)
        {
            self.model.programs.focus_removed_row(row);
        }
    }

    /// True when the "Removed outside Purge" group is currently shown on the Programs page.
    pub(super) fn removed_group_shown(&self) -> bool {
        self.model.page == Page::Programs
            && !self.view.footprint
            && self.model.programs.page.plain_list()
            && self.model.programs.view.removed.is_some()
    }

    /// True when `id` belongs to the "Removed outside Purge" group's focus scope.
    pub(super) fn is_removed_group_ctl(id: Id) -> bool {
        matches!(
            id.0,
            "RemovedRow"
                | "RemovedTick"
                | "RemovedSelectAll"
                | "RemovedClear"
                | "RemovedDismissSelected"
                | "RemovedCheck"
                | "RemovedDismiss"
                | "AttnShowAll"
        )
    }

    /// Keyboard navigation and selection for "Removed outside Purge" rows: arrows / Home / End /
    /// PageUp / PageDown navigate via `Rows::nav` and `Selection::nav` (Shift replaces the range
    /// from the anchor, matching `list_key`), Space and Enter toggle the focused row (unlike the
    /// Programs list where Enter starts uninstall, and with no type-ahead), and Ctrl+A selects
    /// the shown removed rows.
    pub(crate) fn removed_row_key(
        &mut self,
        cx: &mut Cx<'_, ()>,
        from: Id,
        name: &KeyName,
        mods: mdshared_ui::keys::Mods,
    ) {
        use mdshared_ui::rows::{Nav, Rows};
        if mods.ctrl && !mods.alt && matches!(name, KeyName::Char('a' | 'A')) {
            self.model.programs.select_shown_removed();
            cx.request_redraw_all();
            return;
        }
        let plain = !mods.ctrl && !mods.alt && !mods.shift;
        if plain && matches!(name, KeyName::Space | KeyName::Enter | KeyName::Char(' ')) {
            self.toggle_removed_ctl(from, mdshared_ui::keys::Mods::default());
            cx.request_redraw_all();
            return;
        }
        if mods.ctrl || mods.alt {
            return;
        }
        let nav = match name {
            KeyName::Up => Nav::Up,
            KeyName::Down => Nav::Down,
            KeyName::Home => Nav::Home,
            KeyName::End => Nav::End,
            KeyName::PageUp => Nav::PageUp,
            KeyName::PageDown => Nav::PageDown,
            _ => return,
        };
        let Some(Key::Program(prev)) = self.key_of(from) else {
            return;
        };
        let Some(from_row) = self.model.programs.removed_row_of(&prev) else {
            return;
        };
        let rows = Rows {
            row_h: screens::ATTN_H,
            view: self.view.list.area.h,
            count: self.model.programs.removed_shown_len(),
            scroll: 0.0,
        };
        let Some(to) = self
            .model
            .programs
            .nav_removed(&rows, from_row, nav, mods.shift)
        else {
            return;
        };
        if let Some(target_id) = self
            .model
            .programs
            .removed_id_at(to)
            .and_then(|p| self.view.removed_key_of(p))
            .map(|k| Id("RemovedRow", k))
        {
            self.focus.focus(target_id);
            self.focus.key_used();
            self.reveal_control(target_id);
        }
        cx.request_redraw_all();
    }

    /// Resolves a row or checkbox node only while the program is in the shown list.
    pub(super) fn program_row_for_node(&self, node: NodeId, tick: bool) -> Option<usize> {
        if self.model.page != Page::Programs || self.view.footprint {
            return None;
        }
        let nodes = self.program_nodes.borrow();
        let (id, is_tick) = nodes.by_node.get(&node)?;
        if tick != *is_tick {
            return None;
        }
        self.model.programs.row_of(id)
    }
}
