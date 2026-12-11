use super::*;
use crate::search_bar::{AUTHOR, CLEAR, FIELD, SCAN_FOLDER, Target};
use mdshared_ui::search::{Found, Outcome};
use purge_ui_model::leftovers::LeftoversPhase;

pub(super) fn describe(row: &Found) -> String {
    let count = row.actions.len();
    let actions = format!("{count} {}", if count == 1 { "action" } else { "actions" });
    [
        Some(row.detail.as_str()),
        row.disabled.as_deref(),
        Some(actions.as_str()),
    ]
    .into_iter()
    .flatten()
    .filter(|s| !s.is_empty())
    .collect::<Vec<_>>()
    .join(". ")
}

impl PurgeApp {
    pub fn open_title_search(&mut self, cx: &mut Cx<'_, ()>) {
        self.open_title_search_from(cx, self.focus.focused());
    }

    pub(super) fn open_title_search_from(&mut self, cx: &mut Cx<'_, ()>, from: Option<Id>) {
        let Some(area) = self
            .view
            .title_search
            .area
            .filter(|_| !self.overlay() && self.view.drag_target.is_none())
        else {
            return;
        };
        self.close_dropdowns();
        self.close_menu(false);
        self.view.search_input.cancel();
        self.view.assist.cancel();
        self.pressed = None;
        self.hover = None;
        self.view.list.hot = None;
        if !self.view.title_search.widget.is_open() {
            self.refresh_recent_searches();
        }
        let title = &mut self.view.title_search;
        if from != Some(FIELD) {
            title.previous_focus = from;
        }
        self.focus.focus(FIELD);
        let (w, h) = cx.size();
        title.widget.open(area, Rect::new(0.0, 0.0, w, h));
        title.update(&self.model);
        // Use the History page's read-only index so it is available from the first page too.
        if self.model.history.page.phase() == purge_ui_model::history::HistoryPhase::Loading
            && !self.view.search_read_history
        {
            self.view.search_read_history = true;
            let calls = self.model.history.page.load();
            self.model.history.take(calls);
        }
        cx.request_redraw_all();
    }

    pub(super) fn close_title_search(&mut self, restore_focus: bool) {
        let title = &mut self.view.title_search;
        title.widget.close();
        title.widget.clear();
        title.input.cancel();
        title.cut_tip.press(None);
        title.cut_tip_allowed = true;
        if restore_focus && self.focus.is_focused(FIELD) {
            self.focus.blur();
            if let Some(id) = title.previous_focus {
                self.focus.focus(id);
            }
        }
        if restore_focus || !self.focus.is_focused(FIELD) {
            title.previous_focus = None;
        }
    }

    pub(super) fn title_search_settle(&mut self, cx: &mut Cx<'_, ()>) {
        if self.overlay()
            || self.view.drag_target.is_some()
            || self.view.title_search.area.is_none()
        {
            self.close_title_search(true);
        } else if self.view.title_search.widget.is_open() {
            self.view.title_search.update(&self.model);
            cx.request_redraw_all();
        }
    }

    pub(super) fn title_search_timer(&mut self, cx: &mut Cx<'_, ()>, name: &str) {
        if self.overlay() {
            return;
        }
        let title = &mut self.view.title_search;
        if name == search_bar::TIP_TIMER {
            if title.widget.is_open() && !title.input.menu_open() && title.cut_tip.tick(cx.now()) {
                cx.request_redraw_all();
            }
            return;
        }
        if let Some(area) = title.area {
            let outcome = title.widget.on_timer(cx, &mut title.input, area, name);
            self.title_search_outcome(cx, outcome);
        }
    }

    pub(crate) fn title_search_event(&mut self, cx: &mut Cx<'_, ()>, event: &Event) -> bool {
        let Some(area) = self
            .view
            .title_search
            .area
            .filter(|_| !self.overlay() && self.view.drag_target.is_none())
        else {
            return false;
        };
        if let Event::Key(k) = event
            && k.mods.ctrl
            && !k.mods.alt
            && !k.mods.shift
            && matches!(k.name, Some(KeyName::Char('k' | 'f')))
        {
            if !k.repeat {
                self.focus.key_used();
                self.open_title_search(cx);
            }
            return true;
        }
        // The search does not own a press already held by another control. Focus/PressLost
        // always reach the toolkit so it can cancel its own presses and edit menu.
        let focused = self.focus.is_focused(FIELD);
        let title = &mut self.view.title_search;
        // Enter and Escape while an input method composes are the IME's, as in the other fields:
        // Enter must not open the recent searches and Escape must not reach the page.
        if ime_owns_key(title.widget.field().field(), &title.input, focused, event) {
            return true;
        }
        let tip_was_shown = title.cut_tip.shown().is_some();
        match event {
            Event::Press { .. } => title
                .cut_tip
                .press(title.widget.cut_tooltip().map(|tip| tip.key)),
            Event::PointerMove { .. } => title.cut_tip_allowed = true,
            Event::PointerLeave | Event::PressLost { .. } => {
                title.cut_tip_allowed = false;
                title.cut_tip.hide();
            }
            Event::Key(key) => {
                if matches!(
                    key.name,
                    Some(KeyName::Up | KeyName::Down | KeyName::PageUp | KeyName::PageDown)
                ) {
                    title.cut_tip_allowed = true;
                }
                title.cut_tip.hide();
            }
            Event::Wheel { .. } => title.cut_tip.hide(),
            _ => {}
        }
        if tip_was_shown && title.cut_tip.shown().is_none() {
            cx.request_redraw_all();
        }
        let outcome = title
            .widget
            .input_event(cx, &mut title.input, area, focused, event);
        if matches!(event, Event::Focus(false)) {
            self.close_title_search(false);
        }
        if outcome == Outcome::Outside {
            self.close_title_search(true);
            if let Event::Press {
                x,
                y,
                button: Button::Left,
                ..
            } = event
            {
                if self.hit(*x, *y).is_some_and(|c| {
                    matches!(
                        c.role,
                        Role::Button
                            | Role::Link
                            | Role::Check(_)
                            | Role::Switch(_)
                            | Role::Tab(_)
                            | Role::Expander(_)
                            | Role::Segment { .. }
                            | Role::Combo { .. }
                    ) && !(c.id.0 == "Item" || c.id.0 == "Group")
                }) {
                    return false;
                }
                cx.forget_click();
                self.pressed = None;
                self.focus.pointer_used();
            }
            return true;
        }
        if outcome.taken() {
            match event {
                Event::Press { x, y, .. } => {
                    self.pointer = (*x, *y);
                    self.focus.pointer_used();
                    self.pressed = None;
                }
                Event::PointerMove { x, y } => {
                    self.pointer = (*x, *y);
                    cx.set_cursor(if area.contains(*x, *y) {
                        Cursor::Text
                    } else {
                        Cursor::Default
                    });
                }
                Event::Key(_) => self.focus.key_used(),
                _ => {}
            }
        }
        let taken = outcome.taken();
        self.title_search_outcome(cx, outcome);
        taken
    }

    fn title_search_outcome(&mut self, cx: &mut Cx<'_, ()>, outcome: Outcome) {
        match outcome {
            Outcome::Focus => self.open_title_search(cx),
            Outcome::Opened | Outcome::Edited => {
                if outcome == Outcome::Opened {
                    self.refresh_recent_searches();
                }
                if !self.focus.is_focused(FIELD) {
                    self.open_title_search(cx);
                }
                self.view.title_search.update(&self.model);
            }
            // The first Escape closes the list. Leave restores the previous stop.
            Outcome::Closed => self.close_title_search(false),
            Outcome::Leave => self.close_title_search(true),
            Outcome::Run { found, action } => self.run_search_result(cx, found, action),
            Outcome::Button(CLEAR) => {
                self.view.title_search.widget.clear();
                self.view.title_search.update(&self.model);
                cx.request_redraw_all();
            }
            Outcome::Button(SCAN_FOLDER) => {
                self.remember_search();
                self.close_title_search(true);
                if let Some(reason) = search_bar::flow_reason(&self.model).map(str::to_owned) {
                    self.toast(cx, &reason);
                } else {
                    self.activate(cx, id("ScanFolderButton"));
                }
            }
            _ => {}
        }
    }

    fn refresh_recent_searches(&mut self) {
        if let Some(worker) = &self.settings_worker {
            worker.send(SettingsWork::RefreshRecent);
        }
    }

    fn remember_search(&mut self) {
        let title = &mut self.view.title_search;
        if let Some(query) = title.query_to_remember() {
            if let Some(worker) = &self.settings_worker {
                worker.send(SettingsWork::Remember(query));
            } else {
                crate::prefs::remember_recent(&mut title.recent, query);
            }
        }
    }

    pub(super) fn clear_recent_searches(&mut self, cx: &mut Cx<'_, ()>) {
        if let Some(worker) = &self.settings_worker {
            worker.send(SettingsWork::ClearRecent);
        } else {
            self.toast(cx, "Could not clear recent searches.");
        }
    }

    fn run_search_result(&mut self, cx: &mut Cx<'_, ()>, found: u32, action: u32) {
        if self.overlay() || !self.view.title_search.widget.is_open() {
            return;
        }
        // Recheck against the current model instead of applying a stale action from a frame.
        self.view.title_search.update(&self.model);
        let title = &mut self.view.title_search;
        let Some(target) = title.target(found).cloned() else {
            return;
        };
        if !title.widget.results().iter().any(|r| {
            r.id == found && r.disabled.is_none() && r.actions.iter().any(|a| a.id == action)
        }) {
            return;
        }
        if let Target::Recent(text) = target {
            title.widget.field_mut().field_mut().set_text(&text);
            title.update(&self.model);
            cx.request_redraw_all();
            return;
        }
        self.remember_search();
        self.close_title_search(true);
        match target {
            Target::Page(page, _) => {
                self.go(page);
                self.focus.focus(nav_id(page.dest()));
            }
            Target::Setting(anchor) => {
                self.go(Page::Settings);
                self.view.settings_anchor = Some(anchor);
                self.focus.focus(nav_id(Dest::Settings));
            }
            Target::Program(program) => {
                // "Scan leftovers": the open review when it is this program's (mockup rev 4
                // `go|Uninstall|Leftovers review`), otherwise the forced scan behind its
                // acknowledgement ("Force remove…", `needScan`), which ticks nothing.
                let reviewed = self.model.flow.leftovers.phase() == LeftoversPhase::Review
                    && self.model.flow.leftovers.program_id() == Some(&program);
                if action == 1 && reviewed {
                    self.go(Page::Leftovers);
                } else {
                    self.go(Page::Programs);
                    let programs = &mut self.model.programs;
                    if action == 3 {
                        self.view.footprint = false;
                        programs.commit_sel();
                        let was_filtered = !programs.query.is_empty();
                        let requests = programs.page.make_visible(&program);
                        programs.take(requests);
                        if was_filtered && programs.query.is_empty() {
                            self.view.search.clear();
                        }
                        self.view.reveal_program = Some(program.clone());
                        self.focus.focus(LIST);
                    }
                    programs.inspect(&program);
                    if programs.page.current() == Some(&program) {
                        match action {
                            0 => self.ask_uninstall_shown(cx),
                            1 => self.ask_force(cx, false),
                            2 => {
                                if let Some(link) = &mut self.link {
                                    link.open_program_folder(program);
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            Target::Leftover(candidate) => {
                self.go(Page::Leftovers);
                let left = &mut self.model.flow.leftovers;
                if let Some(item) = left.item(&candidate) {
                    let group = left.group_named(&item.group_name);
                    if item.look == purge_ui_model::leftovers::Look::Weak {
                        left.set_show_weak(true);
                    }
                    if let Some(g) = group
                        && !left.groups()[g].expanded
                    {
                        left.toggle_expanded(g);
                    }
                    let calls = left.select(candidate);
                    self.model.flow.ltake(calls);
                    self.view.reveal_leftover = Some(candidate);
                    self.focus.focus(nav_id(Dest::Uninstall));
                }
            }
            Target::History(session) => {
                self.open_history_cleanup(session);
                self.focus.focus(nav_id(Dest::History));
                if action == 0 {
                    self.pages_activate(cx, "RestoreAll", 0);
                }
            }
            Target::Command(command) => self.run_search_command(cx, command),
            Target::Recent(_) => {}
        }
        self.view.page_dirty = true;
        cx.request_redraw_all();
    }

    pub(crate) fn run_search_command(&mut self, cx: &mut Cx<'_, ()>, command: u32) {
        match command {
            20 => {
                self.go(Page::Programs);
                self.ask_uninstall(cx);
            }
            21 => self.focus_filter(),
            22 => self.go(Page::Leftovers),
            23..=25 => {
                let theme = [ThemeChoice::Light, ThemeChoice::Dark, ThemeChoice::System]
                    [command as usize - 23];
                self.set_theme(cx, theme);
            }
            26..=28 => {
                self.go(Page::Programs);
                let command = [
                    ProgramCommand::OpenFolder,
                    ProgramCommand::Web,
                    ProgramCommand::Refresh,
                ][command as usize - 26];
                self.model.programs.command(command);
            }
            29 | 30 => {
                self.go(Page::Programs);
                let f = self.model.programs.view.filters;
                let (filter, on) = if command == 29 {
                    (Filter::PerUser, !f.only_per_user)
                } else {
                    (Filter::Bits32, !f.only_32)
                };
                self.model.programs.set_filter(filter, on);
                self.view.list.jump_top();
            }
            31 => self.set_theme(cx, ThemeChoice::Bold),
            32 => self.activate(cx, id("ScanFolderButton")),
            33 | 34 | 36 => {
                self.open_history_top();
                let name = match command {
                    33 => "ReviewButton",
                    34 => "CheckInterrupted",
                    _ => "EmptyQuarantineButton",
                };
                self.pages_activate(cx, name, 0);
            }
            35 => {
                self.go(Page::Programs);
                self.ask_force(cx, true);
            }
            38 => {
                self.go(Page::Settings);
                self.view.settings_anchor = Some(screens::Anchor::Records);
                self.activate(cx, id("RecordNowButton"));
            }
            _ => {}
        }
    }

    pub(super) fn title_search_request(
        &mut self,
        cx: &mut Cx<'_, ()>,
        req: &a11y::Request,
    ) -> bool {
        if self.overlay() {
            return false;
        }
        let node = req.node();
        let click = matches!(req, a11y::Request::Click(_));
        if node == a11y::id(&FIELD.author()) {
            match req {
                a11y::Request::Click(_) | a11y::Request::Focus(_) | a11y::Request::Expand(_) => {
                    self.open_title_search(cx)
                }
                a11y::Request::Collapse(_) => {
                    self.close_title_search(false);
                    cx.request_redraw_all();
                }
                a11y::Request::SetValue(_, value) => {
                    self.open_title_search(cx);
                    let title = &mut self.view.title_search;
                    title.widget.field_mut().field_mut().set_text(value);
                    title.update(&self.model);
                    cx.request_redraw_all();
                }
                _ => {}
            }
            return true;
        }
        let title = &self.view.title_search;
        if !title.widget.is_open() {
            return false;
        }
        if let Some((found, index)) = a11y::search_entry(AUTHOR, &title.widget, node) {
            if click
                && let Some(action) = title
                    .widget
                    .results()
                    .iter()
                    .find(|row| row.id == found)
                    .and_then(|row| row.actions.get(index.unwrap_or(0)))
            {
                self.run_search_result(cx, found, action.id);
            }
            return true;
        }
        if let Some(empty) = title.widget.empty() {
            for (i, (button, _)) in empty.buttons.iter().enumerate() {
                if node == a11y::id(&format!("{AUTHOR}Button{i}")) {
                    if click {
                        self.title_search_outcome(cx, Outcome::Button(*button));
                    }
                    return true;
                }
            }
        }
        false
    }
}
