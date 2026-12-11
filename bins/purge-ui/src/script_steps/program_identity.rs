//! Regression walks that deliver inventory updates between a frame and its input.

use super::{LIST, NONE, SHIFT, Step, click_row_adding, confirming, run_search_action, want};
use crate::app::PurgeApp;
use crate::model::{Page, Programs, SortKey, Tab};
use mdshared_ui::a11y::{self, accesskit};
use mdshared_ui::host::{App, Cx, Event};
use mdshared_ui::keys::KeyName;
use purge_model::{InstallScope, ProgramId, View};
use purge_rpc::methods::{ProgramPatch, ProgramRow, ProgramSize};
use purge_ui_model::programs::{EngineState, ProgramEntry, ProgramsRequest};

const A: &str = "Identity Alfa";
const B: &str = "Identity Bravo";
const C: &str = "Identity Charlie";
const D: &str = "Identity Delta";
const DOCKER: &str = "Docker Desktop";

fn id(name: &str) -> ProgramId {
    ProgramId::machine(View::K64, name).unwrap()
}

fn entry(name: &str, command: Option<String>) -> ProgramEntry {
    let mut entry = ProgramEntry::from_row(&ProgramRow {
        program_id: id(name),
        name: name.into(),
        publisher: None,
        version: None,
        scope: InstallScope::Machine,
        size_bytes: None,
        install_time: None,
    });
    entry.entry.uninstall_string = command;
    entry
}

fn inventory(pr: &mut Programs, names: &[&str]) -> Option<u64> {
    let entries = names
        .iter()
        .map(|&name| entry(name, Some(format!("{name}-uninstall"))))
        .collect();
    let generation = pr
        .page
        .on_list(Ok(entries))
        .into_iter()
        .find_map(|req| match req {
            ProgramsRequest::Sizes { generation, .. } => Some(generation),
            _ => None,
        });
    // The fixture has no backing inventory in the sample engine.
    pr.sync();
    generation
}

fn filter_out_a(pr: &mut Programs) {
    pr.page.on_late_patches(&[ProgramPatch {
        program_id: id(A),
        installer: None,
        product_code: None,
        bundle: None,
        appx: None,
        system_component: Some(true),
        unnamed: None,
        parent_key: None,
    }]);
    pr.sync();
}

fn sizes(pr: &mut Programs, generation: u64, a: u64, b: u64) {
    pr.page.on_sizes(
        generation,
        &[
            ProgramSize {
                program_id: id(A),
                bytes: Some(a),
            },
            ProgramSize {
                program_id: id(B),
                bytes: Some(b),
            },
        ],
    );
}

fn set_ticks(pr: &mut Programs, names: &[&str]) {
    let rows: Vec<_> = names
        .iter()
        .map(|name| pr.row_of(&id(name)).unwrap())
        .collect();
    pr.with_sel(|s| {
        s.clear();
        for row in rows {
            s.toggle(row);
        }
    });
}

fn ticks_are(pr: &Programs, names: &[&str]) -> bool {
    let ticked = pr.page.ticked();
    names.len() == ticked.len() && names.iter().all(|name| ticked.contains(&id(name)))
}

fn ready_list(app: &mut PurgeApp) {
    app.go(Page::Programs);
    app.view.footprint = false;
    app.view.list.jump_top();
    // These fixtures click the Details header. Start there regardless of where a
    // preceding walk left the pane.
    app.view.details_scroll = Default::default();
    app.view.page_dirty = true;
    app.model.programs.clear_filters();
    app.view.search.clear();
}

fn show_components(app: &mut PurgeApp) {
    ready_list(app);
    // The preceding search walk leaves a sample scan pending. Start after the explanation.
    app.model.flow = crate::flow::Flow::new();
    app.model.flow.elevation.explained = true;
    let pr = &mut app.model.programs;
    // The sample list carries the basic ARP row. Supply the command from its sample record.
    let docker = id(DOCKER);
    let sample = purge_client::sample::sample_entry(&docker).expect("Docker Desktop sample entry");
    let entries = pr
        .page
        .rows()
        .iter()
        .map(|row| {
            let mut entry = row.entry().clone();
            if row.id() == &docker {
                entry
                    .entry
                    .uninstall_string
                    .clone_from(&sample.uninstall_string);
            }
            entry
        })
        .collect();
    pr.page.on_list(Ok(entries));
    pr.sync();
    pr.set_tab(Tab::Components);
}

fn painted_presses(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) -> Result<(), String> {
    let generation = app.note.parse().map_err(|_| "no size generation")?;
    let list = &app.view.list;
    want(
        list.painted.first() == Some(&id(A)) && list.painted.get(1) == Some(&id(B)),
        "the frame did not paint A before B",
    )?;
    let row = list.rows().rect(list.area, 0);
    let name = app.view.table.cell(row, 2).cx();
    let tick = app.view.table.cell(row, 0).cx();
    want(
        list.area.contains(name, row.cy()),
        "A's painted row is clipped",
    )?;
    let pr = &mut app.model.programs;
    sizes(pr, generation, 4_000_000, 8_000_000);
    pr.page.on_sizes_done(generation, Ok(()));
    pr.sync();
    want(
        pr.row_of(&id(B)) == Some(0),
        "size completion did not move B above A",
    )?;

    let mut failures = Vec::new();
    for (label, x, before, after) in [
        ("name", name, &[][..], &[A][..]),
        ("checkbox", tick, &[][..], &[A][..]),
        (
            "name with multiple ticks",
            name,
            &[C, D][..],
            &[A, C, D][..],
        ),
        (
            "checkbox with multiple ticks",
            tick,
            &[A, C, D][..],
            &[C, D][..],
        ),
    ] {
        set_ticks(&mut app.model.programs, before);
        app.model.programs.inspect(&id(B));
        app.click_at(cx, x, row.cy());
        let pr = &app.model.programs;
        if !ticks_are(pr, after) || pr.page.current() != Some(&id(A)) {
            failures.push(format!(
                "{label} hit {:?}, ticks {:?}",
                pr.page.current(),
                pr.page.ticked()
            ));
        }
    }

    set_ticks(&mut app.model.programs, &[C, D]);
    app.model.programs.inspect(&id(B));
    app.fake_mods = Some(SHIFT);
    app.click_at(cx, name, row.cy());
    app.fake_mods = None;
    if !ticks_are(&app.model.programs, &[C, D]) || app.model.programs.page.current() != Some(&id(B))
    {
        failures.push("Shift applied a range after the displayed order changed".into());
    }

    filter_out_a(&mut app.model.programs);
    want(
        app.model.programs.row_of(&id(A)).is_none(),
        "A is still shown",
    )?;
    for before in [&[][..], &[C, D][..]] {
        for (label, x) in [("name", name), ("checkbox", tick)] {
            set_ticks(&mut app.model.programs, before);
            app.model.programs.inspect(&id(B));
            app.click_at(cx, x, row.cy());
            let pr = &app.model.programs;
            if !ticks_are(pr, before) || pr.page.current() != Some(&id(B)) {
                failures.push(format!(
                    "filtered {label} with {before:?} changed the selection or details"
                ));
            }
        }
    }
    want(failures.is_empty(), failures.join("; "))
}

/// Read the tree's actual row and checkbox IDs by label and containment.
pub(super) fn nodes(app: &PurgeApp, name: &str) -> Option<(accesskit::NodeId, accesskit::NodeId)> {
    app.ctl(LIST)?;
    let mut tree = a11y::Tree::new(a11y::id("PurgeWindow"));
    tree.begin();
    let focus = app.build_tree(&mut tree, "Purge", 1.0);
    let update = tree.end(focus);
    let label = format!("Select {name}");
    let (tick, _) = update.nodes.iter().find(|(_, node)| {
        node.role() == accesskit::Role::CheckBox && node.label() == Some(label.as_str())
    })?;
    let (row, _) = update.nodes.iter().find(|(_, node)| {
        node.role() == accesskit::Role::ListBoxOption && node.children().contains(tick)
    })?;
    Some((*row, *tick))
}

/// AccessKit carries UIA Select and checkbox Toggle as Click on their respective nodes.
fn invoke(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, node: accesskit::NodeId) {
    request(app, cx, node, accesskit::Action::Click);
}

fn request(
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

fn automation_refresh(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) -> Result<(), String> {
    inventory(&mut app.model.programs, &[A, B]);
    set_ticks(&mut app.model.programs, &[]);
    let a = nodes(app, A).ok_or("A's nodes are missing before refresh")?;
    let b = nodes(app, B).ok_or("B's nodes are missing before refresh")?;
    inventory(&mut app.model.programs, &[B]);
    let new_b = nodes(app, B).ok_or("B's nodes are missing after refresh")?;
    let mut failures = Vec::new();
    for (action, node) in [("Select", a.0), ("Toggle", a.1)] {
        set_ticks(&mut app.model.programs, &[]);
        invoke(app, cx, node);
        if !ticks_are(&app.model.programs, &[]) {
            failures.push(format!("A's old {action} ticked B"));
        }
    }
    if new_b != b {
        failures.push("B's IDs changed when B moved to index 0".into());
    }

    app.focus_filter();
    let focus = app.focus.focused();
    let cursor = app.model.programs.sel.cursor();
    request(app, cx, a.0, accesskit::Action::Focus);
    if app.focus.focused() != focus || app.model.programs.sel.cursor() != cursor {
        failures.push("A's old Focus moved focus or the cursor".into());
    }
    request(app, cx, b.0, accesskit::Action::Focus);
    if !app.focus.is_focused(LIST) || app.model.programs.sel.cursor() != Some(0) {
        failures.push("B's original Focus failed".into());
    }

    // Give B a viewport short enough that revealing its row changes the scroll target.
    let area = app.view.list.area;
    app.view.list.area.h = app.view.list.row_h;
    app.view.list.jump_top();
    request(app, cx, a.0, accesskit::Action::ScrollIntoView);
    if app.view.list.scroll.target() != 0.0 {
        failures.push("A's old ScrollIntoView scrolled to B".into());
    }
    app.view.list.jump_top();
    request(app, cx, b.0, accesskit::Action::ScrollIntoView);
    if app.view.list.scroll.target() <= 0.0 {
        failures.push("B's original ScrollIntoView failed".into());
    }
    app.view.list.area = area;
    app.view.list.jump_top();

    set_ticks(&mut app.model.programs, &[]);
    invoke(app, cx, b.0);
    if !ticks_are(&app.model.programs, &[B]) {
        failures.push("B's original Select failed".into());
    }
    set_ticks(&mut app.model.programs, &[B]);
    invoke(app, cx, b.1);
    if !ticks_are(&app.model.programs, &[]) {
        failures.push("B's original Toggle failed".into());
    }
    set_ticks(&mut app.model.programs, &[B]);
    app.model.programs.set_query("no matching program");
    for node in [b.0, b.1] {
        invoke(app, cx, node);
    }
    if !ticks_are(&app.model.programs, &[B]) || app.model.programs.page.current().is_some() {
        failures.push("an action reached a filtered program".into());
    }
    want(failures.is_empty(), failures.join("; "))
}

fn select_menu_row(app: &mut PurgeApp, label: &str) -> Result<(), String> {
    let pm = app.view.menu.as_mut().ok_or("More did not open")?;
    let row = pm
        .menu
        .items
        .iter()
        .position(|i| i.label == label)
        .ok_or("no menu item")?;
    want(pm.menu.highlight(row), format!("{label} is disabled"))
}

fn copy_from_other_tab(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) -> Result<(), String> {
    let pr = &app.model.programs;
    let details = pr
        .view
        .details
        .as_ref()
        .ok_or("no details after cancelling Uninstall")?;
    want(
        pr.tab == Tab::Components
            && pr.row_of(&details.program_id).is_none()
            && details.name == DOCKER
            && app.view.painted_details.as_ref() == Some(&details.program_id),
        "Docker Desktop was not painted in Details while absent from the Components list",
    )?;
    let command = details.uninstall_command.clone();
    let sample =
        purge_client::sample::sample_entry(&id(DOCKER)).expect("Docker Desktop sample entry");
    want(
        sample.uninstall_string.as_deref() == Some(command.as_str()),
        "Details does not show Docker Desktop's sample uninstall command",
    )?;
    app.script_copied_command = None;
    app.click(cx, crate::screens::DMORE);
    select_menu_row(app, "Copy uninstall command")?;
    app.press_key(cx, KeyName::Enter, NONE);
    want(
        app.script_copied_command.as_ref() == Some(&command),
        "Copy did not capture Docker Desktop's uninstall command",
    )
}

fn paint_before_refresh(app: &mut PurgeApp, _: &mut Cx<'_, ()>) {
    ready_list(app);
    let pr = &mut app.model.programs;
    pr.restore_sort(SortKey::Name, false);
    inventory(pr, &[A, B, C]);
    set_ticks(pr, &[]);
    pr.sel.reset();
    pr.inspect(&id(B));
    app.focus.focus(LIST);
}

fn refresh_same_indices(app: &mut PurgeApp) -> Result<(), String> {
    let pr = &mut app.model.programs;
    let before = pr.rows.clone();
    inventory(pr, &[B, C, D]);
    want(
        before == pr.rows && pr.rows == [0, 1, 2],
        "the fixture changed the inventory indices instead of replacing their identities",
    )
}

fn checkbox_focus(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) -> Result<(), String> {
    ready_list(app);
    inventory(&mut app.model.programs, &[A, B]);
    set_ticks(&mut app.model.programs, &[]);
    app.model.programs.inspect(&id(B));
    let (_, tick) = nodes(app, A).ok_or("A's checkbox node is missing")?;
    app.focus_filter();
    request(app, cx, tick, accesskit::Action::Focus);
    let pr = &app.model.programs;
    let mut failures = Vec::new();
    if !app.focus.is_focused(LIST) || pr.sel.cursor() != pr.row_of(&id(A)) || !ticks_are(pr, &[]) {
        failures.push(
            "Focus on A's shown checkbox did not move the list cursor to A without ticking it",
        );
    }

    for removed in [false, true] {
        if removed {
            inventory(&mut app.model.programs, &[B]);
        } else {
            filter_out_a(&mut app.model.programs);
        }
        app.model.programs.inspect(&id(B));
        app.focus_filter();
        let focus = app.focus.focused();
        let cursor = app.model.programs.sel.cursor();
        request(app, cx, tick, accesskit::Action::Focus);
        if app.focus.focused() != focus || app.model.programs.sel.cursor() != cursor {
            failures.push(if removed {
                "Focus on A's removed checkbox changed the focus or cursor"
            } else {
                "Focus on A's filtered checkbox changed the focus or cursor"
            });
        }
    }
    want(failures.is_empty(), failures.join("; "))
}

fn copy_after_details_change(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) -> Result<(), String> {
    let more = crate::screens::DMORE;
    let mut failures = Vec::new();
    for (description, command, loading, expected) in [
        (
            "replaced",
            Some("new-uninstall"),
            false,
            Some("new-uninstall"),
        ),
        ("absent", None, false, None),
        ("empty", Some(""), false, None),
        ("loading", Some("new-uninstall"), true, None),
    ] {
        inventory(&mut app.model.programs, &[A, B]);
        app.model.programs.inspect(&id(A));
        app.script_copied_command = None;
        app.view.toast = None;
        app.click(cx, more);
        select_menu_row(app, "Copy uninstall command")?;

        let pr = &mut app.model.programs;
        if loading {
            // Leave the sample row reading, with a details request that this fixture owns.
            pr.page.set_engine(EngineState {
                live: true,
                can_change_pc: false,
            });
        }
        pr.page.on_list(Ok(vec![
            entry(A, command.map(str::to_owned)),
            entry(B, Some("bravo-uninstall".to_owned())),
        ]));
        if loading {
            pr.page.set_engine(EngineState::default());
        }
        pr.sync();
        want(
            pr.page.current() == Some(&id(A)),
            "the fixture changed the inspected program",
        )?;
        app.press_key(cx, KeyName::Enter, NONE);

        let copied = app.script_copied_command.as_deref();
        let toasted = app
            .view
            .toast
            .as_ref()
            .is_some_and(|t| t.text == "Uninstall command copied");
        if copied != expected || toasted != expected.is_some() {
            failures.push(format!(
                "{description} command copied {copied:?}, success toast {toasted}"
            ));
        }
    }
    inventory(&mut app.model.programs, &[A, B]);
    set_ticks(&mut app.model.programs, &[B]);
    app.model.programs.inspect(&id(A));
    want(failures.is_empty(), failures.join("; "))
}

fn detail_more(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) -> Result<(), String> {
    let more = crate::screens::DMORE;
    app.script_copied_command = None;
    app.click(cx, more);
    select_menu_row(app, "Copy uninstall command")?;
    app.press_key(cx, KeyName::Enter, NONE);
    want(
        app.script_copied_command.as_deref() == Some("Identity Alfa-uninstall"),
        "Copy did not address the inspected program while A was shown",
    )?;
    app.script_web_search = None;
    app.click(cx, more);
    select_menu_row(app, "Look up on the web")?;
    app.press_key(cx, KeyName::Enter, NONE);
    want(
        app.script_web_search
            .as_ref()
            .is_some_and(|url| url.ends_with("Identity%20Alfa")),
        "Web search did not use the inspected program while A was shown",
    )?;

    let mut failures = Vec::new();
    for label in [
        "Copy uninstall command",
        "Look up on the web",
        "Force remove…",
    ] {
        inventory(&mut app.model.programs, &[A, B]);
        set_ticks(&mut app.model.programs, &[B]);
        app.model.programs.inspect(&id(A));
        app.script_copied_command = None;
        app.script_web_search = None;
        app.click(cx, more);
        select_menu_row(app, label)?;
        filter_out_a(&mut app.model.programs);
        let pr = &app.model.programs;
        want(
            pr.row_of(&id(A)).is_none() && pr.page.current() == Some(&id(B)) && ticks_are(pr, &[B]),
            "the late patch did not replace inspected A with ticked B",
        )?;
        app.press_key(cx, KeyName::Enter, NONE);
        if app.view.menu.is_some() {
            failures.push(format!("stale {label} left More open"));
        }
        if let Some(command) = &app.script_copied_command {
            failures.push(format!("stale Copy would write {command:?}"));
        }
        if let Some(url) = &app.script_web_search {
            failures.push(format!("stale web search would open {url:?}"));
        }
        if app.model.flow.force.is_some() {
            failures.push("stale Force opened a confirmation after B replaced A".into());
        }
    }
    want(failures.is_empty(), failures.join("; "))
}

fn row_context_menu(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) -> Result<(), String> {
    use crate::view::MenuKind;
    use mdshared_ui::host::Button;

    let row = app.model.programs.row_of(&id(C)).ok_or("missing Charlie")?;
    let bounds = app.view.list.rows().rect(app.view.list.area, row);
    let mut signature = None;
    for trigger in 0..3 {
        match trigger {
            0 => super::press_at(app, cx, bounds.cx(), bounds.cy(), Button::Right),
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
            .ok_or("no Programs row context menu")?;
        want(
            menu.kind == MenuKind::DetailMore && menu.program.as_ref() == Some(&id(C)),
            "the menu must target Charlie",
        )?;
        let items = menu
            .menu
            .items
            .iter()
            .map(|item| (item.id, item.label.clone(), item.enabled))
            .collect::<Vec<_>>();
        if let Some(first) = &signature {
            want(
                *first == items,
                "all three routes must give the same commands",
            )?;
        } else {
            signature = Some(items);
        }
        want(
            ticks_are(&app.model.programs, &[A, B]),
            "the context menu changed ticks",
        )?;
        if trigger == 0 {
            app.script_copied_command = None;
            select_menu_row(app, "Copy uninstall command")?;
            app.press_key(cx, KeyName::Enter, NONE);
            want(
                app.script_copied_command.as_deref() == Some("Identity Charlie-uninstall"),
                "Copy did not use Charlie's uninstall command",
            )?;
        } else {
            app.press_key(cx, KeyName::Escape, NONE);
        }
        want(
            app.view.menu.is_none()
                && app.focus.is_focused(LIST)
                && app.model.programs.sel.cursor() == Some(row),
            "closing the menu must restore focus to Charlie",
        )?;
    }
    want(
        ticks_are(&app.model.programs, &[A, B]),
        "the menu commands changed ticks",
    )?;
    let field = app
        .ctl(crate::ui::id("SearchBox"))
        .ok_or("no Programs filter field")?
        .rect;
    super::press_at(app, cx, field.cx(), field.cy(), Button::Right);
    want(
        app.view.menu.is_none() && app.view.search_input.menu_open(),
        "the field edit menu lost precedence",
    )?;
    app.press_key(cx, KeyName::Escape, NONE);
    Ok(())
}

pub(super) fn steps() -> [Step; 20] {
    [
        Step {
            name: "program-identity-show-components",
            act: |app, _| show_components(app),
            check: |app| {
                want(
                    app.model.programs.tab == Tab::Components,
                    "not on Components",
                )
                .map(|()| "Components is active".into())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "program-identity-uninstall-from-another-tab",
            act: |app, cx| run_search_action(app, cx, "docker desktop", 0, "Uninstall…"),
            check: |app| confirming(app, DOCKER),
            settle: 4500,
            early: true,
        },
        Step {
            name: "program-identity-cancel-off-tab-uninstall",
            act: |app, cx| {
                app.press_key(cx, KeyName::Escape, NONE);
                app.go(Page::Programs);
            },
            check: |app| {
                want(
                    app.model.page == Page::Programs && !app.model.flow.dialog_open(),
                    "the Uninstall confirmation did not return to Programs",
                )
                .map(|()| "cancelled before running".into())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "program-identity-more-copies-off-tab-command",
            act: |app, cx| app.note = copy_from_other_tab(app, cx).err().unwrap_or_default(),
            check: |app| {
                want(app.note.is_empty(), &app.note).map(|()| {
                    "More copied Docker Desktop's command from Details on Components".into()
                })
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "program-identity-paint-a-before-b",
            act: |app, _| {
                ready_list(app);
                let pr = &mut app.model.programs;
                let generation = inventory(pr, &[A, B, C, D]).unwrap();
                pr.restore_sort(SortKey::Size, true);
                sizes(pr, generation, 8_000_000, 4_000_000);
                pr.sync();
                app.note = generation.to_string();
            },
            check: |app| {
                want(
                    app.view.list.painted.first() == Some(&id(A)),
                    "A was not painted first",
                )
                .map(|()| "A is above B".into())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "program-identity-shift-range",
            act: |app, cx| {
                set_ticks(&mut app.model.programs, &[D]);
                click_row_adding(app, cx, 0);
                app.fake_mods = Some(SHIFT);
                click_row_adding(app, cx, 2);
                app.fake_mods = None;
            },
            check: |app| {
                let pr = &app.model.programs;
                want(
                    ticks_are(pr, &[A, B, C, D]) && pr.page.current() == Some(&id(C)),
                    format!(
                        "Shift range left {:?} with {:?} inspected",
                        pr.page.ticked(),
                        pr.page.current()
                    ),
                )
                .map(|()| "Shift added A through C and kept D ticked".into())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "program-identity-painted-presses",
            act: |app, cx| app.note = painted_presses(app, cx).err().unwrap_or_default(),
            check: |app| {
                want(app.note.is_empty(), &app.note).map(|()| {
                    "name, checkbox, multiple ticks, filtered target and stale Shift range".into()
                })
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "program-identity-automation-refresh",
            act: |app, cx| app.note = automation_refresh(app, cx).err().unwrap_or_default(),
            check: |app| {
                want(app.note.is_empty(), &app.note).map(|()| {
                    "stale Select, Toggle, Focus and ScrollIntoView did nothing; B kept both IDs".into()
                })
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "program-identity-paint-before-cursor-refresh",
            act: paint_before_refresh,
            check: |app| {
                want(
                    app.view.list.painted == [id(A), id(B), id(C)]
                        && app.view.painted_details == Some(id(B))
                        && ticks_are(&app.model.programs, &[]),
                    "B was not painted in Details with no ticks",
                )
                .map(|()| "B is inspected with no ticks".into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "program-identity-refresh-before-space",
            act: |app, _| app.note = refresh_same_indices(app).err().unwrap_or_default(),
            check: |app| {
                want(app.note.is_empty(), &app.note)?;
                want(
                    app.view.list.painted == [id(B), id(C), id(D)]
                        && app.view.painted_details == Some(id(B)),
                    "the refreshed rows or B's details did not paint",
                )?;
                Ok("the same indices now display B, C and D".into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "program-identity-refresh-space",
            act: |app, cx| app.press_key(cx, KeyName::Space, NONE),
            check: |app| {
                want(
                    ticks_are(&app.model.programs, &[B]),
                    format!("Space ticked {:?}", app.model.programs.page.ticked()),
                )
                .map(|()| "Space ticked the inspected program B after refresh".into())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "program-identity-paint-before-anchor-refresh",
            act: paint_before_refresh,
            check: |app| {
                want(
                    app.view.list.painted == [id(A), id(B), id(C)],
                    "the three original rows did not paint",
                )
                .map(|()| "A, B and C are on screen".into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "program-identity-refresh-after-anchor-click",
            act: |app, cx| {
                click_row_adding(app, cx, 1);
                click_row_adding(app, cx, 1);
                app.press_key(cx, KeyName::Down, NONE);
                let pr = &app.model.programs;
                app.note = want(
                    ticks_are(pr, &[]) && pr.sel.anchor() == Some(1) && pr.sel.cursor() == Some(2),
                    "B was not the click anchor with the cursor separately on C",
                )
                .and_then(|()| refresh_same_indices(app))
                .err()
                .unwrap_or_default();
            },
            check: |app| {
                want(app.note.is_empty(), &app.note)?;
                want(
                    app.view.list.painted == [id(B), id(C), id(D)],
                    "B, C and D did not paint",
                )?;
                Ok("B was the click anchor before the refresh".into())
            },
            settle: 400,
            early: false,
        },
        Step {
            name: "program-identity-refresh-shift-anchor",
            act: |app, cx| {
                app.fake_mods = Some(SHIFT);
                click_row_adding(app, cx, 2);
                app.fake_mods = None;
            },
            check: |app| {
                want(
                    ticks_are(&app.model.programs, &[B, C, D]),
                    format!("Shift-click ticked {:?}", app.model.programs.page.ticked()),
                )
                .map(|()| "Shift-click ranged from the last clicked program B through D".into())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "program-identity-checkbox-focus",
            act: |app, cx| app.note = checkbox_focus(app, cx).err().unwrap_or_default(),
            check: |app| {
                want(app.note.is_empty(), &app.note).map(|()| {
                    "checkbox Focus moved the cursor only while the program was shown".into()
                })
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "program-identity-paint-details",
            act: |app, _| {
                ready_list(app);
                let pr = &mut app.model.programs;
                inventory(pr, &[A, B]);
                set_ticks(pr, &[B]);
                pr.inspect(&id(A));
            },
            check: |app| {
                want(
                    app.view.painted_details == Some(id(A)),
                    "A's details did not paint",
                )
                .map(|()| "ticked B, inspected A".into())
            },
            settle: 500,
            early: false,
        },
        Step {
            name: "program-identity-copy-after-details-change",
            act: |app, cx| app.note = copy_after_details_change(app, cx).err().unwrap_or_default(),
            check: |app| {
                want(app.note.is_empty(), &app.note)
                .map(|()| "Copy used the replacement command; empty, absent and loading values did nothing".into())
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "program-identity-detail-more",
            act: |app, cx| app.note = detail_more(app, cx).err().unwrap_or_default(),
            check: |app| {
                want(app.note.is_empty(), &app.note).map(|()| {
                    "stale Copy, Web and Force closed the popup without acting on B".into()
                })
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "program-context-fixture",
            act: |app, _| {
                ready_list(app);
                inventory(&mut app.model.programs, &[A, B, C]);
                set_ticks(&mut app.model.programs, &[A, B]);
                app.model.programs.inspect(&id(B));
                if let Some(row) = app.model.programs.row_of(&id(C)) {
                    app.view.list.jump_reveal(row);
                }
            },
            check: |app| {
                want(
                    app.view.painted_details.as_ref() == Some(&id(B)),
                    "Bravo is inspected",
                )?;
                Ok("Alfa and Bravo are ticked".into())
            },
            settle: 350,
            early: false,
        },
        Step {
            name: "program-row-context-menu",
            act: |app, cx| app.note = row_context_menu(app, cx).err().unwrap_or_default(),
            check: |app| {
                want(app.note.is_empty(), &app.note)?;
                Ok("pointer, Menu and Shift+F10 used Charlie and preserved ticks".into())
            },
            settle: 250,
            early: false,
        },
    ]
}
