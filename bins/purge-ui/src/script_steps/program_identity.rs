//! Regression walks that deliver inventory updates between a frame and its input.

use super::{LIST, NONE, SHIFT, Step, want};
use crate::app::PurgeApp;
use crate::model::{Page, Programs, SortKey};
use mdshared_ui::a11y::{self, accesskit};
use mdshared_ui::host::{App, Cx, Event};
use mdshared_ui::keys::KeyName;
use purge_model::{InstallScope, ProgramId, View};
use purge_rpc::methods::{ProgramPatch, ProgramRow, ProgramSize};
use purge_ui_model::programs::{ProgramEntry, ProgramsRequest};

const A: &str = "Identity Alfa";
const B: &str = "Identity Bravo";
const C: &str = "Identity Charlie";
const D: &str = "Identity Delta";

fn id(name: &str) -> ProgramId {
    ProgramId::machine(View::K64, name).unwrap()
}

fn inventory(pr: &mut Programs, names: &[&str]) -> Option<u64> {
    let entries = names
        .iter()
        .map(|&name| {
            let mut entry = ProgramEntry::from_row(&ProgramRow {
                program_id: id(name),
                name: name.into(),
                publisher: None,
                version: None,
                scope: InstallScope::Machine,
                size_bytes: None,
                install_time: None,
            });
            entry.entry.uninstall_string = Some(format!("{name}-uninstall"));
            entry
        })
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
    app.view.page_dirty = true;
    app.model.programs.clear_filters();
    app.view.search.clear();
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
    app.event(
        cx,
        Event::Action(accesskit::ActionRequest {
            action: accesskit::Action::Click,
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

    let mut failures = Vec::new();
    for label in ["Copy uninstall command", "Force remove…"] {
        inventory(&mut app.model.programs, &[A, B]);
        set_ticks(&mut app.model.programs, &[B]);
        app.model.programs.inspect(&id(A));
        app.script_copied_command = None;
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
        if app.model.flow.force.is_some() {
            failures.push("stale Force opened a confirmation after B replaced A".into());
        }
    }
    want(failures.is_empty(), failures.join("; "))
}

pub(super) fn steps() -> [Step; 5] {
    [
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
                    "removed A's nodes did nothing; B kept both IDs after moving to index 0".into()
                })
            },
            settle: 300,
            early: false,
        },
        Step {
            name: "program-identity-paint-details",
            act: |app, _| {
                ready_list(app);
                // The preceding search walk deliberately leaves a sample scan pending.
                app.model.flow = crate::flow::Flow::new();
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
            name: "program-identity-detail-more",
            act: |app, cx| app.note = detail_more(app, cx).err().unwrap_or_default(),
            check: |app| {
                want(app.note.is_empty(), &app.note).map(|()| {
                    "stale Copy and Force both closed the popup without acting on B".into()
                })
            },
            settle: 300,
            early: false,
        },
    ]
}
