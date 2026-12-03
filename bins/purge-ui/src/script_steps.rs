//! The steps of `--script`: what is done and what is checked, in order.

use std::collections::HashSet;

use mdshared_ui::a11y::{self, accesskit};
use mdshared_ui::host::{App, Button, Cx, Event};
use mdshared_ui::keys::KeyName;

use mdshared_app::backdrop::Backdrop;

use crate::app::PurgeApp;
use crate::look::{Choice, Design, Preset, ThemeChoice, Transition};
use purge_ui_model::leftovers::{GroupKind, LeftoverItem, LeftoversPhase, text as ltext};

use crate::model::{Page, SortKey, Tab};
use crate::script::{CTRL, NONE, SHIFT, Step};
use crate::ui::{Id, Role, id};

const LIST: Id = Id("ProgramList", 0);

/// B1's long command: the interactive one, and with " /SILENT" the quiet one.
const LONG_COMMAND: &str = r#""C:\Program Files (x86)\Some Vendor\Some Application\unins000.exe""#;

/// The confirmation's command as the last frame declared it: its whole text, and its height.
fn shown_command(app: &PurgeApp) -> (String, f32) {
    app.ctl(id("CommandText"))
        .map(|c| (c.label.clone(), c.rect.h))
        .unwrap_or_default()
}

fn nothing(_: &mut PurgeApp, _: &mut Cx<'_, ()>) {}

fn ok(_: &PurgeApp) -> Result<String, String> {
    Ok("drawn".to_string())
}

fn want(cond: bool, what: impl Into<String>) -> Result<(), String> {
    if cond { Ok(()) } else { Err(what.into()) }
}

fn has_id(app: &PurgeApp, i: Id) -> Result<(), String> {
    want(app.ctl(i).is_some(), format!("no control {}", i.author()))
}

fn has(app: &PurgeApp, name: &'static str) -> Result<(), String> {
    want(app.ctl(id(name)).is_some(), format!("no control {name}"))
}

/// The middle of row `row` of the programs list, as the last frame drew it.
fn row_middle(app: &PurgeApp, row: usize) -> (f32, f32) {
    let l = &app.view.list;
    let r = l.rows().rect(l.area, row);
    (r.x + 220.0, r.cy())
}

/// A press of `button` at `x, y` after a move there, as the host sends it.
fn press_at(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, x: f32, y: f32, button: Button) {
    app.event(cx, Event::PointerMove { x, y });
    app.event(
        cx,
        Event::Press {
            x,
            y,
            button,
            clicks: 1,
        },
    );
}

fn release_at(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, x: f32, y: f32) {
    app.event(
        cx,
        Event::Release {
            x,
            y,
            button: Button::Left,
        },
    );
}

/// The window loses the focus and gets it back: what was held is let go, and a run of clicks
/// ends, so the next press is a single click whatever the step before pressed.
fn refocus(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
    app.event(cx, Event::Focus(false));
    app.event(cx, Event::Focus(true));
}

/// Replaces the search field's text by typing, with the keyboard in it.
fn retype_search(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, text: &str) {
    app.press_key(cx, KeyName::Char('f'), CTRL);
    app.press_key(cx, KeyName::Char('a'), CTRL);
    app.type_text(cx, text);
}

/// The search field's text and its selection.
fn search_said(app: &PurgeApp) -> (String, String) {
    (
        app.view.search.text().to_string(),
        app.view.search.selected_text().to_string(),
    )
}

/// A query far too long for the search field, for its edge scroll.
const LONG_QUERY: &str = "a query far too long for the search field so that its start scrolls out of \
                          sight on the left and a drag past the left end has to bring it back again";

/// Selects `row` alone: the selection is emptied, then the row is clicked. A click adds to the
/// selection (2026-12-02), and most steps want one program picked, as a first click picks it.
fn click_row(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, row: usize) {
    app.model.programs.sel.clear();
    click_row_adding(app, cx, row);
}

/// A plain click on `row`, as the user makes it: the row joins the selection, or leaves it when
/// it was in.
fn click_row_adding(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, row: usize) {
    let (x, y) = row_middle(app, row);
    app.click_at(cx, x, y);
}

/// Presses Tab until the focus comes round again, and returns the controls it stopped on.
fn tab_round(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, shift: bool) -> Vec<Id> {
    let mut seen = Vec::new();
    for _ in 0..200 {
        let mods = if shift { SHIFT } else { NONE };
        app.press_key(cx, KeyName::Tab, mods);
        match app.focus.focused() {
            Some(f) if seen.contains(&f) => break,
            Some(f) => seen.push(f),
            None => break,
        }
    }
    seen
}

fn focusable(app: &PurgeApp, modal: bool) -> HashSet<Id> {
    app.ctls
        .iter()
        .filter(|c| c.focusable && c.modal == modal)
        .map(|c| c.id)
        .collect()
}

fn page_step(name: &'static str, act: fn(&mut PurgeApp, &mut Cx<'_, ()>)) -> Step {
    Step {
        name,
        act,
        check: ok,
        settle: 700,
    }
}

pub fn steps() -> Vec<Step> {
    let mut s = vec![
        Step {
            name: "defaults",
            act: nothing,
            check: |app| {
                let p = app.model.prefs;
                want(
                    (p.design, p.preset, p.backdrop)
                        == (Design::Bold, Preset::Violet, Backdrop::Acrylic),
                    format!(
                        "the walk opens on the defaults, not {:?} {:?} {:?}",
                        p.design, p.preset, p.backdrop
                    ),
                )?;
                on(app, Page::Programs, Design::Bold)
            },
            settle: 300,
        },
        Step {
            name: "programs",
            // The walk's first half is the standard look's, in the blue it was written in; the
            // Bold steps come at the end and choose their own look.
            act: |app, cx| {
                app.set_design(cx, Design::Standard);
                app.set_preset(cx, Preset::Blue);
            },
            check: |app| {
                for name in [
                    "NavPrograms",
                    "NavQueue",
                    "NavLeftovers",
                    "NavHistory",
                    "NavVault",
                    "NavSettings",
                    "UninstallButton",
                    "SearchBox",
                    "TabApps",
                    "TabComponents",
                    "TabUnnamed",
                    "TabRecent",
                    "FilterButton",
                    "SortButton",
                    "SortName",
                    "SortSize",
                    "SortJunk",
                    "SortDate",
                    "ProgramList",
                    "DetailsCard",
                    "StatusLeft",
                    "StatusRight",
                    "Summary",
                ] {
                    has(app, name)?;
                }
                let pr = &app.model.programs;
                want(
                    pr.loaded && pr.rows.len() == pr.count(Tab::Apps) && pr.rows.len() > 12,
                    format!("the sample's apps are listed ({})", pr.rows.len()),
                )?;
                want(app.view.list.area.h > 200.0, "the list has a viewport")?;
                Ok(format!("{} controls declared", app.ctls.len()))
            },
            settle: 500,
        },
        Step {
            name: "tab-reaches-everything",
            act: |app, cx| {
                let forward = tab_round(app, cx, false);
                let back = tab_round(app, cx, true);
                app.note = format!("{}|{}", forward.len(), back.len());
                app.visited = forward;
            },
            check: |app| {
                let all = focusable(app, false);
                let seen: HashSet<Id> = app.visited.iter().copied().collect();
                let missed: Vec<&Id> = all.difference(&seen).collect();
                want(missed.is_empty(), format!("Tab never reached {missed:?}"))?;
                Ok(format!(
                    "Tab stops forward|back {} of {} focusable",
                    app.note,
                    all.len()
                ))
            },
            settle: 300,
        },
        Step {
            name: "click-selects-details-follow",
            act: |app, cx| click_row(app, cx, 3),
            check: |app| {
                let pr = &app.model.programs;
                want(
                    pr.sel.len() == 1 && pr.sel.contains(3),
                    "row 3 alone is selected",
                )?;
                let name = &pr.all[pr.rows[3]].name;
                let shown = app
                    .ctl(id("DName"))
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                want(
                    name.starts_with(shown.trim_end_matches('\u{2026}')),
                    format!("details show {shown:?}, want {name:?}"),
                )?;
                want(
                    app.ctl(id("UninstallButton")).is_some_and(|c| !c.disabled),
                    "Uninstall is enabled",
                )?;
                Ok(format!("details pane shows {shown}"))
            },
            settle: 300,
        },
        Step {
            // The user's choice (2026-12-02): plain clicks pick several programs one after
            // another, and a second click on a picked one takes it out again.
            name: "clicks-add-and-remove",
            act: |app, cx| {
                click_row_adding(app, cx, 5);
                click_row_adding(app, cx, 8);
                app.note = format!("{:?}", app.model.programs.sel.iter().collect::<Vec<_>>());
                click_row_adding(app, cx, 3);
            },
            check: |app| {
                want(
                    app.note == "[3, 5, 8]",
                    format!("clicks on 5 and 8 after 3 gave {}", app.note),
                )?;
                let got: Vec<usize> = app.model.programs.sel.iter().collect();
                want(
                    got == vec![5, 8],
                    format!("a second click on 3 gave {got:?}"),
                )?;
                Ok(format!("{} then {got:?}", app.note))
            },
            settle: 300,
        },
        Step {
            // Shift+click adds the run from the last click and keeps the rest; Ctrl+click is
            // the same as a plain click.
            name: "ctrl-and-shift-click",
            act: |app, cx| {
                click_row(app, cx, 1);
                app.fake_mods = Some(CTRL);
                click_row_adding(app, cx, 5);
                app.fake_mods = Some(SHIFT);
                click_row_adding(app, cx, 8);
                app.fake_mods = None;
                app.note = format!("{:?}", app.model.programs.sel.iter().collect::<Vec<_>>());
                click_row_adding(app, cx, 1);
            },
            check: |app| {
                want(
                    app.note == "[1, 5, 6, 7, 8]",
                    format!("1, Ctrl 5, Shift 8 gave {}", app.note),
                )?;
                let got: Vec<usize> = app.model.programs.sel.iter().collect();
                want(
                    got == vec![5, 6, 7, 8],
                    format!("then a click on 1 gave {got:?}"),
                )?;
                Ok(format!("selection {got:?}"))
            },
            settle: 300,
        },
        Step {
            // The toolkit's check column: a press anywhere in the box's cell adds or removes
            // that row, as Ctrl+click does.
            name: "check-column-toggles",
            act: |app, cx| {
                for row in [2, 6] {
                    let l = &app.view.list;
                    let cell = app.view.table.cell(l.rows().rect(l.area, row), 0);
                    // Off the box itself, near the cell's edge: the whole cell is the target.
                    app.click_at(cx, cell.x + 3.0, cell.y + 3.0);
                }
            },
            check: |app| {
                let got: Vec<usize> = app.model.programs.sel.iter().collect();
                want(
                    got == vec![2, 5, 7, 8],
                    format!("the boxes of rows 2 and 6 gave {got:?}"),
                )?;
                Ok(format!("selection {got:?}"))
            },
            settle: 300,
        },
        Step {
            name: "arrows-space-ctrl-a",
            act: |app, cx| {
                click_row(app, cx, 1);
                app.press_key(cx, KeyName::Down, NONE);
                app.press_key(cx, KeyName::Down, NONE);
                app.press_key(cx, KeyName::Down, SHIFT);
                app.press_key(cx, KeyName::Down, SHIFT);
                // Ctrl+Down moves the cursor only; Space then adds that row.
                app.press_key(cx, KeyName::Down, CTRL);
                app.press_key(cx, KeyName::Down, CTRL);
                app.press_key(cx, KeyName::Space, NONE);
            },
            check: |app| {
                let got: Vec<usize> = app.model.programs.sel.iter().collect();
                want(
                    got == vec![3, 4, 5, 7],
                    format!("arrows and Space gave {got:?}"),
                )?;
                want(
                    app.focus.focused() == Some(LIST),
                    "the list has the keyboard",
                )?;
                Ok(format!(
                    "selection {got:?}, cursor {:?}",
                    app.model.programs.sel.cursor()
                ))
            },
            settle: 300,
        },
        Step {
            name: "end-key-scrolls",
            act: |app, cx| {
                app.press_key(cx, KeyName::Char('a'), CTRL);
                app.note = app.model.programs.sel.len().to_string();
                app.press_key(cx, KeyName::End, NONE);
            },
            check: |app| {
                let pr = &app.model.programs;
                want(
                    app.note == pr.rows.len().to_string(),
                    format!("Ctrl+A selected {}", app.note),
                )?;
                want(
                    pr.sel.cursor() == Some(pr.rows.len() - 1),
                    "End put the cursor on the last row",
                )?;
                want(
                    app.view.list.offset > 240.0,
                    format!("the list scrolled to {}", app.view.list.offset),
                )?;
                Ok(format!("offset {:.0}", app.view.list.offset))
            },
            settle: 900,
        },
        Step {
            name: "wheel-scrolls",
            act: |app, cx| {
                let (x, y) = (app.view.list.area.cx(), app.view.list.area.cy());
                app.event(cx, Event::PointerMove { x, y });
                app.note = format!("{}", app.view.list.offset);
                for _ in 0..5 {
                    app.event(
                        cx,
                        Event::Wheel {
                            dx: 0.0,
                            dy: 48.0,
                            precise: false,
                        },
                    );
                }
            },
            check: |app| {
                let before: f32 = app.note.parse().unwrap_or(0.0);
                let now = app.view.list.offset;
                want(
                    (before - now - 240.0).abs() < 1.0,
                    format!("wheel moved {before} to {now}"),
                )?;
                Ok(format!("offset {before:.0} to {now:.0}"))
            },
            settle: 900,
        },
        Step {
            name: "sort-by-size",
            act: |app, cx| {
                app.press_key(cx, KeyName::Home, NONE);
                app.click(cx, id("SortSize"));
            },
            check: |app| {
                let pr = &app.model.programs;
                want(
                    pr.sort == SortKey::Size && pr.descending,
                    "sorted by size, largest first",
                )?;
                let sizes: Vec<f32> = pr.rows.iter().map(|i| pr.all[*i].size_mb).collect();
                want(
                    sizes.windows(2).all(|w| w[0] >= w[1]),
                    "rows are in size order",
                )?;
                let label = app
                    .ctl(id("SortSize"))
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                Ok(format!("largest {} MB; header says {label:?}", sizes[0]))
            },
            settle: 500,
        },
        Step {
            name: "search-ctrl-f",
            act: |app, cx| {
                app.click(cx, id("SortName"));
                app.press_key(cx, KeyName::Char('f'), CTRL);
                app.type_text(cx, "fire");
            },
            check: |app| {
                let pr = &app.model.programs;
                want(
                    app.focus.focused() == Some(id("SearchBox")),
                    "Ctrl+F put the keyboard in the search field",
                )?;
                want(pr.query == "fire", format!("query is {:?}", pr.query))?;
                want(
                    !pr.rows.is_empty()
                        && pr
                            .rows
                            .iter()
                            .all(|i| pr.all[*i].name.to_lowercase().contains("fire")),
                    "only matching rows",
                )?;
                Ok(format!("{} row(s) for 'fire'", pr.rows.len()))
            },
            settle: 600,
        },
        Step {
            name: "search-no-match",
            act: |app, cx| app.type_text(cx, "zzz"),
            check: |app| {
                want(app.model.programs.rows.is_empty(), "no rows")?;
                has(app, "NoMatchText")?;
                Ok("the empty state is shown".to_string())
            },
            settle: 400,
        },
        Step {
            name: "search-drag-selects",
            act: |app, cx| {
                // A press at the start of the text, a move past its end with the button down,
                // the release.
                let area = app.view.search_area;
                let (x, y) = (area.x + 1.0, area.cy());
                app.event(cx, Event::PointerMove { x, y });
                app.event(
                    cx,
                    Event::Press {
                        x,
                        y,
                        button: Button::Left,
                        clicks: 1,
                    },
                );
                let x = area.right() + 40.0;
                app.event(cx, Event::PointerMove { x, y });
                app.event(
                    cx,
                    Event::Release {
                        x,
                        y,
                        button: Button::Left,
                    },
                );
            },
            check: |app| {
                let s = app.view.search.selected_text();
                want(s == "firezzz", format!("the drag selected {s:?}"))?;
                Ok("the drag selected the whole query".to_string())
            },
            settle: 300,
        },
        Step {
            name: "search-drag-ends-with-the-focus",
            act: |app, cx| {
                // The window loses the focus with the button down (winit sends no release then):
                // the move after it selects nothing.
                let area = app.view.search_area;
                let (x, y) = (area.x + 1.0, area.cy());
                app.event(cx, Event::PointerMove { x, y });
                app.event(
                    cx,
                    Event::Press {
                        x,
                        y,
                        button: Button::Left,
                        clicks: 1,
                    },
                );
                app.event(cx, Event::Focus(false));
                app.event(cx, Event::Focus(true));
                let x = area.right() + 40.0;
                app.event(cx, Event::PointerMove { x, y });
            },
            check: |app| {
                let s = app.view.search.selected_text();
                want(s.is_empty(), format!("the move selected {s:?}"))?;
                want(app.pressed.is_none(), "nothing is pressed")?;
                Ok("the drag ended with the focus".to_string())
            },
            settle: 300,
        },
        // The search field's whole input (`textfield::FieldInput`).
        Step {
            name: "search-double-click-word",
            act: |app, cx| {
                refocus(app, cx);
                retype_search(app, cx, "alpha beta");
                let area = app.view.search_area;
                let (x, y) = (area.x + 3.0, area.cy());
                for _ in 0..2 {
                    press_at(app, cx, x, y, Button::Left);
                    release_at(app, cx, x, y);
                }
            },
            check: |app| {
                let (t, s) = search_said(app);
                want(t == "alpha beta", format!("the field holds {t:?}"))?;
                want(s == "alpha", format!("the double click selected {s:?}"))?;
                Ok("a double click selected a word".to_string())
            },
            settle: 300,
        },
        Step {
            name: "search-triple-click-all",
            act: |app, cx| {
                refocus(app, cx);
                let area = app.view.search_area;
                let (x, y) = (area.x + 3.0, area.cy());
                for _ in 0..3 {
                    press_at(app, cx, x, y, Button::Left);
                    release_at(app, cx, x, y);
                }
            },
            check: |app| {
                let (_, s) = search_said(app);
                want(
                    s == "alpha beta",
                    format!("the triple click selected {s:?}"),
                )?;
                Ok("a triple click selected everything".to_string())
            },
            settle: 300,
        },
        Step {
            name: "search-right-click-menu",
            act: |app, cx| {
                refocus(app, cx);
                let area = app.view.search_area;
                press_at(app, cx, area.x + 3.0, area.cy(), Button::Right);
            },
            check: |app| {
                want(
                    app.view.search_input.menu_open(),
                    "a right click opened no edit menu",
                )?;
                want(
                    app.focus.focused() == Some(id("SearchBox")),
                    "the keyboard is in the field",
                )?;
                Ok("the edit menu is open".to_string())
            },
            settle: 400,
        },
        Step {
            name: "search-menu-takes-escape",
            act: |app, cx| app.press_key(cx, KeyName::Escape, NONE),
            check: |app| {
                let (t, _) = search_said(app);
                want(!app.view.search_input.menu_open(), "the menu is still open")?;
                want(
                    t == "alpha beta" && app.model.programs.query == "alpha beta",
                    format!("Escape reached the field: it holds {t:?}"),
                )?;
                Ok("Escape closed the menu and nothing else".to_string())
            },
            settle: 300,
        },
        Step {
            name: "search-shift-f10-menu",
            act: |app, cx| app.press_key(cx, KeyName::F(10), SHIFT),
            check: |app| {
                want(
                    app.view.search_input.menu_open(),
                    "Shift+F10 opened no edit menu",
                )?;
                Ok("Shift+F10 opened the edit menu".to_string())
            },
            settle: 300,
        },
        Step {
            name: "search-menu-closes-on-focus-loss",
            act: refocus,
            check: |app| {
                want(!app.view.search_input.menu_open(), "the menu is still open")?;
                Ok("the menu closed with the focus".to_string())
            },
            settle: 300,
        },
        Step {
            name: "search-menu-closes-on-an-action",
            act: |app, cx| {
                // Review S2: the edit menu open (Shift+F10), then a UIA or Narrator invoke of a
                // rail item. No pointer or key event reaches the field: the page change alone
                // closes the menu, and it is not painted over the page coming in.
                app.press_key(cx, KeyName::F(10), SHIFT);
                app.note = app.view.search_input.menu_open().to_string();
                app.event(
                    cx,
                    Event::Action(accesskit::ActionRequest {
                        action: accesskit::Action::Click,
                        target_tree: accesskit::TreeId::ROOT,
                        target_node: a11y::id("NavHistory"),
                        data: None,
                    }),
                );
                // At once, not after the settle (its wake-ups would close it anyway).
                let after = app.view.search_input.menu_open();
                app.note = format!("{} {after}", app.note);
            },
            check: |app| {
                let (before, after) = app.note.split_once(' ').unwrap_or_default();
                want(before == "true", "Shift+F10 opened no edit menu")?;
                want(after == "false", "the action left the menu open")?;
                want(
                    app.model.page == Page::History,
                    format!("the invoke went to {:?}", app.model.page),
                )?;
                want(!app.view.search_input.menu_open(), "the menu is still open")?;
                Ok("the page change by an action closed the menu".to_string())
            },
            settle: 700,
        },
        Step {
            name: "search-long-query",
            act: |app, cx| retype_search(app, cx, LONG_QUERY),
            check: |app| {
                let (t, _) = search_said(app);
                want(t == LONG_QUERY, format!("the field holds {t:?}"))?;
                Ok(format!("{} chars typed", t.chars().count()))
            },
            settle: 400,
        },
        Step {
            name: "search-edge-scroll",
            act: |app, cx| {
                // The caret is at the end of the long query, its start scrolled out on the
                // left. A press on the first character in sight, the pointer held past the
                // field's left end: the field scrolls back, and the selection reaches the start.
                refocus(app, cx);
                let area = app.view.search_area;
                let y = area.cy();
                press_at(app, cx, area.x + 2.0, y, Button::Left);
                app.event(
                    cx,
                    Event::PointerMove {
                        x: area.x - 60.0,
                        y,
                    },
                );
            },
            check: |app| {
                let (t, s) = search_said(app);
                want(t == LONG_QUERY, format!("the field holds {t:?}"))?;
                want(
                    !s.is_empty() && t.starts_with(&s),
                    format!("the held drag selected {s:?}, not the start"),
                )?;
                want(app.view.search_input.is_dragging(), "the drag is not held")?;
                Ok(format!(
                    "the field scrolled back: {} chars",
                    s.chars().count()
                ))
            },
            settle: 1500,
        },
        Step {
            name: "search-press-lost",
            act: |app, cx| {
                // The drag above ends with the host's PressLost alone (no focus event).
                app.event(
                    cx,
                    Event::PressLost {
                        button: Button::Left,
                    },
                );
                let area = app.view.search_area;
                app.event(
                    cx,
                    Event::PointerMove {
                        x: area.right() + 40.0,
                        y: area.cy(),
                    },
                );
            },
            check: |app| {
                want(!app.view.search_input.is_dragging(), "the drag is held")?;
                let (t, s) = search_said(app);
                want(
                    t.starts_with(&s),
                    format!("the move after the lost press selected {s:?}"),
                )?;
                Ok("PressLost ended the drag".to_string())
            },
            settle: 300,
        },
        Step {
            name: "esc-clears-search",
            act: |app, cx| {
                app.press_key(cx, KeyName::Escape, NONE);
            },
            check: |app| {
                want(app.model.programs.query.is_empty(), "query cleared")?;
                let pr = &app.model.programs;
                want(pr.rows.len() == pr.count(Tab::Apps), "all rows back")?;
                Ok(format!("{} rows", pr.rows.len()))
            },
            settle: 400,
        },
        Step {
            name: "list-thumb-press-lost",
            act: |app, cx| {
                // The list's scroll thumb in hand, the press lost (PressLost alone): the move
                // after it scrolls nothing.
                let Some((_, thumb)) = app.view.list.bar else {
                    app.note = "no bar".to_string();
                    return;
                };
                press_at(app, cx, thumb.cx(), thumb.cy(), Button::Left);
                let l = &app.view.list;
                app.note = format!("{} {}", l.drag.is_some(), l.scroll.target());
                app.event(
                    cx,
                    Event::PressLost {
                        button: Button::Left,
                    },
                );
                app.event(
                    cx,
                    Event::PointerMove {
                        x: thumb.cx(),
                        y: thumb.cy() + 200.0,
                    },
                );
            },
            check: |app| {
                let l = &app.view.list;
                let (held, before) = app.note.split_once(' ').unwrap_or_default();
                want(
                    held == "true",
                    format!("the thumb was not held: {}", app.note),
                )?;
                want(l.drag.is_none(), "the thumb is still held")?;
                let after = l.scroll.target().to_string();
                want(
                    after == before,
                    format!("the move scrolled from {before} to {after}"),
                )?;
                Ok("the thumb let go".to_string())
            },
            settle: 400,
        },
        Step {
            name: "list-thumb-held-across-ctrl-2",
            act: |app, cx| {
                // Review S2: the list's scroll thumb in hand, Ctrl+2 goes to the Uninstall
                // page. The thumb lets go with the page: a move after it scrolls nothing.
                let Some((_, thumb)) = app.view.list.bar else {
                    app.note = "no bar".to_string();
                    return;
                };
                press_at(app, cx, thumb.cx(), thumb.cy(), Button::Left);
                let l = &app.view.list;
                app.note = format!("{} {}", l.drag.is_some(), l.scroll.target());
                app.press_key(cx, KeyName::Char('2'), CTRL);
                app.event(
                    cx,
                    Event::PointerMove {
                        x: thumb.cx(),
                        y: thumb.cy() + 200.0,
                    },
                );
                release_at(app, cx, thumb.cx(), thumb.cy() + 200.0);
            },
            check: |app| {
                let l = &app.view.list;
                let (held, before) = app.note.split_once(' ').unwrap_or_default();
                want(
                    held == "true",
                    format!("the thumb was not held: {}", app.note),
                )?;
                want(
                    app.model.page == Page::Pipeline,
                    format!("Ctrl+2 went to {:?}", app.model.page),
                )?;
                want(l.drag.is_none(), "the thumb is still held")?;
                let after = l.scroll.target().to_string();
                want(
                    after == before,
                    format!("the move scrolled from {before} to {after}"),
                )?;
                Ok("the thumb let go with the page".to_string())
            },
            settle: 700,
        },
        page_step("programs-again", |app, cx| {
            app.press_key(cx, KeyName::Char('1'), CTRL)
        }),
        Step {
            name: "filter-tabs",
            act: |app, cx| {
                app.click(cx, id("TabComponents"));
            },
            check: |app| {
                let pr = &app.model.programs;
                want(
                    pr.tab == Tab::Components
                        && !pr.rows.is_empty()
                        && pr.rows.len() == pr.count(Tab::Components),
                    "the components are listed",
                )?;
                Ok(format!("Components: {}", pr.rows.len()))
            },
            settle: 500,
        },
        Step {
            name: "tabs-by-arrow-keys",
            act: |app, cx| {
                app.press_key(cx, KeyName::Right, NONE);
                app.note = format!("{:?}", app.model.programs.tab);
                app.press_key(cx, KeyName::Home, NONE);
            },
            check: |app| {
                want(app.note == "Unnamed", format!("Right went to {}", app.note))?;
                want(
                    app.model.programs.tab == Tab::Apps,
                    "Home went back to Apps",
                )?;
                want(
                    app.focus.focused() == Some(id("TabApps")),
                    "the keyboard is on the Apps tab",
                )?;
                Ok("Right then Home".to_string())
            },
            settle: 500,
        },
        // Its own step: a click goes by the controls of the last frame, and Uninstall is drawn
        // enabled only in the frame after the selection.
        Step {
            name: "search-then-down-selects",
            act: |app, cx| {
                // Rows ticked earlier stay ticked while a search hides them ("1 selected (3 not
                // shown)", the WinUI rule) and Uninstall would take them too: Esc on the whole
                // list unticks them first.
                app.focus.focus(LIST);
                app.press_key(cx, KeyName::Escape, NONE);
                app.press_key(cx, KeyName::Char('f'), CTRL);
                app.type_text(cx, "firefox");
                app.press_key(cx, KeyName::Down, NONE);
            },
            check: |app| {
                let pr = &app.model.programs;
                want(
                    pr.rows.len() == 1 && pr.sel.len() == 1 && pr.page.ticked().len() == 1,
                    format!(
                        "{} row(s), {} selected, {} ticked",
                        pr.rows.len(),
                        pr.sel.len(),
                        pr.page.ticked().len()
                    ),
                )?;
                Ok("Firefox selected from the search field".to_string())
            },
            settle: 500,
        },
        // The first launch of the broker in a run is explained first (`ElevationPrompts.cs`); with
        // sample data the broker is the made-up one, which answers from the protocol fixtures.
        Step {
            name: "explain-opens",
            act: |app, cx| {
                app.click(cx, id("UninstallButton"));
            },
            check: |app| {
                want(
                    app.model.flow.elevation.showing().is_some(),
                    "the first-elevation explanation is open",
                )?;
                want(
                    app.model.flow.confirm.is_none(),
                    "no confirmation before it",
                )?;
                has(app, "DialogPrimaryButton")?;
                has(app, "DialogCloseButton")?;
                want(
                    app.focus.focused() == Some(id("DialogPrimaryButton")),
                    format!(
                        "the keyboard starts on Continue, is on {:?}",
                        app.focus.focused()
                    ),
                )?;
                Ok("Continue / Not now, keyboard on Continue".to_string())
            },
            settle: 700,
        },
        Step {
            name: "explain-not-now",
            act: |app, cx| {
                app.click(cx, id("DialogCloseButton"));
            },
            check: |app| {
                want(!app.model.flow.dialog_open(), "Not now closed it")?;
                want(!app.model.flow.page.is_busy(), "nothing runs")?;
                want(app.model.page == Page::Pipeline, "on the Uninstall page")?;
                let said = app
                    .ctl(Id("InfoBarHost", 0))
                    .map(|c| c.label.clone())
                    .ok_or("no bar says what happened")?;
                Ok(format!("bar: {said}"))
            },
            settle: 700,
        },
        page_step("explain-back-to-programs", |app, cx| {
            app.press_key(cx, KeyName::Char('1'), CTRL);
        }),
        Step {
            name: "explain-again",
            act: |app, cx| {
                app.click(cx, id("UninstallButton"));
            },
            check: |app| {
                want(
                    app.model.flow.elevation.showing().is_some(),
                    "asked again: it was not answered with Continue",
                )?;
                Ok("open again".to_string())
            },
            settle: 700,
        },
        Step {
            name: "confirm-opens",
            act: |app, cx| {
                app.click(cx, id("DialogPrimaryButton"));
            },
            check: |app| {
                want(app.model.flow.elevation.explained, "Continue is remembered")?;
                let c = app
                    .model
                    .flow
                    .confirm
                    .as_ref()
                    .ok_or("the confirmation is not open")?;
                want(
                    c.dialog.check_again,
                    "firefox.exe runs: Check again is offered",
                )?;
                for name in [
                    "ConfirmUninstallButton",
                    "ConfirmCheckAgainButton",
                    "ConfirmNotNowButton",
                    "QuietSwitch",
                    "RestorePointBox",
                    "DialogTitle",
                    "CommandText",
                    "SignerText",
                    "RunningText",
                ] {
                    has(app, name)?;
                }
                for k in 1..=5 {
                    has_id(app, Id("ConfirmStep", k))?;
                }
                want(
                    app.focus.focused() == Some(id("ConfirmNotNowButton")),
                    format!(
                        "the keyboard starts on Not now, is on {:?}",
                        app.focus.focused()
                    ),
                )?;
                Ok(format!("'{}', keyboard on Not now", c.dialog.title))
            },
            settle: 1800,
        },
        Step {
            name: "tab-stays-in-dialog",
            act: |app, cx| {
                app.visited = tab_round(app, cx, false);
            },
            check: |app| {
                let inside = focusable(app, true);
                let seen: HashSet<Id> = app.visited.iter().copied().collect();
                want(
                    seen == inside,
                    format!("Tab visited {seen:?}, the dialog has {inside:?}"),
                )?;
                Ok(format!("{} stops, all in the dialog", seen.len()))
            },
            settle: 300,
        },
        // The WinUI bug: the dialog kept showing the quiet command with quiet mode off.
        Step {
            name: "quiet-switch-changes-the-command",
            act: |app, cx| {
                let before = app.ctl(id("CommandText")).map(|c| c.label.clone());
                app.note = before.unwrap_or_default();
                app.click(cx, id("QuietSwitch"));
            },
            check: |app| {
                let c = app.model.flow.confirm.as_ref().ok_or("closed")?;
                let now = app
                    .ctl(id("CommandText"))
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                want(now == c.command(), "the command shown is the dialog's")?;
                if c.dialog.quiet_enabled {
                    want(now != app.note, format!("the command stayed {now}"))?;
                }
                Ok(format!("quiet {}: {now}", c.quiet_on))
            },
            settle: 400,
        },
        // B1: a long command is drawn whole, wrapped, and follows the switch.
        Step {
            name: "long-command-wraps",
            act: |app, _| {
                if let Some(c) = &mut app.model.flow.confirm {
                    let mut k = c.dialog.confirmation.clone();
                    let quiet = format!("{LONG_COMMAND} /SILENT");
                    k.interactive_command = LONG_COMMAND.into();
                    k.command = quiet.clone();
                    k.quiet_command = Some(quiet);
                    k.quiet_available = true;
                    k.quiet = true;
                    *c = crate::flow::Confirm::new(k);
                }
            },
            check: |app| {
                let c = app.model.flow.confirm.as_ref().ok_or("closed")?;
                want(c.quiet_on, "quiet is on")?;
                let (said, h) = shown_command(app);
                let quiet = format!("{LONG_COMMAND} /SILENT");
                want(said == quiet, format!("the command says {said:?}"))?;
                // One line of 12 px mono with the box's padding is about 32 px.
                want(h > 40.0, format!("the command is one line ({h} px)"))?;
                Ok(format!("{h:.0} px: {said}"))
            },
            settle: 500,
        },
        Step {
            name: "long-command-quiet-off",
            act: |app, cx| {
                app.click(cx, id("QuietSwitch"));
            },
            check: |app| {
                let c = app.model.flow.confirm.as_ref().ok_or("closed")?;
                want(!c.quiet_on, "quiet is off")?;
                let (said, h) = shown_command(app);
                want(
                    said == LONG_COMMAND,
                    format!("the interactive command is shown, not {said:?}"),
                )?;
                Ok(format!("{h:.0} px: {said}"))
            },
            settle: 500,
        },
        // B1: a command taller than the window scrolls the dialog; the buttons stay.
        Step {
            name: "huge-command-scrolls",
            act: |app, _| {
                if let Some(c) = &mut app.model.flow.confirm {
                    let mut k = c.dialog.confirmation.clone();
                    let huge = vec![LONG_COMMAND; 40].join(" ");
                    k.command = huge.clone();
                    k.quiet_command = Some(huge);
                    k.quiet_available = true;
                    k.quiet = true;
                    *c = crate::flow::Confirm::new(k);
                }
            },
            check: |app| {
                let v = &app.view;
                want(
                    v.confirm_content > v.confirm_area.h + 100.0,
                    format!(
                        "the body is {} px in {} px",
                        v.confirm_content, v.confirm_area.h
                    ),
                )?;
                let (said, _) = shown_command(app);
                want(said.len() > 2000, "the whole command is its name")?;
                let b = app
                    .ctl(id("ConfirmUninstallButton"))
                    .ok_or("no Uninstall")?
                    .rect;
                want(
                    b.bottom() <= app.view.confirm_area.bottom() + 80.0 && b.h > 0.0,
                    "the buttons stay in the window",
                )?;
                Ok(format!(
                    "{:.0} px of body in {:.0} px",
                    v.confirm_content, v.confirm_area.h
                ))
            },
            settle: 500,
        },
        Step {
            name: "confirm-wheel-scrolls",
            act: |app, cx| {
                let a = app.view.confirm_area;
                app.event(
                    cx,
                    Event::PointerMove {
                        x: a.cx(),
                        y: a.cy(),
                    },
                );
                for _ in 0..40 {
                    app.event(
                        cx,
                        Event::Wheel {
                            dx: 0.0,
                            dy: -120.0,
                            precise: false,
                        },
                    );
                }
            },
            check: |app| {
                let t = app.view.confirm_scroll.target();
                want(t > 0.0, "the wheel scrolled the dialog")?;
                let q = app.ctl(id("QuietSwitch")).ok_or("no quiet switch")?.rect;
                want(
                    q.h > 0.0,
                    "at the end the quiet switch is in view and takes the pointer",
                )?;
                Ok(format!("scrolled {t:.0} px"))
            },
            settle: 700,
        },
        Step {
            name: "check-again-rereads",
            act: |app, cx| {
                app.click(cx, id("ConfirmCheckAgainButton"));
            },
            check: |app| {
                let c = app
                    .model
                    .flow
                    .confirm
                    .as_ref()
                    .ok_or("it did not open again")?;
                want(
                    c.dialog.still_running.is_none(),
                    "firefox.exe is closed now",
                )?;
                want(
                    app.ctl(id("ConfirmCheckAgainButton")).is_none(),
                    "no Check again",
                )?;
                Ok("read again: nothing running".to_string())
            },
            settle: 1800,
        },
        Step {
            name: "esc-closes",
            act: |app, cx| app.press_key(cx, KeyName::Escape, NONE),
            check: |app| {
                want(app.model.flow.confirm.is_none(), "closed")?;
                want(!app.model.flow.page.is_busy(), "nothing runs")?;
                want(
                    app.model.programs.all.iter().all(|p| !p.removed),
                    "nothing was uninstalled",
                )?;
                Ok("closed by Esc; nothing ran".to_string())
            },
            settle: 600,
        },
        page_step("confirm-back-to-programs", |app, cx| {
            app.press_key(cx, KeyName::Char('1'), CTRL);
        }),
        Step {
            name: "confirm-again",
            act: |app, cx| {
                app.click(cx, id("UninstallButton"));
            },
            check: |app| {
                want(
                    app.model.flow.elevation.showing().is_none(),
                    "explained once: no explanation the second time",
                )?;
                want(app.model.flow.confirm.is_some(), "the confirmation is open")?;
                Ok("straight to the confirmation".to_string())
            },
            settle: 1800,
        },
        Step {
            name: "uninstall-runs",
            act: |app, cx| {
                app.click(cx, id("ConfirmUninstallButton"));
            },
            check: |app| {
                want(app.model.page == Page::Pipeline, "on the Uninstall page")?;
                want(app.model.flow.page.is_busy(), "running")?;
                for name in ["StepperHost", "ProgramNameText", "CommandText", "RouteText"] {
                    has(app, name)?;
                }
                for k in 1..=5 {
                    has_id(app, Id("Step", k))?;
                }
                Ok("running".to_string())
            },
            settle: 1200,
        },
        Step {
            name: "pipeline-midway",
            act: nothing,
            check: |app| {
                let c = app.model.flow.page.controller();
                want(
                    c.state_of(purge_ui_model::pipeline::UninstallStep::Record)
                        == purge_ui_model::pipeline::StepState::Done,
                    "the record step is done",
                )?;
                let said = app
                    .ctl(Id("Step", 2))
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                Ok(said)
            },
            settle: 3000,
        },
        Step {
            name: "pipeline-reaches-review",
            act: nothing,
            check: |app| {
                want(!app.model.flow.page.is_busy(), "the run ended")?;
                want(
                    app.model.flow.leftovers.phase() == LeftoversPhase::Review,
                    format!(
                        "leftovers wait for review, are {:?}",
                        app.model.flow.leftovers.phase()
                    ),
                )?;
                let said: Vec<String> = (1..=5)
                    .filter_map(|k| app.ctl(Id("Step", k)).map(|c| c.label.clone()))
                    .collect();
                want(
                    said.iter().any(|s| s.contains("exit code")),
                    format!("a step says the exit code: {said:?}"),
                )?;
                let pr = &app.model.programs;
                want(
                    pr.all
                        .iter()
                        .any(|p| p.removed && p.name.contains("Firefox"))
                        && pr.rows.iter().all(|i| !pr.all[*i].removed),
                    "the program left the list",
                )?;
                Ok(format!(
                    "{} leftovers to review",
                    app.model.flow.leftovers.items().len()
                ))
            },
            settle: 8000,
        },
        Step {
            name: "leftovers-review",
            act: |app, cx| {
                app.press_key(cx, KeyName::Char('3'), CTRL);
            },
            check: |app| {
                want(app.model.page == Page::Leftovers, "on the leftovers page")?;
                let l = &app.model.flow.leftovers;
                for i in l.items() {
                    want(
                        i.checked == i.preselected,
                        format!("{} starts {}", i.display_name, i.checked),
                    )?;
                }
                for name in [
                    "TitleText",
                    "MoveButton",
                    "MoveText",
                    "FooterCount",
                    "ExpandButton",
                    "WeakButton",
                    "VerdictText",
                    "SafePill",
                ] {
                    has(app, name)?;
                }
                // What the page shows must be what the model holds.
                for c in &app.ctls {
                    if c.id.0 == "ItemTick" {
                        let item = l
                            .items()
                            .get(c.id.1 as usize - 1)
                            .ok_or("a box for no item")?;
                        want(
                            c.role == Role::Check(Some(item.checked)),
                            format!("{} is drawn {:?}", item.display_name, c.role),
                        )?;
                    }
                }
                Ok(format!(
                    "{} ticked of {}",
                    l.selected_count(),
                    l.selectable_count()
                ))
            },
            settle: 900,
        },
        Step {
            name: "leftovers-tick-and-evidence",
            act: |app, cx| {
                let l = &app.model.flow.leftovers;
                let n = l
                    .items()
                    .iter()
                    .position(|i| i.checked)
                    .map_or(0, |i| i + 1);
                app.note = n.to_string();
                app.click(cx, Id("ItemTick", n as u32));
            },
            check: |app| {
                let n: usize = app.note.parse().unwrap_or(0);
                let l = &app.model.flow.leftovers;
                let item = l
                    .items()
                    .get(n.wrapping_sub(1))
                    .ok_or("no ticked item to start")?;
                want(!item.checked, "the box unticked it")?;
                want(
                    l.selected() == Some(&item.candidate_id),
                    "the evidence pane follows the box",
                )?;
                let shown = app
                    .ctl(id("DPath"))
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                want(
                    shown == item.display_name,
                    format!("evidence shows {shown}"),
                )?;
                has(app, "DEvidence")?;
                Ok(format!("unticked {}", item.display_name))
            },
            settle: 1400,
        },
        Step {
            name: "leftovers-group-box",
            act: |app, cx| {
                app.click(cx, Id("GroupTick", 1));
            },
            check: |app| {
                let l = &app.model.flow.leftovers;
                let h = l.group_header(0, 0).ok_or("no first group")?;
                let c = app.ctl(Id("GroupTick", 1)).ok_or("no group box")?;
                want(
                    c.role == Role::Check(h.checked),
                    format!("the group box is drawn {:?}, is {:?}", c.role, h.checked),
                )?;
                Ok(format!("{}: {:?}", h.name, h.checked))
            },
            settle: 600,
        },
    ];
    s.extend(leftovers_m4_steps());
    s.extend(vec![
        Step {
            name: "leftovers-expanders",
            act: |app, cx| {
                app.note = format!(
                    "{:?}",
                    app.model
                        .flow
                        .leftovers
                        .groups()
                        .first()
                        .map(|g| g.expanded)
                );
                app.click(cx, Id("Group", 1));
            },
            check: |app| {
                let g = app
                    .model
                    .flow
                    .leftovers
                    .groups()
                    .first()
                    .ok_or("no group")?;
                want(
                    format!("{:?}", Some(!g.expanded)) == app.note,
                    "the group opened or closed",
                )?;
                Ok(format!("first group expanded: {}", g.expanded))
            },
            settle: 600,
        },
        // S1: another page's launch asks before it ends the review the session holds, and
        // "Not now" leaves it, the asking page saying why.
        page_step("takeover-to-history", |app, cx| {
            app.click(cx, id("NavHistory"));
        }),
        Step {
            name: "takeover-asks",
            act: |app, cx| {
                app.click(cx, id("ShowItems"));
            },
            check: |app| {
                let t = app
                    .model
                    .flow
                    .takeover
                    .as_ref()
                    .ok_or("no question was asked")?;
                has(app, "TakeoverEndButton")?;
                has(app, "TakeoverNotNowButton")?;
                let title = app
                    .ctl(id("DialogTitle"))
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                want(
                    title.starts_with("End the leftovers review of"),
                    format!("the question is {title:?}"),
                )?;
                want(
                    app.focus.focused() == Some(id("TakeoverNotNowButton")),
                    "the keyboard starts on Not now",
                )?;
                Ok(format!("{title} ({:?} for {:?})", t.holder, t.asking))
            },
            settle: 900,
        },
        Step {
            name: "takeover-not-now",
            act: |app, cx| {
                app.click(cx, id("TakeoverNotNowButton"));
            },
            check: |app| {
                want(app.model.flow.takeover.is_none(), "the question closed")?;
                want(
                    app.model.flow.leftovers.phase() == LeftoversPhase::Review,
                    "the review is kept",
                )?;
                let holder = app.link.as_ref().and_then(|l| l.broker.holder());
                want(
                    holder == Some(crate::link::Owner::Leftovers),
                    format!("the session is the review's, is {holder:?}'s"),
                )?;
                let bar = app
                    .ctl(id("InfoBarHost"))
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                want(
                    bar.contains("in use by the Leftovers page"),
                    format!("History's bar says {bar:?}"),
                )?;
                Ok(bar)
            },
            settle: 700,
        },
        // S3: History's bar closes on History, not on the Uninstall page.
        Step {
            name: "history-bar-closes",
            act: |app, cx| {
                app.note = app.model.flow_bars().len().to_string();
                app.click(cx, Id("HBarClose", 1));
            },
            check: |app| {
                let bar = app
                    .ctl(id("InfoBarHost"))
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                want(
                    !bar.contains("in use by the Leftovers page"),
                    format!("the bar is still there: {bar:?}"),
                )?;
                want(
                    app.model.flow_bars().len().to_string() == app.note
                        && app.model.flow.hidden.is_empty(),
                    "the Uninstall page's bars are untouched",
                )?;
                Ok("closed on History".to_string())
            },
            settle: 500,
        },
        page_step("takeover-back-to-leftovers", |app, cx| {
            app.press_key(cx, KeyName::Char('3'), CTRL);
        }),
        Step {
            name: "leftovers-asks-about-holder",
            act: |app, cx| {
                app.click(cx, Id("Group", 1));
                let held = crate::sample_broker::HELD_SAMPLE_ITEM
                    .parse()
                    .expect("sample candidate id");
                app.model.flow.leftovers.set_checked(&held, true);
                app.click(cx, id("MoveButton"));
            },
            check: |app| {
                has(app, "LockerTitleText")?;
                has(app, "CloseLockersButton")?;
                has(app, "RebootLockersButton")?;
                let holder = app
                    .ctl(Id("LockerOfferText", 1))
                    .ok_or("missing holder name")?;
                want(
                    holder.label.contains(crate::sample_broker::SAMPLE_HOLDER),
                    &holder.label,
                )?;
                want(
                    !app.model.flow.leftovers.prompt_up(),
                    "the security prompt is waiting for a choice",
                )?;
                Ok(holder.label.clone())
            },
            settle: 1800,
        },
        Step {
            name: "leftovers-move-waits",
            act: |app, cx| {
                app.click(cx, id("CloseLockersButton"));
            },
            check: |app| {
                want(
                    app.model.flow.leftovers.phase() == LeftoversPhase::Waiting,
                    format!("waiting, is {:?}", app.model.flow.leftovers.phase()),
                )?;
                let t = app
                    .ctl(id("WaitingTitleText"))
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                want(
                    t.starts_with("Confirm") && t.contains("Purge security prompt"),
                    format!("the wait says {t}"),
                )?;
                has(app, "WaitingCodeText")?;
                Ok(t)
            },
            settle: 1800,
        },
        Step {
            name: "leftovers-moved",
            act: nothing,
            check: |app| {
                want(
                    app.model.flow.leftovers.phase() == LeftoversPhase::Result,
                    format!("moved, is {:?}", app.model.flow.leftovers.phase()),
                )?;
                for name in [
                    "ResultTitleText",
                    "ResultDetailText",
                    "UndoAllButton",
                    "DoneButton",
                ] {
                    has(app, name)?;
                }
                let lines = app.model.flow.leftovers.locker_outcomes();
                want(
                    lines.iter().any(|line| {
                        line.contains(crate::sample_broker::SAMPLE_HOLDER)
                            && line.contains("closed gracefully")
                    }),
                    format!("closure result: {lines:?}"),
                )?;
                Ok(app.model.flow.leftovers.result_title_text().to_string())
            },
            settle: 3500,
        },
        Step {
            name: "leftovers-undone",
            act: |app, cx| {
                app.click(cx, id("UndoAllButton"));
            },
            check: |app| {
                want(
                    app.model.flow.leftovers.phase() == LeftoversPhase::Undone,
                    format!("undone, is {:?}", app.model.flow.leftovers.phase()),
                )?;
                has(app, "UndoTitleText")?;
                has(app, "UndoDetailText")?;
                Ok(app.model.flow.leftovers.undo_title_text().to_string())
            },
            settle: 5000,
        },
        // UI-PAGES2: History and Quarantine on the sample's cleanups. Reads are answered from the
        // sample; every change is refused with "Sample data".
        Step {
            name: "history",
            act: |app, cx| {
                app.click(cx, id("NavHistory"));
            },
            check: |app| {
                want(app.model.page == Page::History, "on History")?;
                for name in [
                    "CheckInterrupted",
                    "StripCard",
                    "Ops",
                    "RestoreSelected",
                    "RestoreAll",
                    "DTitle",
                    "DSummary",
                    "ShowItems",
                    "DExpiry",
                ] {
                    has(app, name)?;
                }
                let h = &app.model.history.page;
                want(h.sessions().len() == 8, "the sample's eight cleanups")?;
                want(
                    h.selected().is_some_and(|s| s.name == "Zoom Workplace"),
                    "the newest is selected",
                )?;
                want(
                    app.ctls.iter().any(|c| c.id.0 == "StripItem"),
                    "the strip's markers",
                )?;
                Ok(format!("{} cleanups", h.sessions().len()))
            },
            settle: 700,
        },
        Step {
            name: "history-items",
            act: |app, cx| {
                app.click(cx, Id("Op", 3));
                app.click(cx, id("ShowItems"));
            },
            check: |app| {
                let h = &app.model.history.page;
                want(
                    h.selected().is_some_and(|s| s.name == "CCleaner"),
                    "CCleaner selected",
                )?;
                want(h.items().is_some_and(|i| i.len() == 4), "its four items")?;
                Ok("four items".to_string())
            },
            settle: 700,
        },
        Step {
            name: "history-item-ticked",
            act: |app, cx| {
                app.click(cx, Id("DItemTick", 1));
            },
            check: |app| {
                let h = &app.model.history.page;
                want(h.checked_count() == 1, "one ticked")?;
                has(app, "DItems")?;
                has_id(app, Id("DItemTick", 4))?;
                let label = app
                    .ctl(id("RestoreSelected"))
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                want(
                    label == "Put back 1 selected",
                    format!("the button says {label:?}"),
                )?;
                Ok(label)
            },
            settle: 700,
        },
        Step {
            name: "history-restore-refused",
            act: |app, cx| {
                app.click(cx, id("RestoreSelected"));
            },
            check: |app| {
                let h = &app.model.history.page;
                let error = h.action_error().unwrap_or_default();
                want(
                    error.contains("Sample data"),
                    format!("the error says {error:?}"),
                )?;
                want(!h.busy(), "nothing waits")?;
                let bar = app
                    .ctl(id("InfoBarHost"))
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                want(
                    bar.starts_with("Couldn't finish that."),
                    format!("the bar says {bar:?}"),
                )?;
                Ok(bar)
            },
            settle: 700,
        },
        Step {
            name: "history-interrupted",
            act: |app, cx| {
                app.click(cx, Id("Op", 4));
            },
            check: |app| {
                let h = &app.model.history.page;
                want(
                    h.selected().is_some_and(|s| s.interrupted),
                    "the interrupted cleanup",
                )?;
                has(app, "RecoverResume")?;
                has(app, "RecoverRollBack")?;
                Ok("Resume and Roll back offered".to_string())
            },
            settle: 700,
        },
        Step {
            name: "quarantine",
            act: |app, cx| {
                app.click(cx, id("NavVault"));
            },
            check: |app| {
                want(app.model.page == Page::Quarantine, "on Quarantine")?;
                for name in [
                    "ReviewButton",
                    "Volumes",
                    "Totals",
                    "ItemsTitle",
                    "VRestore",
                    "VDeleteNow",
                    "BarReview",
                    "BarOpenHistory",
                ] {
                    has(app, name)?;
                }
                let q = &app.model.quarantine.page;
                want(q.batches().len() == 6, "six cleanups hold something")?;
                want(q.review_button().enabled, "something is past its retention")?;
                Ok(q.totals().to_string())
            },
            settle: 700,
        },
        Step {
            name: "quarantine-items",
            act: |app, cx| {
                app.click(cx, id("VChooseItems"));
            },
            check: |app| {
                let q = &app.model.quarantine.page;
                want(!q.items().is_empty(), "the items are listed")?;
                has_id(app, Id("ItemDelete", 1))?;
                has(app, "ItemsClose")?;
                Ok(format!("{} items", q.items().len()))
            },
            settle: 700,
        },
        Step {
            name: "quarantine-delete-choice",
            act: |app, cx| {
                app.click(cx, id("VDeleteNow"));
            },
            check: |app| {
                want(app.model.quarantine.flyout.is_some(), "the choice is open")?;
                has(app, "AlsoBackups")?;
                Ok("Delete now: the choice".to_string())
            },
            settle: 700,
        },
        Step {
            name: "quarantine-delete-also-backups",
            act: |app, cx| {
                app.click(cx, id("AlsoBackups"));
            },
            check: |app| {
                let f = app
                    .model
                    .quarantine
                    .flyout
                    .as_ref()
                    .ok_or("no choice open")?;
                want(f.also_backups, "the backups ticked")?;
                has(app, "FlyoutContinue")?;
                has(app, "FlyoutCancel")?;
                Ok("Delete now: also its registry backups".to_string())
            },
            settle: 700,
        },
        Step {
            name: "quarantine-delete-refused",
            act: |app, cx| {
                app.click(cx, id("FlyoutContinue"));
            },
            check: |app| {
                let q = &app.model.quarantine;
                want(q.flyout.is_none(), "the choice closed")?;
                let error = q.page.action_error().unwrap_or_default();
                want(
                    error.contains("Sample data"),
                    format!("the error says {error:?}"),
                )?;
                want(q.page.batches().len() == 6, "nothing was deleted")?;
                Ok(error.to_string())
            },
            settle: 700,
        },
        Step {
            name: "settings",
            act: |app, cx| {
                app.click(cx, id("NavSettings"));
            },
            check: |app| {
                want(app.model.page == Page::Settings, "on Settings")?;
                // Theme and Look are segmented rows: an option each (toolkit #154).
                for (name, n) in [("ThemeChoice", ThemeChoice::ALL.len()), ("LookChoice", 2)] {
                    for k in 1..=n {
                        has_id(app, Id(name, k as u32))?;
                    }
                }
                for name in [
                    "ColourChoice",
                    "TransitionChoice",
                    "BackdropChoice",
                    "PreviewTransition",
                    "TransitionPreview",
                    "ConfirmEach",
                ] {
                    has(app, name)?;
                }
                for i in 0..Preset::ALL.len() {
                    let sid = crate::screens::swatch_id(i);
                    want(app.ctl(sid).is_some(), format!("no swatch {sid:?}"))?;
                }
                let about = app
                    .ctl(id("AboutLine"))
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                want(
                    about.starts_with(&format!("Purge {}", env!("CARGO_PKG_VERSION")))
                        && about.ends_with("sample data"),
                    format!("About says {about:?}"),
                )?;
                Ok(about)
            },
            settle: 700,
        },
        Step {
            // UI-FULLFROST: the backdrop's two rows took the room the tick rules had at the
            // first sight of the page; they are a little way down.
            name: "settings-tick-rules",
            act: |app, _| {
                let v = &mut app.view;
                // M5-UI: the watch switch's row (66) is above them where watching is served.
                v.page_scroll.jump_to(426.0, v.page_content, v.page_area.h);
            },
            check: |app| {
                has_id(app, Id("TickRule", 1))?;
                Ok("the tick rules".to_string())
            },
            settle: 400,
        },
        Step {
            name: "settings-scrolled-down",
            act: |app, cx| {
                let r = app.view.page_area;
                app.event(
                    cx,
                    Event::PointerMove {
                        x: r.cx(),
                        y: r.cy(),
                    },
                );
                for _ in 0..12 {
                    app.event(
                        cx,
                        Event::Wheel {
                            dx: 0.0,
                            dy: -120.0,
                            precise: true,
                        },
                    );
                }
            },
            check: |app| {
                for name in [
                    "MarkersExpander",
                    "AboutLine",
                    "ThirdPartyNoticesLink",
                    "OpenQuarantine",
                ] {
                    has(app, name)?;
                }
                Ok("the foot of the page".to_string())
            },
            settle: 900,
        },
        Step {
            name: "settings-markers-expander",
            act: |app, cx| {
                app.click(cx, id("MarkersExpander"));
            },
            check: |app| {
                want(app.model.settings.markers_open, "the expander opened")?;
                has(app, "Markers")?;
                Ok("launch markers shown".to_string())
            },
            settle: 700,
        },
        Step {
            name: "settings-back-to-top",
            act: |app, _| {
                app.view.page_scroll = mdshared_ui::scroll::SmoothScroll::new();
            },
            check: |_| Ok("back at the top".to_string()),
            settle: 300,
        },
        Step {
            name: "settings-theme-by-keys",
            act: |app, cx| {
                // The theme's segmented row by keyboard: the keyboard on the chosen option,
                // Home to the first ("Use Windows setting"), then End to Dark.
                let on = app.model.prefs.theme.index() as u32 + 1;
                app.focus.focus(Id("ThemeChoice", on));
                app.press_key(cx, KeyName::Home, NONE);
                app.note = format!("{:?}", app.model.prefs.theme);
                app.press_key(cx, KeyName::End, NONE);
            },
            check: |app| {
                want(app.note == "System", format!("Home chose {}", app.note))?;
                want(
                    app.focus.is_focused(Id("ThemeChoice", 3)),
                    "the keyboard followed the choice",
                )?;
                let c = app.ctl(Id("ThemeChoice", 3)).ok_or("no Dark option")?;
                want(
                    c.role
                        == Role::Segment {
                            on: true,
                            group: "Theme",
                        }
                        && c.label == "Dark"
                        && c.focusable,
                    format!("Dark says {:?} {:?}", c.label, c.role),
                )?;
                want(
                    app.model.prefs.theme == ThemeChoice::Dark,
                    format!("theme is {:?}", app.model.prefs.theme),
                )?;
                want(app.pal.dark, "the palette is dark")?;
                Ok("segments by keys; dark".to_string())
            },
            settle: 800,
        },
        Step {
            name: "settings-segments-by-mouse",
            act: |app, cx| {
                // Light by a click, then Dark again by a click; and the Look's row the same.
                app.click(cx, Id("ThemeChoice", 2));
                app.note = format!("{:?}", app.model.prefs.theme);
                app.click(cx, Id("ThemeChoice", 3));
                let was = app.model.prefs.design;
                let other = Design::ALL.iter().position(|d| *d != was).unwrap_or(0);
                app.click(cx, Id("LookChoice", other as u32 + 1));
                app.note += &format!(" {:?}", app.model.prefs.design != was);
                // The other look lays the page out anew: back by the setter, not a click on
                // where the last frame put the option.
                app.set_design(cx, was);
            },
            check: |app| {
                want(
                    app.note == "Light true",
                    format!("the clicks gave {}", app.note),
                )?;
                want(
                    app.model.prefs.theme == ThemeChoice::Dark && app.pal.dark,
                    "back to dark",
                )?;
                Ok("segments by mouse".to_string())
            },
            settle: 600,
        },
        Step {
            name: "dark-programs",
            act: |app, cx| {
                app.press_key(cx, KeyName::Escape, NONE);
                app.press_key(cx, KeyName::Char('1'), CTRL);
                // The search still says "firefox", which is uninstalled by now: clear it, so
                // this frame and the ones after it show a list.
                app.press_key(cx, KeyName::Char('f'), CTRL);
                app.press_key(cx, KeyName::Escape, NONE);
            },
            check: |app| {
                want(app.model.page == Page::Programs, "Ctrl+1 opened Programs")?;
                let pr = &app.model.programs;
                want(
                    pr.query.is_empty(),
                    format!("the search is cleared, is {:?}", pr.query),
                )?;
                want(
                    pr.rows.len() == pr.count(pr.tab) && !pr.rows.is_empty(),
                    format!("{} rows listed", pr.rows.len()),
                )?;
                Ok(format!("Programs in dark, {} rows", pr.rows.len()))
            },
            settle: 700,
        },
        Step {
            name: "high-contrast",
            act: |app, cx| {
                app.hc_forced = Some(true);
                app.event(cx, Event::Contrast(true));
            },
            check: |app| {
                want(app.hc, "the high-contrast palette is in use")?;
                Ok("Event::Contrast(true) remade the palette".to_string())
            },
            settle: 700,
        },
        page_step("high-contrast-leftovers", |app, cx| {
            app.press_key(cx, KeyName::Char('3'), CTRL);
        }),
        page_step("high-contrast-settings", |app, cx| {
            app.press_key(cx, KeyName::Char('6'), CTRL);
        }),
        Step {
            name: "contrast-off-light",
            act: |app, cx| {
                app.hc_forced = None;
                app.set_theme(cx, ThemeChoice::Light);
                app.event(cx, Event::Contrast(false));
                app.press_key(cx, KeyName::Char('1'), CTRL);
            },
            check: |app| {
                want(!app.hc && !app.pal.dark, "light again")?;
                Ok("light".to_string())
            },
            settle: 600,
        },
    ]);
    s.extend(flow_steps());
    s.extend(appearance_steps());
    s.extend(bold_steps());
    s.extend(force_steps());
    s.extend(records_steps());
    s.extend(settings_steps());
    s.extend(level_steps());
    s.extend(watch_steps());
    s.extend(assist_steps());
    s
}

// ---- M4-LEFTOVERS-UI: the rows of the Leftovers page (docs/M4_PLAN.md F4-F6) --------------------

/// A plain click on leftover row `n` (`Item_n`), as the user makes it: a row that can be ticked
/// is ticked, or unticked when it was; any other row only comes into the detail pane.
fn click_leftover(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, n: usize) {
    app.click(cx, Id("Item", n as u32));
}

/// Unticks every leftover, so a step starts from nothing picked (as `click_row` empties the
/// Programs selection).
fn untick_leftovers(app: &mut PurgeApp) {
    let l = &mut app.model.flow.leftovers;
    let ticked: Vec<_> = l
        .items()
        .iter()
        .filter(|i| i.checked)
        .map(|i| i.candidate_id)
        .collect();
    for c in ticked {
        l.set_checked(&c, false);
    }
}

/// The ticked leftovers, as their `Item_n` numbers.
fn ticked_leftovers(app: &PurgeApp) -> Vec<usize> {
    let l = &app.model.flow.leftovers;
    (0..l.items().len())
        .filter(|&i| l.items()[i].checked)
        .map(|i| i + 1)
        .collect()
}

/// The `Item_n` number of the first leftover `f` takes.
fn leftover_where(app: &PurgeApp, f: impl Fn(&LeftoverItem) -> bool) -> Option<usize> {
    app.model
        .flow
        .leftovers
        .items()
        .iter()
        .position(f)
        .map(|i| i + 1)
}

/// The leftover rows the last frame drew whole enough to click, as `Item_n` numbers, top first.
fn clickable_leftovers(app: &PurgeApp) -> Vec<usize> {
    let area = app.view.left_area;
    let mut rows: Vec<(f32, usize)> = app
        .ctls
        .iter()
        .filter(|c| c.id.0 == "Item" && area.contains(c.rect.cx(), c.rect.cy()))
        .map(|c| (c.rect.y, c.id.1 as usize))
        .collect();
    rows.sort_by(|a, b| a.0.total_cmp(&b.0));
    rows.into_iter().map(|(_, n)| n).collect()
}

/// The leftover `Item_n`.
fn leftover(app: &PurgeApp, n: usize) -> Result<&LeftoverItem, String> {
    app.model
        .flow
        .leftovers
        .items()
        .get(n.wrapping_sub(1))
        .ok_or_else(|| format!("no leftover {n}"))
}

/// The row `Item_n` is in the detail pane.
fn in_pane(app: &PurgeApp, n: usize) -> Result<(), String> {
    let item = leftover(app, n)?;
    want(
        app.model.flow.leftovers.selected() == Some(&item.candidate_id),
        format!("{} is not in the pane", item.display_name),
    )
}

/// Scrolls the list of leftovers to its top or its end.
fn leftovers_scroll(app: &mut PurgeApp, end: bool) {
    let v = &mut app.view;
    let to = if end {
        (v.left_content - v.left_area.h).max(0.0)
    } else {
        0.0
    };
    v.left_scroll.jump_to(to, v.left_content, v.left_area.h);
}

/// The labels of the detail pane's notes (`DNote_n`).
fn pane_notes(app: &PurgeApp) -> Vec<String> {
    app.ctls
        .iter()
        .filter(|c| c.id.0 == "DNote")
        .map(|c| c.label.clone())
        .collect()
}

/// The steps of package 16 in the review the walk holds: clicks and Space tick and untick rows
/// and keep the others; rows that cannot be ticked only come into the pane; the Tidy-up group,
/// the Other users section, the notes, a hint's "Open Settings" (never opened by the walk) and
/// "Always keep this" with its rule on the Settings card, removed there again.
fn leftovers_m4_steps() -> Vec<Step> {
    vec![
        Step {
            // The user's choice (2026-12-02), as on the Programs list: plain clicks tick several
            // rows one after another, and a second click on a ticked one unticks it.
            name: "leftovers-clicks-add-and-remove",
            act: |app, cx| {
                untick_leftovers(app);
                let rows: Vec<usize> = clickable_leftovers(app)
                    .into_iter()
                    .filter(|&n| leftover(app, n).is_ok_and(|i| i.selectable()))
                    .take(2)
                    .collect();
                let [a, b] = rows[..] else {
                    app.note = format!("two rows to click, found {rows:?}");
                    return;
                };
                click_leftover(app, cx, a);
                click_leftover(app, cx, b);
                app.note = format!("{a} {b} {:?}", ticked_leftovers(app));
                click_leftover(app, cx, a);
            },
            check: |app| {
                let mut parts = app.note.splitn(3, ' ');
                let a: usize = parts
                    .next()
                    .and_then(|s| s.parse().ok())
                    .ok_or(app.note.clone())?;
                let b: usize = parts
                    .next()
                    .and_then(|s| s.parse().ok())
                    .ok_or(app.note.clone())?;
                let both = parts.next().unwrap_or_default();
                want(
                    both == format!("{:?}", [a.min(b), a.max(b)]),
                    format!("clicks on {a} and {b} ticked {both}"),
                )?;
                let got = ticked_leftovers(app);
                want(
                    got == vec![b],
                    format!("a second click on {a} left {got:?}"),
                )?;
                in_pane(app, a)?;
                Ok(format!("{a} and {b}, then {got:?}"))
            },
            settle: 500,
        },
        Step {
            // Space ticks the row with the keyboard; the arrows move to the next row and show
            // it, ticking nothing.
            name: "leftovers-space-ticks",
            act: |app, cx| {
                let ticked = ticked_leftovers(app);
                let Some(n) = clickable_leftovers(app).into_iter().find(|&n| {
                    !ticked.contains(&n) && leftover(app, n).is_ok_and(|i| i.selectable())
                }) else {
                    app.note = "no row to tick".to_string();
                    return;
                };
                app.focus.focus(Id("Item", n as u32));
                app.press_key(cx, KeyName::Char(' '), NONE);
                let after_space = ticked_leftovers(app);
                app.press_key(cx, KeyName::Down, NONE);
                app.note = format!("{n} {after_space:?}");
            },
            check: |app| {
                let (n, after_space) = app.note.split_once(' ').ok_or(app.note.clone())?;
                let n: usize = n.parse().map_err(|_| app.note.clone())?;
                let item = leftover(app, n)?;
                want(
                    after_space.contains(&n.to_string()) && item.checked,
                    format!("Space on {n} gave {after_space}"),
                )?;
                want(
                    format!("{:?}", ticked_leftovers(app)) == after_space,
                    "the Down arrow ticked or unticked a row",
                )?;
                want(
                    app.model.flow.leftovers.selected() != Some(&item.candidate_id),
                    "the Down arrow did not move the pane",
                )?;
                Ok(format!("Space ticked {n}; ticked {after_space}"))
            },
            settle: 500,
        },
        Step {
            name: "leftovers-new-kinds",
            act: |app, _| leftovers_scroll(app, true),
            check: |app| {
                let l = &app.model.flow.leftovers;
                let kinds: Vec<String> = l.groups().iter().map(|g| g.name.clone()).collect();
                let tidy = l
                    .groups()
                    .iter()
                    .position(|g| g.kind == GroupKind::TidyUp)
                    .ok_or(format!("no Tidy-up group in {kinds:?}"))?;
                let g = &l.groups()[tidy];
                want(
                    g.name == ltext::GROUP_TIDY_UP,
                    format!("Tidy-up is {:?}", g.name),
                )?;
                want(!g.expanded, "the Tidy-up group starts closed")?;
                want(!l.group_can_tick(tidy), "the Tidy-up group has a box")?;
                want(
                    app.ctl(Id("GroupTick", tidy as u32 + 1)).is_none(),
                    "a box is drawn on Tidy-up",
                )?;
                let others = l
                    .groups()
                    .iter()
                    .position(|g| g.kind == GroupKind::OtherUsers)
                    .ok_or(format!("no Other users section in {kinds:?}"))?;
                want(
                    l.groups()[others].is_section && others + 1 == l.groups().len(),
                    "Other users is the last section",
                )?;
                for (what, f) in [
                    (
                        "new scanner",
                        LeftoverItem::is_new_scanner as fn(&LeftoverItem) -> bool,
                    ),
                    ("pack", LeftoverItem::is_kb_pack),
                    ("tidy-up", LeftoverItem::is_tidy_up),
                    ("other user", LeftoverItem::is_other_profile),
                    ("report only", LeftoverItem::is_report_only),
                ] {
                    let n = leftover_where(app, f).ok_or(format!("no {what} row"))?;
                    want(
                        !leftover(app, n)?.checked,
                        format!("the {what} row is ticked"),
                    )?;
                }
                Ok(kinds.join(", "))
            },
            settle: 600,
        },
        Step {
            name: "leftovers-click-report-only",
            act: |app, cx| {
                let n = leftover_where(app, |i| i.is_report_only() && !i.is_other_profile())
                    .unwrap_or(0);
                app.note = n.to_string();
                click_leftover(app, cx, n);
            },
            check: |app| {
                let n: usize = app.note.parse().unwrap_or(0);
                want(
                    !leftover(app, n)?.checked,
                    "a click ticked a report-only row",
                )?;
                in_pane(app, n)?;
                let hint = label_of(app, "DHintText");
                want(
                    hint == ltext::HINT_DEFENDER,
                    format!("the hint says {hint:?}"),
                )?;
                want(
                    label_of(app, "DHintSettingsLink") == ltext::OPEN_SETTINGS,
                    "no \"Open Settings\"",
                )?;
                want(
                    app.ctl(id("KeepAlwaysButton")).is_none(),
                    "a report-only row offers Always keep",
                )?;
                Ok(hint)
            },
            settle: 600,
        },
        Step {
            name: "leftovers-hint-not-opened",
            act: |app, cx| {
                app.click(cx, id("DHintSettingsLink"));
            },
            check: |app| {
                want(
                    app.opened_page == Some("windowsdefender://threatsettings"),
                    format!("the link chose {:?}", app.opened_page),
                )?;
                Ok("Windows Security's page, not opened by the walk".to_string())
            },
            settle: 300,
        },
        Step {
            name: "leftovers-click-other-user",
            act: |app, cx| {
                let n = leftover_where(app, LeftoverItem::is_other_profile).unwrap_or(0);
                app.note = n.to_string();
                click_leftover(app, cx, n);
            },
            check: |app| {
                let n: usize = app.note.parse().unwrap_or(0);
                want(
                    !leftover(app, n)?.checked,
                    "a click ticked another user's row",
                )?;
                in_pane(app, n)?;
                let notes = pane_notes(app);
                want(
                    notes.first().is_some_and(|t| t.contains("Alex")),
                    format!("the notes say {notes:?}"),
                )?;
                Ok(notes.join(" | "))
            },
            settle: 600,
        },
        Step {
            name: "leftovers-pack-notes",
            act: |app, _| {
                let Some(n) = leftover_where(app, LeftoverItem::is_kb_pack) else {
                    return;
                };
                let c = app.model.flow.leftovers.items()[n - 1].candidate_id;
                let r = app.model.flow.leftovers.select(c);
                app.model.flow.ltake(r);
                app.note = n.to_string();
            },
            check: |app| {
                let n: usize = app.note.parse().unwrap_or(0);
                in_pane(app, n)?;
                let notes = pane_notes(app);
                for note in [ltext::NOTE_NEW_SCANNER, ltext::NOTE_KB_PACK] {
                    want(
                        notes.iter().any(|t| t == note),
                        format!("no {note:?} in {notes:?}"),
                    )?;
                }
                Ok(format!("{} notes", notes.len()))
            },
            settle: 600,
        },
        Step {
            name: "leftovers-keep-offered",
            act: |app, _| {
                leftovers_scroll(app, false);
                let l = &app.model.flow.leftovers;
                let Some(&i) = l
                    .groups()
                    .first()
                    .and_then(|g| g.items.iter().find(|&&i| l.items()[i].selectable()))
                else {
                    return;
                };
                let c = l.items()[i].candidate_id;
                let l = &mut app.model.flow.leftovers;
                l.set_checked(&c, true);
                let r = l.select(c);
                app.model.flow.ltake(r);
                app.note = (i + 1).to_string();
            },
            check: |app| {
                let n: usize = app.note.parse().unwrap_or(0);
                in_pane(app, n)?;
                want(
                    label_of(app, "KeepAlwaysButton") == ltext::KEEP_ALWAYS,
                    "no \"Always keep this\"",
                )?;
                Ok(leftover(app, n)?.display_name.clone())
            },
            settle: 600,
        },
        Step {
            name: "leftovers-always-keep",
            act: |app, cx| {
                app.click(cx, id("KeepAlwaysButton"));
            },
            check: |app| {
                let n: usize = app.note.parse().unwrap_or(0);
                let item = leftover(app, n)?;
                let l = &app.model.flow.leftovers;
                want(
                    item.kept && !item.checked,
                    "the row is not kept and unticked",
                )?;
                want(
                    l.keep_rules().rules().len() == 1 && l.kept_count() >= 1,
                    format!("{} rules", l.keep_rules().rules().len()),
                )?;
                want(
                    app.ctl(id("KeepAlwaysButton")).is_none(),
                    "Always keep is still offered",
                )?;
                Ok(l.keep_rules().rules()[0].text())
            },
            settle: 600,
        },
        Step {
            name: "leftovers-click-kept",
            act: |app, cx| {
                let n: usize = app.note.parse().unwrap_or(0);
                click_leftover(app, cx, n);
            },
            check: |app| {
                let n: usize = app.note.parse().unwrap_or(0);
                let item = leftover(app, n)?;
                want(item.kept && !item.checked, "a click ticked a kept row")?;
                in_pane(app, n)?;
                let chip = app
                    .ctl(Id("Item", n as u32))
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                want(
                    chip.contains(ltext::A11Y_KEPT),
                    format!("the row reads {chip:?}"),
                )?;
                Ok(chip)
            },
            settle: 500,
        },
        page_step("keep-to-settings", |app, cx| {
            app.press_key(cx, KeyName::Char('6'), CTRL);
            let v = &mut app.view;
            let content = v.page_content.max(20_000.0);
            v.page_scroll.jump_to(content, content, v.page_area.h);
        }),
        Step {
            name: "settings-keep-and-packs",
            act: |app, _| {
                let v = &mut app.view;
                let to = (v.assist.settings_offset - v.page_area.h).max(0.0);
                v.page_scroll.jump_to(to, v.page_content, v.page_area.h);
            },
            check: |app| {
                want(app.model.page == Page::Settings, "on Settings")?;
                has(app, "CardKeep")?;
                has(app, "CardPacks")?;
                let rules = label_of(app, "KeepRuleList");
                want(rules == "1 rule", format!("KeepRuleList says {rules:?}"))?;
                let rule = app
                    .ctl(Id("KeepRuleText", 1))
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                let kept = app.model.flow.leftovers.keep_rules().rules()[0].text();
                want(rule == kept, format!("the rule reads {rule:?}"))?;
                has_id(app, Id("KeepRuleRemove", 1))?;
                let packs = label_of(app, "KbPackList");
                let n = purge_client::sample::sample_packs().packs.len();
                want(
                    packs == format!("{n} packs"),
                    format!("KbPackList says {packs:?}"),
                )?;
                for k in 1..=n {
                    has_id(app, Id("KbPackText", k as u32))?;
                }
                Ok(format!("{rules}; {packs}"))
            },
            settle: 700,
        },
        Step {
            name: "settings-keep-removed",
            act: |app, cx| {
                app.click(cx, Id("KeepRuleRemove", 1));
            },
            check: |app| {
                let n: usize = app.note.parse().unwrap_or(0);
                let item = leftover(app, n)?;
                let l = &app.model.flow.leftovers;
                want(l.keep_rules().rules().is_empty(), "the rule is still there")?;
                want(!item.kept && item.selectable(), "the row is still kept")?;
                want(!item.checked, "removing the rule ticked the row")?;
                let rules = label_of(app, "KeepRuleList");
                want(
                    rules == ltext_keep_none(),
                    format!("KeepRuleList says {rules:?}"),
                )?;
                Ok(rules)
            },
            settle: 600,
        },
        page_step("keep-back-to-leftovers", |app, cx| {
            app.press_key(cx, KeyName::Char('3'), CTRL);
            leftovers_scroll(app, false);
        }),
    ]
}

/// What the "Always keep" card says without a rule.
fn ltext_keep_none() -> &'static str {
    crate::screens::KEEP_NONE
}

fn on(app: &PurgeApp, page: Page, design: Design) -> Result<String, String> {
    want(
        app.model.prefs.design == design,
        format!("design is {:?}", app.model.prefs.design),
    )?;
    want(
        app.model.page == page,
        format!("page is {:?}", app.model.page),
    )?;
    want(app.ctls.len() > 12, "controls are declared")?;
    Ok(format!("{} controls", app.ctls.len()))
}

macro_rules! page {
    ($name:literal, $page:expr, $key:literal, $design:expr) => {
        Step {
            name: $name,
            act: |app, cx| {
                app.set_design(cx, $design);
                app.press_key(cx, KeyName::Char($key), CTRL);
            },
            check: |a| on(a, $page, $design),
            settle: 800,
        }
    };
}

/// The flow of the standard look: the run and then the review of its leftovers on one page.
fn flow_steps() -> Vec<Step> {
    vec![
        Step {
            name: "flow-select",
            act: |app, cx| click_row(app, cx, 4),
            check: |app| {
                want(
                    app.model.programs.sel.len() == 1,
                    format!("{} selected", app.model.programs.sel.len()),
                )?;
                Ok("one program selected".to_string())
            },
            settle: 500,
        },
        Step {
            name: "flow-confirm",
            act: |app, cx| {
                app.click(cx, id("UninstallButton"));
            },
            check: |app| {
                want(app.model.flow.confirm.is_some(), "the confirmation opens")?;
                let c = app.model.flow.page.controller();
                want(
                    c.state_of(purge_ui_model::pipeline::UninstallStep::Run)
                        == purge_ui_model::pipeline::StepState::Pending,
                    "nothing runs before it is confirmed",
                )?;
                Ok("open".to_string())
            },
            settle: 1800,
        },
        Step {
            name: "flow-runs",
            act: |app, cx| {
                app.click(cx, id("ConfirmUninstallButton"));
            },
            check: |app| {
                want(app.model.page == Page::Pipeline, "on the pipeline page")?;
                want(app.model.flow.page.is_busy(), "running")?;
                for name in [
                    "StepperHost",
                    "StepCaption",
                    "ProgressText",
                    "ProgramNameText",
                    "CommandText",
                ] {
                    has(app, name)?;
                }
                want(
                    app.ctl(id("MoveButton")).is_none(),
                    "no review while it runs",
                )?;
                Ok("running".to_string())
            },
            settle: 1500,
        },
        Step {
            name: "flow-arrives-at-review",
            act: nothing,
            check: |app| {
                want(
                    app.model.page == Page::Pipeline,
                    "still on the pipeline page",
                )?;
                let l = &app.model.flow.leftovers;
                want(
                    l.phase() == LeftoversPhase::Review,
                    format!("the review is there, is {:?}", l.phase()),
                )?;
                has(app, "MoveButton")?;
                for c in &app.ctls {
                    if c.id.0 == "ItemTick" {
                        let item = l.items().get(c.id.1 as usize - 1).ok_or("no item")?;
                        want(
                            c.role == Role::Check(Some(item.checked)),
                            "boxes show the model",
                        )?;
                    }
                }
                let program = &app.model.flow.page.view(app.model.flow_env()).program_name;
                want(
                    l.program_name() == program,
                    format!("the review is {}'s, not {}", program, l.program_name()),
                )?;
                Ok(format!(
                    "review in the flow, {} ticked of {}",
                    l.selected_count(),
                    l.selectable_count()
                ))
            },
            settle: 9000,
        },
        Step {
            name: "flow-moved",
            act: |app, cx| {
                app.click(cx, id("MoveButton"));
            },
            check: |app| {
                want(
                    app.model.page == Page::Pipeline,
                    "the result stays in the flow",
                )?;
                want(
                    app.model.flow.leftovers.phase() == LeftoversPhase::Result,
                    format!("moved, is {:?}", app.model.flow.leftovers.phase()),
                )?;
                for name in [
                    "ResultTitleText",
                    "UndoAllButton",
                    "DoneButton",
                    "StepperHost",
                ] {
                    has(app, name)?;
                }
                Ok(app.model.flow.leftovers.result_title_text().to_string())
            },
            settle: 5000,
        },
        Step {
            name: "flow-done",
            act: |app, cx| {
                app.click(cx, id("DoneButton"));
            },
            check: |app| {
                want(
                    app.model.page == Page::Programs,
                    "Done goes back to Programs",
                )?;
                want(!app.model.flow.page.is_busy(), "nothing runs")?;
                Ok("back on Programs".to_string())
            },
            settle: 800,
        },
    ]
}

/// The look's choices: presets in light and dark, the transitions, and none.
fn appearance_steps() -> Vec<Step> {
    vec![
        page_step("settings-again", |app, cx| {
            app.press_key(cx, KeyName::Char('6'), CTRL);
        }),
        Step {
            name: "preset-teal-light",
            act: |app, cx| {
                app.click(cx, crate::screens::swatch_id(Preset::Teal.index()));
                app.press_key(cx, KeyName::Char('1'), CTRL);
            },
            check: |app| {
                want(
                    app.model.prefs.preset == Preset::Teal,
                    "a click on the swatch chose Teal",
                )?;
                want(
                    app.pal.accent == Preset::Teal.palette(false, None).accent,
                    "the palette is Teal's",
                )?;
                Ok("Teal, light".to_string())
            },
            settle: 800,
        },
        Step {
            name: "preset-teal-dark",
            act: |app, cx| app.set_theme(cx, ThemeChoice::Dark),
            check: |app| {
                want(app.pal.dark, "dark")?;
                want(
                    app.pal.accent == Preset::Teal.palette(true, None).accent,
                    "the palette is Teal's dark one",
                )?;
                Ok("Teal, dark".to_string())
            },
            settle: 700,
        },
        page_step("settings-dark", |app, cx| {
            app.press_key(cx, KeyName::Char('6'), CTRL);
        }),
        Step {
            name: "preset-rose-dark-settings",
            act: |app, cx| {
                app.focus.focus(id("ColourChoice"));
                // Enter opens the menu on Teal; Rose is three further down.
                app.press_key(cx, KeyName::Enter, NONE);
                for _ in 0..(Preset::Rose.index() - Preset::Teal.index()) {
                    app.press_key(cx, KeyName::Down, NONE);
                }
                app.press_key(cx, KeyName::Enter, NONE);
            },
            check: |app| {
                want(
                    app.model.prefs.preset == Preset::Rose,
                    format!("the drop-down chose {:?}", app.model.prefs.preset),
                )?;
                want(app.pal.dark, "still dark")?;
                Ok("Rose, dark".to_string())
            },
            settle: 800,
        },
        Step {
            name: "preset-rose-light-history",
            act: |app, cx| {
                app.set_theme(cx, ThemeChoice::Light);
                app.press_key(cx, KeyName::Char('4'), CTRL);
            },
            check: |app| {
                want(!app.pal.dark, "light")?;
                want(app.model.page == Page::History, "on History")?;
                Ok("Rose, light".to_string())
            },
            settle: 800,
        },
        page_step("settings-light", |app, cx| {
            app.press_key(cx, KeyName::Char('6'), CTRL);
        }),
        Step {
            name: "backdrop-by-keys",
            act: |app, cx| {
                // From Acrylic (the last) up to Mica.
                app.focus.focus(id("BackdropChoice"));
                app.press_key(cx, KeyName::Enter, NONE);
                app.press_key(cx, KeyName::Up, NONE);
                app.press_key(cx, KeyName::Enter, NONE);
            },
            check: |app| {
                want(
                    app.model.prefs.backdrop == Backdrop::Mica,
                    format!("chose {:?}", app.model.prefs.backdrop),
                )?;
                let said = app
                    .ctl(id("BackdropChoice"))
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                want(
                    said.contains("Window backdrop"),
                    format!("the drop-down is named {said:?}"),
                )?;
                Ok("Mica".to_string())
            },
            settle: 600,
        },
        // ---- UI-FULLFROST: the backdrop's cover and strength ----
        Step {
            name: "glass-whole-window-by-keys",
            act: |app, cx| {
                // "Title and rail" down to "Whole window", then the slider two steps up.
                app.focus.focus(id("BackdropCoversChoice"));
                app.press_key(cx, KeyName::Enter, NONE);
                app.press_key(cx, KeyName::Down, NONE);
                app.press_key(cx, KeyName::Enter, NONE);
                app.focus.focus(id("BackdropStrength"));
                app.press_key(cx, KeyName::Right, NONE);
                app.press_key(cx, KeyName::Right, NONE);
            },
            check: |app| {
                let g = app.model.prefs.glass;
                want(
                    g.covers == crate::look::Covers::Window,
                    format!("covers {:?}", g.covers),
                )?;
                let to = (crate::glass::STRENGTH_DEFAULT + 10).min(100);
                want(
                    g.strength == to,
                    format!("strength {} (want {to})", g.strength),
                )?;
                let c = app
                    .ctl(id("BackdropStrength"))
                    .ok_or("no strength slider")?;
                want(
                    c.role == Role::Slider(f32::from(to)) && c.label == "Backdrop strength",
                    format!("the slider says {:?} {:?}", c.label, c.role),
                )?;
                want(!c.disabled, "the slider is usable")?;
                Ok(format!("whole window, {to}%"))
            },
            settle: 600,
        },
        Step {
            name: "glass-strength-by-pointer",
            act: |app, cx| {
                // A press a fifth of the way along the slider's travel, then the arrows
                // and Home.
                if let Some(r) = app.ctl(id("BackdropStrength")).map(|c| c.rect) {
                    let t = mdshared_ui::slider::THUMB;
                    app.click_at(cx, r.x + t / 2.0 + 0.2 * (r.w - t), r.cy());
                }
                app.note = app.model.prefs.glass.strength.to_string();
                app.press_key(cx, KeyName::Left, NONE);
                app.press_key(cx, KeyName::PageUp, NONE);
            },
            check: |app| {
                want(app.note == "20", format!("the press set {}", app.note))?;
                let s = app.model.prefs.glass.strength;
                want(s == 40, format!("Left then Page Up gave {s}"))?;
                Ok("20% by a press, 40% by the keys".to_string())
            },
            settle: 600,
        },
        Step {
            name: "glass-strength-press-lost",
            act: |app, cx| {
                // The thumb in hand at 40 %, the press lost (PressLost alone): the move after
                // it to the far end of the slider changes nothing.
                if let Some(r) = app.ctl(id("BackdropStrength")).map(|c| c.rect) {
                    let t = mdshared_ui::slider::THUMB;
                    press_at(
                        app,
                        cx,
                        r.x + t / 2.0 + 0.4 * (r.w - t),
                        r.cy(),
                        Button::Left,
                    );
                    app.event(
                        cx,
                        Event::PressLost {
                            button: Button::Left,
                        },
                    );
                    app.event(
                        cx,
                        Event::PointerMove {
                            x: r.right(),
                            y: r.cy(),
                        },
                    );
                }
            },
            check: |app| {
                let s = app.model.prefs.glass.strength;
                want(s == 40, format!("the move after the lost press set {s}"))?;
                want(app.pressed.is_none(), "the slider is still held")?;
                Ok("the slider let go at 40%".to_string())
            },
            settle: 400,
        },
        Step {
            // The number beside the slider (toolkit `NumberField`): its up button, the arrows
            // and Page Up, typed text committed by Enter, and Escape putting typed text back.
            name: "glass-strength-number",
            act: |app, cx| {
                let value = crate::screens::STRENGTH_VALUE;
                if let Some(r) = app.ctl(value).map(|c| c.rect) {
                    let up = app.view.strength_num.up_rect(r);
                    app.click_at(cx, up.cx(), up.cy());
                }
                app.note = app.model.prefs.glass.strength.to_string();
                app.focus.focus(value);
                app.press_key(cx, KeyName::Down, NONE);
                app.press_key(cx, KeyName::PageUp, NONE);
                app.note += &format!(" {}", app.model.prefs.glass.strength);
                app.press_key(cx, KeyName::Char('a'), CTRL);
                app.type_text(cx, "33");
                app.note += &format!(" {}", app.model.prefs.glass.strength);
                app.press_key(cx, KeyName::Enter, NONE);
                app.type_text(cx, "9");
                app.press_key(cx, KeyName::Escape, NONE);
            },
            check: |app| {
                want(
                    app.note == "45 65 65",
                    format!("up button, Down, Page Up, typing gave {}", app.note),
                )?;
                let s = app.model.prefs.glass.strength;
                want(s == 33, format!("Enter committed {s}"))?;
                want(
                    app.view.strength_num.text() == "33",
                    format!("Escape left {:?}", app.view.strength_num.text()),
                )?;
                let c = app
                    .ctl(crate::screens::STRENGTH_VALUE)
                    .ok_or("no strength number")?;
                want(
                    c.role == Role::Spin(33.0) && c.label == "Backdrop strength, percent",
                    format!("the number says {:?} {:?}", c.label, c.role),
                )?;
                Ok("45, 65, typed 33".to_string())
            },
            settle: 500,
        },
        Step {
            name: "glass-waits-without-a-backdrop",
            act: |app, cx| app.set_backdrop(cx, Backdrop::Off),
            check: |app| {
                for name in [
                    "BackdropCoversChoice",
                    "BackdropStrength",
                    "BackdropStrengthValue",
                ] {
                    let c = app.ctl(id(name)).ok_or(format!("no {name}"))?;
                    want(c.disabled && !c.focusable, format!("{name} still usable"))?;
                }
                Ok("both wait".to_string())
            },
            settle: 500,
        },
        Step {
            name: "glass-back",
            act: |app, cx| {
                app.set_backdrop(cx, Backdrop::Mica);
                app.set_covers(cx, crate::look::Covers::Chrome);
                app.set_strength(cx, crate::glass::STRENGTH_DEFAULT);
            },
            check: |app| {
                want(
                    app.model.prefs.glass == crate::glass::GlassPrefs::default(),
                    "back to the defaults",
                )?;
                Ok("title and rail, the default strength".to_string())
            },
            settle: 500,
        },
        Step {
            name: "transition-by-keys",
            act: |app, cx| {
                app.focus.focus(id("TransitionChoice"));
                app.press_key(cx, KeyName::Enter, NONE);
                // From Slide (the third) down to Scale (the seventh).
                for _ in 0..4 {
                    app.press_key(cx, KeyName::Down, NONE);
                }
                app.press_key(cx, KeyName::Enter, NONE);
                app.note = format!("{}", app.view.preview_tx.running());
            },
            check: |app| {
                want(
                    app.model.prefs.transition == Transition::Scale,
                    format!("chose {:?}", app.model.prefs.transition),
                )?;
                Ok("Scale; its preview played".to_string())
            },
            settle: 120,
        },
        Step {
            name: "transition-scale-midway",
            act: |app, cx| app.press_key(cx, KeyName::Char('1'), CTRL),
            check: |app| {
                want(app.view.page_tx.running(), "the page is still scaling in")?;
                Ok("midway".to_string())
            },
            settle: 90,
        },
        Step {
            name: "transition-depth-midway",
            act: |app, cx| {
                app.set_transition(cx, Transition::Depth);
                app.press_key(cx, KeyName::Char('5'), CTRL);
            },
            check: |app| {
                want(app.view.page_tx.running(), "the page is still settling")?;
                Ok("midway".to_string())
            },
            settle: 120,
        },
        Step {
            name: "transition-none-is-still",
            act: |app, cx| {
                app.set_transition(cx, Transition::None);
                app.press_key(cx, KeyName::Char('1'), CTRL);
            },
            check: |app| {
                want(!app.view.page_tx.running(), "no motion")?;
                want(app.model.page == Page::Programs, "on Programs")?;
                Ok("none".to_string())
            },
            settle: 60,
        },
        // UI-REDRAW: a page coming in is drawn once and laid over the old one from then on, and
        // a click on it is passed over until it is in place.
        Step {
            name: "paint-matches-the-toolkit",
            act: |_, _| {},
            check: |app| match &app.paint_check {
                Some(Ok(n)) => Ok(format!("{n} boxes and gradients, pixel for pixel")),
                Some(Err(e)) => Err(e.clone()),
                None => Err("not checked".to_string()),
            },
            settle: 10,
        },
        Step {
            name: "transition-away-plainly",
            act: |app, cx| app.press_key(cx, KeyName::Char('3'), CTRL),
            check: |app| {
                want(app.model.page == Page::Leftovers, "on Leftovers")?;
                Ok("Leftovers".to_string())
            },
            settle: 60,
        },
        Step {
            name: "transition-lays-the-held-page",
            act: |app, cx| {
                app.set_transition(cx, Transition::Depth);
                app.press_key(cx, KeyName::Char('1'), CTRL);
            },
            check: |app| {
                want(app.view.page_tx.running(), "the page is still settling")?;
                want(!app.view.page_drawn, "the last frame drew the page again")?;
                want(
                    app.ctl(crate::screens::programs_tab_id(Tab::Apps))
                        .is_some(),
                    "the held page's controls are declared",
                )?;
                Ok("laid, not drawn".to_string())
            },
            settle: 60,
        },
        Step {
            name: "transition-passes-over-a-click",
            act: |app, cx| {
                let from = app.model.programs.tab;
                app.note = format!("{from:?}");
                let to = if from == Tab::Apps {
                    Tab::Components
                } else {
                    Tab::Apps
                };
                app.click(cx, crate::screens::programs_tab_id(to));
            },
            check: |app| {
                want(app.view.page_tx.running(), "the page is still settling")?;
                want(
                    format!("{:?}", app.model.programs.tab) == app.note,
                    format!("the click went through: {:?}", app.model.programs.tab),
                )?;
                Ok("passed over".to_string())
            },
            settle: 20,
        },
        Step {
            name: "transition-in-place-takes-clicks",
            act: |app, cx| {
                let to = if app.model.programs.tab == Tab::Apps {
                    Tab::Components
                } else {
                    Tab::Apps
                };
                app.click(cx, crate::screens::programs_tab_id(to));
                app.set_transition(cx, Transition::None);
            },
            check: |app| {
                want(!app.view.page_tx.running(), "still moving")?;
                want(
                    format!("{:?}", app.model.programs.tab) != app.note,
                    "the click was passed over",
                )?;
                Ok(format!("{:?}", app.model.programs.tab))
            },
            settle: 100,
        },
        Step {
            name: "transition-tab-back",
            act: |app, cx| {
                let back = Tab::ALL
                    .iter()
                    .copied()
                    .find(|t| format!("{t:?}") == app.note);
                if let Some(t) = back {
                    app.click(cx, crate::screens::programs_tab_id(t));
                }
            },
            check: |app| {
                want(
                    format!("{:?}", app.model.programs.tab) == app.note,
                    "the tab is not back",
                )?;
                Ok(app.note.clone())
            },
            settle: 100,
        },
    ]
}

/// Bold: every page, the palette, the rail's card, the command field, dark and contrast.
fn bold_steps() -> Vec<Step> {
    vec![
        Step {
            name: "bold-keeps-state",
            act: |app, cx| {
                app.set_transition(cx, Transition::Fade);
                click_row(app, cx, 2);
                app.note = format!("{:?}", app.model.programs.selected());
                app.set_preset(cx, Preset::Violet);
                app.set_design(cx, Design::Bold);
            },
            check: |app| {
                on(app, Page::Programs, Design::Bold)?;
                want(
                    !app.model.programs.sel.is_empty()
                        && app.note == format!("{:?}", app.model.programs.selected()),
                    "the selection is kept",
                )?;
                Ok("Bold, violet, same selection".to_string())
            },
            settle: 800,
        },
        Step {
            name: "bold-palette",
            act: |app, cx| {
                app.press_key(cx, KeyName::Char('k'), CTRL);
                app.type_text(cx, "quar");
            },
            check: |app| {
                let p = app
                    .view
                    .palette
                    .as_ref()
                    .ok_or("Ctrl+K opened no palette")?;
                want(
                    p.query() == "quar",
                    format!("the palette's query is {:?}", p.query()),
                )?;
                want(
                    p.selected_id() == Some(4),
                    format!("it found {:?}", p.selected_id()),
                )?;
                Ok("palette open, Quarantine found".to_string())
            },
            settle: 700,
        },
        // The palette's query box on the toolkit's pointer route (its whole field input).
        Step {
            name: "palette-right-click-menu",
            act: |app, cx| {
                let Some(r) = app.view.palette.as_ref().map(|p| p.field_rect()) else {
                    return;
                };
                press_at(app, cx, r.cx(), r.cy(), Button::Right);
            },
            check: |app| {
                let p = app.view.palette.as_ref().ok_or("the palette closed")?;
                want(p.edit_menu_open(), "a right click opened no edit menu")?;
                Ok("the query box's edit menu is open".to_string())
            },
            settle: 400,
        },
        Step {
            name: "palette-menu-takes-escape",
            act: |app, cx| app.press_key(cx, KeyName::Escape, NONE),
            check: |app| {
                let p = app
                    .view
                    .palette
                    .as_ref()
                    .ok_or("Escape closed the palette, not its menu")?;
                want(!p.edit_menu_open(), "the menu is still open")?;
                want(p.query() == "quar", format!("the query is {:?}", p.query()))?;
                Ok("Escape closed the menu only".to_string())
            },
            settle: 300,
        },
        Step {
            name: "palette-press-lost",
            act: |app, cx| {
                // A press on the found row, lost (PressLost alone), then a release on the same
                // row: a release after a lost press chooses nothing (Palette::cancel).
                let Some(r) = app.view.palette.as_ref().map(|p| p.row_rect(0)) else {
                    return;
                };
                let (x, y) = (r.cx(), r.cy());
                press_at(app, cx, x, y, Button::Left);
                app.event(
                    cx,
                    Event::PressLost {
                        button: Button::Left,
                    },
                );
                release_at(app, cx, x, y);
            },
            check: |app| {
                let p = app
                    .view
                    .palette
                    .as_ref()
                    .ok_or("the release after a lost press chose a row")?;
                want(
                    p.selected_id() == Some(4),
                    format!("the palette lost its row: {:?}", p.selected_id()),
                )?;
                Ok("nothing chosen".to_string())
            },
            settle: 300,
        },
        Step {
            name: "bold-palette-runs",
            act: |app, cx| app.press_key(cx, KeyName::Enter, NONE),
            check: |app| {
                want(app.view.palette.is_none(), "closed")?;
                on(app, Page::Quarantine, Design::Bold)?;
                want(
                    app.focus.focused() == Some(crate::screens::nav_id(Page::Quarantine)),
                    format!(
                        "the keyboard went with the page, is on {:?}",
                        app.focus.focused()
                    ),
                )?;
                Ok("Quarantine".to_string())
            },
            settle: 800,
        },
        page!("bold-pipeline", Page::Pipeline, '2', Design::Bold),
        page!("bold-leftovers", Page::Leftovers, '3', Design::Bold),
        page!("bold-history", Page::History, '4', Design::Bold),
        page!("bold-settings", Page::Settings, '6', Design::Bold),
        // The compact rail says what an icon is when the pointer is over it.
        Step {
            name: "bold-rail-hover",
            act: |app, cx| {
                if let Some(r) = app
                    .ctl(crate::screens::nav_id(Page::History))
                    .map(|c| c.rect)
                {
                    app.event(
                        cx,
                        Event::PointerMove {
                            x: r.cx(),
                            y: r.cy(),
                        },
                    );
                }
            },
            check: |app| {
                let tip = app
                    .ctl(Id("NavTip", 0))
                    .ok_or("no card beside the rail's item")?;
                want(
                    tip.label.starts_with("History"),
                    format!("the card says {:?}", tip.label),
                )?;
                want(tip.label.ends_with("Ctrl+4"), "the card names the shortcut")?;
                Ok(tip.label.clone())
            },
            settle: 700,
        },
        Step {
            name: "bold-command-field",
            act: |app, cx| {
                app.click(cx, id("CommandField"));
            },
            check: |app| {
                want(
                    app.view.palette.is_some(),
                    "the field in the title row opens the palette",
                )?;
                want(
                    app.ctl(Id("NavTip", 0)).is_none(),
                    "the rail's card is gone",
                )?;
                Ok("palette open".to_string())
            },
            settle: 700,
        },
        Step {
            name: "bold-programs",
            act: |app, cx| {
                app.press_key(cx, KeyName::Escape, NONE);
                app.press_key(cx, KeyName::Char('1'), CTRL);
            },
            check: |a| on(a, Page::Programs, Design::Bold),
            settle: 800,
        },
        Step {
            name: "bold-dark",
            act: |app, cx| {
                app.press_key(cx, KeyName::Escape, NONE);
                app.set_theme(cx, ThemeChoice::Dark);
                app.press_key(cx, KeyName::Char('5'), CTRL);
            },
            check: |app| {
                want(app.pal.dark, "dark")?;
                Ok("dark".to_string())
            },
            settle: 800,
        },
        page_step("bold-dark-programs", |app, cx| {
            app.press_key(cx, KeyName::Char('1'), CTRL);
        }),
        Step {
            name: "bold-backdrop-acrylic",
            act: |app, cx| app.set_backdrop(cx, Backdrop::Acrylic),
            check: |app| {
                on(app, Page::Programs, Design::Bold)?;
                want(app.model.prefs.backdrop == Backdrop::Acrylic, "Acrylic")?;
                Ok("Bold over Acrylic".to_string())
            },
            settle: 600,
        },
        Step {
            name: "bold-backdrop-off",
            act: |app, cx| app.set_backdrop(cx, Backdrop::Off),
            check: |app| {
                want(app.model.prefs.backdrop == Backdrop::Off, "Off")?;
                Ok("Bold, flat".to_string())
            },
            settle: 600,
        },
        Step {
            name: "bold-high-contrast",
            act: |app, cx| {
                app.hc_forced = Some(true);
                app.event(cx, Event::Contrast(true));
                app.press_key(cx, KeyName::Char('2'), CTRL);
            },
            check: |app| {
                want(app.hc, "the high-contrast palette is in use")?;
                Ok("Bold under high contrast".to_string())
            },
            settle: 700,
        },
        Step {
            name: "back-to-standard",
            act: |app, cx| {
                app.hc_forced = None;
                app.event(cx, Event::Contrast(false));
                app.set_design(cx, Design::Standard);
                app.press_key(cx, KeyName::Char('1'), CTRL);
            },
            check: |app| {
                on(app, Page::Programs, Design::Standard)?;
                want(!app.hc, "contrast off")?;
                Ok("standard again".to_string())
            },
            settle: 700,
        },
    ]
}

// ---- forced removal (M4-FORCE-UI, docs/M4_PLAN.md F1 and F2) --------------------------------------

/// Every bar's text on the page as the last frame declared it ("Title Message").
fn bar_texts(app: &PurgeApp) -> Vec<String> {
    app.ctls
        .iter()
        .filter(|c| c.id.0 == "InfoBarHost")
        .map(|c| c.label.clone())
        .collect()
}

fn label_of(app: &PurgeApp, name: &'static str) -> String {
    app.ctl(id(name))
        .map(|c| c.label.clone())
        .unwrap_or_default()
}

fn enabled(app: &PurgeApp, name: &'static str) -> bool {
    app.ctl(id(name)).is_some_and(|c| !c.disabled)
}

/// The force-remove dialog is open with these controls, and the keyboard is on `start`.
fn force_open(app: &PurgeApp, title: &str, start: &'static str) -> Result<String, String> {
    want(
        app.model.flow.force.is_some(),
        "the force-remove dialog is open",
    )?;
    let shown = label_of(app, "DialogTitle");
    want(shown == title, format!("the title is {shown:?}"))?;
    for name in [
        "DialogText",
        "ForceUnderstandBox",
        "DialogPrimaryButton",
        "DialogCloseButton",
    ] {
        has(app, name)?;
    }
    want(
        app.ctl(id("ForceUnderstandBox"))
            .is_some_and(|c| c.modal && c.role == Role::Check(Some(false))),
        "the box starts empty, inside the dialog",
    )?;
    want(
        !enabled(app, "DialogPrimaryButton"),
        "Force remove waits for the box",
    )?;
    want(
        app.focus.focused() == Some(id(start)),
        format!(
            "the keyboard starts on {start}, is on {:?}",
            app.focus.focused()
        ),
    )?;
    want(!app.model.flow.page.is_busy(), "nothing runs yet")?;
    Ok(format!("'{shown}', keyboard on {start}"))
}

/// The forced removal's Leftovers page: the review, nothing ticked, the forced bar in the words
/// of a removal the user chose.
fn forced_review(app: &PurgeApp) -> Result<Vec<String>, String> {
    want(!app.model.flow.page.is_busy(), "the run ended")?;
    // The standard look shows the review on the pipeline page (D2's flow), the others on the
    // Leftovers page.
    want(
        matches!(app.model.page, Page::Leftovers | Page::Pipeline),
        format!("on the review, is {:?}", app.model.page),
    )?;
    let l = &app.model.flow.leftovers;
    want(
        l.phase() == LeftoversPhase::Review,
        format!("the review is there, is {:?}", l.phase()),
    )?;
    want(l.is_forced(), "the scan is forced")?;
    want(
        !l.items().is_empty() && l.items().iter().all(|i| !i.checked && !i.preselected),
        "nothing is ticked",
    )?;
    want(l.selected_count() == 0, "zero ticked")?;
    for c in &app.ctls {
        if c.id.0 == "ItemTick" {
            want(
                c.role == Role::Check(Some(false)),
                "every box is drawn empty",
            )?;
        }
    }
    let sub = l.subtitle();
    want(
        sub.contains("Forced scan"),
        format!("the mode line is {sub:?}"),
    )?;
    let bars = bar_texts(app);
    want(
        bars.iter().any(|b| {
            b.contains("Nothing is ticked for you.")
                && b.contains("You chose a forced removal, so nothing is ticked for you.")
        }),
        format!("the forced bar says it was chosen: {bars:?}"),
    )?;
    Ok(bars)
}

fn force_steps() -> Vec<Step> {
    vec![
        // F1: an entry with no uninstall command: its Uninstall runs nothing and offers Force
        // remove; from then on the Programs page says why it cannot be uninstalled.
        Step {
            name: "force-no-uninstaller",
            act: |app, cx| {
                app.press_key(cx, KeyName::Char('1'), CTRL);
                // An empty search: Esc in the field clears what an earlier step left there.
                app.press_key(cx, KeyName::Char('f'), CTRL);
                app.press_key(cx, KeyName::Escape, NONE);
                app.click(cx, id("TabUnnamed"));
                refocus(app, cx);
                let pr = &app.model.programs;
                let row = pr
                    .rows
                    .iter()
                    .position(|&n| pr.all[n].name.starts_with("{E7F8"))
                    .unwrap_or(0);
                click_row(app, cx, row);
            },
            check: |app| {
                let shown = label_of(app, "DName");
                want(
                    shown.starts_with("{E7F8"),
                    format!("the unnamed entry is selected, the pane shows {shown:?}"),
                )?;
                want(
                    enabled(app, "DUninstallButton"),
                    "Uninstall is offered until Purge knows better",
                )?;
                Ok(shown)
            },
            settle: 900,
        },
        Step {
            name: "force-no-uninstaller-runs-nothing",
            act: |app, cx| {
                app.click(cx, id("DUninstallButton"));
            },
            check: |app| {
                want(app.model.page == Page::Pipeline, "on the Uninstall page")?;
                want(!app.model.flow.page.is_busy(), "the run stopped")?;
                want(
                    app.model.flow.confirm.is_none(),
                    "no confirmation: nothing can run",
                )?;
                let bars = bar_texts(app);
                want(
                    bars.iter().any(|b| {
                        b.starts_with("Its uninstaller cannot run. No uninstaller is registered.")
                    }),
                    format!("a bar says why: {bars:?}"),
                )?;
                want(
                    app.ctls
                        .iter()
                        .any(|c| c.id.0 == "BarButton" && c.label == "Force remove…"),
                    "the bar offers Force remove",
                )?;
                Ok(bars.join(" | "))
            },
            settle: 2500,
        },
        Step {
            name: "force-from-the-bar",
            act: |app, cx| {
                if let Some(b) = app
                    .ctls
                    .iter()
                    .find(|c| c.id.0 == "BarButton" && c.label == "Force remove…")
                    .map(|c| c.id)
                {
                    app.click(cx, b);
                }
            },
            check: |app| {
                let title = label_of(app, "DialogTitle");
                want(
                    title.starts_with("Force remove {E7F8"),
                    format!("the dialog is the program's: {title:?}"),
                )?;
                let t = title.clone();
                force_open(app, &t, "DialogCloseButton")
            },
            settle: 800,
        },
        Step {
            name: "force-no-uninstaller-programs",
            act: |app, cx| {
                app.press_key(cx, KeyName::Escape, NONE);
                app.press_key(cx, KeyName::Char('1'), CTRL);
            },
            check: |app| {
                want(app.model.flow.force.is_none(), "Esc closed the dialog")?;
                let why = label_of(app, "DNoUninstallerText");
                want(
                    why == "No uninstaller is registered.",
                    format!("DNoUninstallerText says {why:?}"),
                )?;
                want(
                    app.ctl(id("DUninstallButton")).is_some_and(|c| c.disabled),
                    "the details pane's Uninstall is disabled",
                )?;
                want(enabled(app, "DForceRemoveButton"), "Force remove stays")?;
                Ok(why)
            },
            settle: 900,
        },
        Step {
            name: "force-dialog-opens",
            act: |app, cx| {
                app.click(cx, id("TabApps"));
                retype_search(app, cx, "keepass");
                refocus(app, cx);
                click_row(app, cx, 0);
                app.click(cx, id("DForceRemoveButton"));
            },
            check: |app| force_open(app, "Force remove KeePassXC?", "DialogCloseButton"),
            settle: 900,
        },
        Step {
            name: "force-primary-waits-for-the-box",
            act: |app, cx| {
                app.click(cx, id("DialogPrimaryButton"));
            },
            check: |app| {
                want(app.model.flow.force.is_some(), "still open")?;
                want(!app.model.flow.page.is_busy(), "nothing started")?;
                want(app.model.page == Page::Programs, "still on Programs")?;
                Ok("unticked: Force remove does nothing".to_string())
            },
            settle: 500,
        },
        Step {
            name: "force-tab-stays-in-dialog",
            act: |app, cx| {
                app.visited = tab_round(app, cx, false);
            },
            check: |app| {
                let inside = focusable(app, true);
                let seen: HashSet<Id> = app.visited.iter().copied().collect();
                want(
                    seen == inside,
                    format!("Tab visited {seen:?}, the dialog has {inside:?}"),
                )?;
                want(
                    seen.contains(&id("ForceUnderstandBox"))
                        && seen.contains(&id("DialogCloseButton")),
                    "the box and Not now are reached",
                )?;
                Ok(format!("{} stops, all in the dialog", seen.len()))
            },
            settle: 300,
        },
        Step {
            name: "force-esc-closes",
            act: |app, cx| app.press_key(cx, KeyName::Escape, NONE),
            check: |app| {
                want(app.model.flow.force.is_none(), "closed")?;
                want(!app.model.flow.page.is_busy(), "nothing runs")?;
                want(
                    app.focus.focused() == Some(id("DForceRemoveButton")),
                    format!(
                        "the keyboard is back on Force remove, is on {:?}",
                        app.focus.focused()
                    ),
                )?;
                Ok("closed by Esc; keyboard back".to_string())
            },
            settle: 500,
        },
        Step {
            name: "force-dialog-by-key",
            act: |app, cx| {
                app.press_key(cx, KeyName::Enter, NONE);
            },
            check: |app| force_open(app, "Force remove KeePassXC?", "DialogCloseButton"),
            settle: 700,
        },
        Step {
            name: "force-not-now-closes",
            act: |app, cx| {
                app.click(cx, id("DialogCloseButton"));
            },
            check: |app| {
                want(app.model.flow.force.is_none(), "Not now closed it")?;
                want(!app.model.flow.page.is_busy(), "nothing runs")?;
                want(
                    app.focus.focused() == Some(id("DForceRemoveButton")),
                    format!(
                        "the keyboard is back on Force remove, is on {:?}",
                        app.focus.focused()
                    ),
                )?;
                Ok("closed by Not now; keyboard back".to_string())
            },
            settle: 500,
        },
        Step {
            name: "force-dialog-third",
            act: |app, cx| {
                app.press_key(cx, KeyName::Space, NONE);
            },
            check: |app| force_open(app, "Force remove KeePassXC?", "DialogCloseButton"),
            settle: 700,
        },
        Step {
            name: "force-box-ticked",
            act: |app, cx| {
                app.click(cx, id("ForceUnderstandBox"));
            },
            check: |app| {
                let d = app.model.flow.force.as_ref().ok_or("closed")?;
                want(d.understood(), "ticked")?;
                want(
                    app.ctl(id("ForceUnderstandBox"))
                        .is_some_and(|c| c.role == Role::Check(Some(true))),
                    "drawn ticked",
                )?;
                want(
                    enabled(app, "DialogPrimaryButton"),
                    "Force remove can fire now",
                )?;
                Ok("ticked and armed".to_string())
            },
            settle: 600,
        },
        Step {
            name: "force-confirm-runs",
            act: |app, cx| {
                app.click(cx, id("DialogPrimaryButton"));
            },
            check: |app| {
                want(app.model.flow.force.is_none(), "the dialog closed")?;
                want(app.model.page == Page::Pipeline, "on the Uninstall page")?;
                want(app.model.flow.page.is_forcing(), "a forced removal runs")?;
                has(app, "StepperHost")?;
                let step2 = app
                    .ctl(Id("Step", 2))
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                want(
                    step2.starts_with("2. Uninstaller not run (forced removal)"),
                    format!("step 2 reads {step2:?}"),
                )?;
                want(
                    app.ctl(id("CommandText")).is_none(),
                    "no command: nothing runs",
                )?;
                Ok(step2)
            },
            settle: 1500,
        },
        Step {
            name: "force-reaches-leftovers",
            act: nothing,
            check: |app| {
                let step2 = app
                    .model
                    .flow
                    .page
                    .view(app.model.flow_env())
                    .steps
                    .get(1)
                    .map(|s| s.state);
                want(
                    step2 == Some(purge_ui_model::pipeline::StepState::Skipped),
                    format!("step 2 is skipped, is {step2:?}"),
                )?;
                let bars = forced_review(app)?;
                want(
                    bars.iter().any(|b| {
                        b.contains(
                            "Windows Installer still lists KeePassXC; its registration is kept. Use Uninstall to remove it.",
                        )
                    }),
                    format!("the Windows Installer bar: {bars:?}"),
                )?;
                Ok(format!(
                    "{} rows, 0 ticked; {} bars",
                    app.model.flow.leftovers.items().len(),
                    bars.len()
                ))
            },
            settle: 6000,
        },
        // F2: a folder.
        page_step("force-back-to-programs", |app, cx| {
            app.press_key(cx, KeyName::Char('1'), CTRL);
        }),
        Step {
            name: "force-folder-opens",
            act: |app, cx| {
                app.click(cx, id("ForceFolderButton"));
            },
            check: |app| {
                has(app, "ForcePathField")?;
                has(app, "ForceBrowseButton")?;
                want(app.ctl(id("ForcePathError")).is_none(), "no error yet")?;
                force_open(app, "Force remove a folder", "ForcePathField")
            },
            settle: 900,
        },
        Step {
            name: "force-folder-dark",
            act: |app, cx| app.set_theme(cx, ThemeChoice::Dark),
            check: |app| {
                want(app.pal.dark, "dark")?;
                want(app.model.flow.force.is_some(), "the dialog stays")?;
                Ok("the folder dialog in dark".to_string())
            },
            settle: 600,
        },
        Step {
            name: "force-folder-high-contrast",
            act: |app, cx| {
                app.hc_forced = Some(true);
                app.event(cx, Event::Contrast(true));
            },
            check: |app| {
                want(app.hc, "high contrast")?;
                want(app.model.flow.force.is_some(), "the dialog stays")?;
                Ok("the folder dialog in high contrast".to_string())
            },
            settle: 600,
        },
        // The button acts as the last frame drew it: each tick gets a frame before Enter.
        Step {
            name: "force-folder-typed",
            act: |app, cx| {
                app.hc_forced = None;
                app.event(cx, Event::Contrast(false));
                app.set_theme(cx, ThemeChoice::Light);
                app.type_text(cx, "portableapps");
                app.click(cx, id("ForceUnderstandBox"));
            },
            check: |app| {
                let d = app.model.flow.force.as_ref().ok_or("closed")?;
                want(d.understood(), "ticked")?;
                want(
                    app.view.force_path.text() == "portableapps",
                    format!("the field holds {:?}", app.view.force_path.text()),
                )?;
                Ok("typed and ticked".to_string())
            },
            settle: 600,
        },
        Step {
            name: "force-folder-first-check",
            act: |app, cx| {
                app.focus.focus(id("ForcePathField"));
                app.press_key(cx, KeyName::Enter, NONE);
            },
            check: |app| {
                want(app.model.flow.force.is_some(), "the dialog stays open")?;
                let e = label_of(app, "ForcePathError");
                want(
                    e == purge_ui_model::pipeline::strings::FORCE_PATH_NOT_LOCAL,
                    format!("ForcePathError says {e:?}"),
                )?;
                want(
                    !app.model.flow.page.is_busy() && app.model.page == Page::Programs,
                    "nothing was sent",
                )?;
                Ok(e)
            },
            settle: 700,
        },
        Step {
            name: "force-folder-sent",
            act: |app, cx| {
                app.focus.focus(id("ForcePathField"));
                app.press_key(cx, KeyName::Char('a'), CTRL);
                app.type_text(cx, "c:/program files/7-zip");
                app.press_key(cx, KeyName::Enter, NONE);
            },
            check: |app| {
                // The forced review of KeePassXC holds the administrator part: the question
                // before it ends comes first.
                want(app.model.flow.force.is_none(), "the dialog closed")?;
                let t = app
                    .model
                    .flow
                    .takeover
                    .as_ref()
                    .ok_or("the question before the review ends")?;
                Ok(format!("{:?} asks {:?}", t.asking, t.holder))
            },
            settle: 900,
        },
        Step {
            name: "force-folder-refused",
            act: |app, cx| {
                app.click(cx, id("TakeoverEndButton"));
            },
            check: |app| {
                let e = label_of(app, "ForcePathError");
                want(
                    e == "This folder belongs to 7-Zip 24.08 (x64), which is installed. Use Uninstall.",
                    format!("ForcePathError says {e:?}"),
                )?;
                want(app.model.force_folder_open(), "the folder dialog is back")?;
                want(
                    app.view.force_path.text() == r"c:\program files\7-zip",
                    format!("the field holds {:?}", app.view.force_path.text()),
                )?;
                want(
                    app.focus.focused() == Some(id("ForcePathField")),
                    "the keyboard is in the field",
                )?;
                let f = app.model.flow.page.force_controller();
                want(
                    !f.is_busy() && f.completed_outcome().is_none(),
                    "nothing was scanned, and nothing more was sent",
                )?;
                Ok(e)
            },
            settle: 2500,
        },
        Step {
            name: "force-folder-retyped",
            act: |app, cx| {
                app.press_key(cx, KeyName::Char('a'), CTRL);
                app.type_text(cx, r"d:\portableapps\notepad2");
                app.click(cx, id("ForceUnderstandBox"));
            },
            check: |app| {
                let d = app.model.flow.force.as_ref().ok_or("closed")?;
                want(d.understood(), "ticked again")?;
                want(d.error().is_none(), "the refusal went with the edit")?;
                Ok(app.view.force_path.text().to_string())
            },
            settle: 600,
        },
        Step {
            name: "force-folder-accepted",
            act: |app, cx| {
                app.focus.focus(id("ForcePathField"));
                app.press_key(cx, KeyName::Enter, NONE);
            },
            check: |app| {
                want(app.model.flow.force.is_none(), "the dialog closed")?;
                want(app.model.page == Page::Pipeline, "on the Uninstall page")?;
                let titles: Vec<&str> = app
                    .model
                    .flow
                    .page
                    .view(app.model.flow_env())
                    .steps
                    .iter()
                    .map(|s| s.title)
                    .collect();
                want(
                    titles == ["Reading the folder", "Finding leftovers"],
                    format!("the steps are {titles:?}"),
                )?;
                Ok(titles.join(", "))
            },
            settle: 900,
        },
        Step {
            name: "force-folder-leftovers",
            act: nothing,
            check: |app| {
                let bars = forced_review(app)?;
                let l = &app.model.flow.leftovers;
                want(
                    l.items()
                        .iter()
                        .filter(|i| i.display_name == r"d:\portableapps\notepad2")
                        .count()
                        == 1,
                    "the folder is one row",
                )?;
                want(
                    !bars.iter().any(|b| b.contains("Windows Installer")),
                    "no Windows Installer bar for a folder",
                )?;
                Ok(format!(
                    "{}: {} rows, 0 ticked",
                    l.program_name(),
                    l.items().len()
                ))
            },
            settle: 5000,
        },
    ]
}

// ---- records (M4-EXT-UI, docs/M4_PLAN.md F3) ------------------------------------------------------

/// The sample's programs with a made-up record, and how many the window lists.
fn sample_counts(app: &PurgeApp) -> (usize, usize) {
    let all = &app.model.programs.all;
    let recorded = all
        .iter()
        .filter(|p| purge_client::sample::sample_has_record(&p.id))
        .count();
    (recorded, all.len())
}

/// Brings the records card into the Settings page's view, from where the last frame drew it (or
/// a little way down when it was out of sight).
fn records_into_view(app: &mut PurgeApp) {
    let v = &mut app.view;
    let to = match app.ctls.iter().find(|c| c.id == id("CardRecords")) {
        Some(c) => v.page_scroll.target() + (c.rect.y - v.page_area.y) - 12.0,
        None => 840.0,
    };
    // The content height may still be another page's: the page clamps when it draws.
    let content = v.page_content.max(to + v.page_area.h);
    v.page_scroll.jump_to(to.max(0.0), content, v.page_area.h);
}

/// The text of the one-time bar, as `bar_texts` has it (a bar without a title).
fn records_bar_shown(app: &PurgeApp) -> bool {
    bar_texts(app)
        .iter()
        .any(|b| b == purge_ui_model::records::text::PROGRAMS_BAR)
}

fn records_steps() -> Vec<Step> {
    use purge_ui_model::records::{RecordsPhase, text};
    vec![
        // The one-time bar on Programs, and the removed rows: one with a record, one without.
        Step {
            name: "records-bar-shows",
            act: |app, cx| {
                // The walk started with the bar answered (`PurgeApp::new`); a first run's bar.
                app.model.records = crate::model::Records::new(
                    crate::clock::now,
                    purge_client::sample::sample_has_record,
                    false,
                );
                app.press_key(cx, KeyName::Char('1'), CTRL);
            },
            check: |app| {
                want(app.model.page == Page::Programs, "on Programs")?;
                want(
                    records_bar_shown(app),
                    format!("the one-time bar shows: {:?}", bar_texts(app)),
                )?;
                let button = app.ctl(Id("BarButton", 1)).ok_or("no BarButton_1")?;
                want(
                    button.label == "Record now" && !button.disabled,
                    format!("its button is {:?}", button.label),
                )?;
                has_id(app, Id("BarClose", 1))?;
                Ok(bar_texts(app).join(" | "))
            },
            settle: 900,
        },
        Step {
            name: "records-removed-rows",
            act: nothing,
            check: |app| {
                let group = app
                    .model
                    .programs
                    .view
                    .removed
                    .as_ref()
                    .ok_or("the removed group")?;
                let row = |name: &str| {
                    group
                        .rows
                        .iter()
                        .find(|r| r.name == name)
                        .ok_or(format!("no removed row {name}"))
                };
                let notion = row("Notion")?;
                want(
                    notion.button_visible && notion.button_text == "Check for leftovers",
                    "Notion has a record: Check for leftovers",
                )?;
                let slack = row("Slack")?;
                want(!slack.button_visible, "Slack has no record: no button")?;
                want(
                    slack.detail == purge_ui_model::programs::strings::removed::NO_RECORD,
                    format!("Slack's row says {:?}", slack.detail),
                )?;
                let checks = app.ctls.iter().filter(|c| c.id.0 == "RemovedCheck").count();
                want(checks == 1, format!("{checks} RemovedCheck buttons, not 1"))?;
                Ok(format!(
                    "Notion: {}; Slack: {}",
                    notion.detail, slack.detail
                ))
            },
            settle: 300,
        },
        // The card before any run: the probe's count, Record now, no switch for what is not built.
        Step {
            name: "records-card",
            act: |app, cx| {
                app.press_key(cx, KeyName::Char('6'), CTRL);
                records_into_view(app);
            },
            check: |app| {
                want(app.model.page == Page::Settings, "on Settings")?;
                has(app, "CardRecords")?;
                Ok("the records card".to_string())
            },
            settle: 700,
        },
        Step {
            name: "records-card-before-a-run",
            act: |app, _| records_into_view(app),
            check: |app| {
                let (recorded, all) = sample_counts(app);
                let state = label_of(app, "RecordStateText");
                let want_state = text::state_line(recorded as u32, all as u32, None);
                want(
                    state == want_state,
                    format!("RecordStateText says {state:?}, not {want_state:?}"),
                )?;
                want(enabled(app, "RecordNowButton"), "Record now is offered")?;
                want(
                    label_of(app, "RecordNowButton") == "Record now",
                    "its label",
                )?;
                for absent in [
                    "RecordCancelButton",
                    "RecordProgressText",
                    "RecordAutoSwitch",
                ] {
                    want(
                        app.ctl(id(absent)).is_none(),
                        format!("{absent} is not there"),
                    )?;
                }
                want(
                    app.model.records.page.programs_bar().is_some(),
                    "a look at the card does not answer the bar",
                )?;
                Ok(state)
            },
            settle: 700,
        },
        // "Record now" on the bar: the bar is answered, the card shows the run. The forced
        // folder review holds the administrator part, so the question before it ends comes first.
        Step {
            name: "records-back-to-the-bar",
            act: |app, cx| {
                app.press_key(cx, KeyName::Char('1'), CTRL);
            },
            check: |app| {
                want(app.model.page == Page::Programs, "on Programs")?;
                want(records_bar_shown(app), "the one-time bar is still there")?;
                has_id(app, Id("BarButton", 1))?;
                Ok("the bar waits".to_string())
            },
            settle: 700,
        },
        Step {
            name: "records-record-now-from-the-bar",
            act: |app, cx| {
                app.click(cx, Id("BarButton", 1));
            },
            check: |app| {
                want(app.model.page == Page::Settings, "the card's page shows")?;
                want(
                    app.model.records.page.programs_bar().is_none()
                        && app.model.prefs.records_bar_seen,
                    "the bar is answered, and saved so",
                )?;
                want(
                    app.model.records.page.phase() != RecordsPhase::Idle,
                    "the run started",
                )?;
                let asked = match &app.model.flow.takeover {
                    Some(t) => format!("{:?} asks {:?}", t.asking, t.holder),
                    None => "no question".to_string(),
                };
                Ok(asked)
            },
            settle: 900,
        },
        Step {
            name: "records-takeover-or-start",
            act: |app, cx| {
                if app.model.flow.takeover.is_some() {
                    app.click(cx, id("TakeoverEndButton"));
                } else if app.model.flow.elevation.showing().is_some() {
                    app.click(cx, id("DialogPrimaryButton"));
                }
            },
            check: |app| {
                want(app.model.flow.takeover.is_none(), "no question is open")?;
                want(
                    app.model.records.page.phase() == RecordsPhase::Recording,
                    format!("recording, is {:?}", app.model.records.page.phase()),
                )?;
                let holder = app.link.as_ref().and_then(|l| l.broker.holder());
                want(
                    holder == Some(crate::link::Owner::Records),
                    format!("the card holds the session, {holder:?} does"),
                )?;
                Ok("recording".to_string())
            },
            settle: 700,
        },
        Step {
            name: "records-progress",
            act: |app, _| records_into_view(app),
            check: |app| {
                let (_, all) = sample_counts(app);
                let p = label_of(app, "RecordProgressText");
                want(
                    p.starts_with("Recording ") && p.contains(&format!(" of {all}: ")),
                    format!("RecordProgressText says {p:?}"),
                )?;
                want(enabled(app, "RecordCancelButton"), "Cancel is offered")?;
                want(
                    app.ctl(id("RecordNowButton")).is_none(),
                    "Record now gives way to Cancel",
                )?;
                has(app, "RecordProgressBar")?;
                Ok(p)
            },
            settle: 900,
        },
        Step {
            name: "records-cancel",
            act: |app, cx| {
                app.click(cx, id("RecordCancelButton"));
            },
            check: |app| {
                let r = &app.model.records.page;
                want(r.phase() == RecordsPhase::Idle, format!("{:?}", r.phase()))?;
                let bars = bar_texts(app);
                want(
                    bars.iter().any(|b| b.starts_with(text::STOPPED_TITLE)),
                    format!("the card says it stopped: {bars:?}"),
                )?;
                let (_, all) = sample_counts(app);
                let state = label_of(app, "RecordStateText");
                want(
                    state.contains(&format!(" of {all} programs recorded \u{b7} last on ")),
                    format!("the broker's count with its date: {state:?}"),
                )?;
                want(enabled(app, "RecordNowButton"), "Record now again")?;
                want(
                    app.link.as_ref().and_then(|l| l.broker.holder()).is_none(),
                    "the session was given back",
                )?;
                Ok(state)
            },
            settle: 1800,
        },
        // A whole run: the rest is recorded, the unnamed entry cannot be and is listed.
        Step {
            name: "records-whole-run",
            act: |app, cx| {
                records_into_view(app);
                app.click(cx, id("RecordNowButton"));
            },
            check: |app| {
                let r = &app.model.records.page;
                want(r.phase() == RecordsPhase::Idle, format!("{:?}", r.phase()))?;
                let (_, all) = sample_counts(app);
                let state = label_of(app, "RecordStateText");
                want(
                    state.starts_with(&format!("{} of {all} programs recorded", all - 1)),
                    format!("all but one recorded: {state:?}"),
                )?;
                let bars = bar_texts(app);
                want(
                    bars.iter().any(|b| {
                        b.starts_with("Recorded ")
                            && b.contains("1 could not be recorded; it is listed below.")
                    }),
                    format!("the card's bar: {bars:?}"),
                )?;
                let failed = app
                    .ctl(Id("RecordFailedText", 1))
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                want(
                    failed.starts_with("{E7F8") && failed.contains("It could not be read"),
                    format!("RecordFailedText_1 says {failed:?}"),
                )?;
                // The sample's run passes its shared walk's cap and warns, as the broker does
                // (M4-PREHARVEST-R2): the card lists the run's own warning.
                let note = app
                    .ctl(Id("RecordWarningText", 1))
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                want(
                    note.starts_with("harvest: the shared reference walk"),
                    format!("RecordWarningText_1 says {note:?}"),
                )?;
                Ok(format!("{state}; {failed}; {note}"))
            },
            settle: 9000,
        },
        Step {
            name: "records-bar-closes",
            act: |app, cx| {
                records_into_view(app);
                app.click(cx, id("RecordBarClose"));
            },
            check: |app| {
                want(app.model.records.page.notice().is_none(), "the bar closed")?;
                has_id(app, Id("RecordFailedText", 1))?;
                Ok("closed; the failed program stays listed".to_string())
            },
            settle: 600,
        },
        Step {
            name: "records-bar-never-again",
            act: |app, cx| {
                app.press_key(cx, KeyName::Char('1'), CTRL);
            },
            check: |app| {
                want(app.model.page == Page::Programs, "on Programs")?;
                want(!records_bar_shown(app), "the one-time bar is gone")?;
                want(app.ctl(Id("BarButton", 1)).is_none(), "and its button")?;
                Ok(bar_texts(app).join(" | "))
            },
            settle: 700,
        },
        // A removed program with a record: its scan comes from the record, mode External, with
        // the bar that says so. The sample engine changes nothing, so the row's button is drawn
        // disabled; the walk asks the Programs model directly, as the button does.
        Step {
            name: "records-external-scan",
            act: |app, _| {
                let notion = purge_client::sample::sample_removed()[0].program_id.clone();
                let pr = &mut app.model.programs;
                let r = pr.page.check_removed(&notion);
                pr.take(r);
            },
            check: |app| {
                let l = &app.model.flow.leftovers;
                want(
                    l.phase() == LeftoversPhase::Review,
                    format!("the review is there, is {:?}", l.phase()),
                )?;
                want(
                    l.scan()
                        .is_some_and(|s| s.mode == purge_model::ScanMode::External),
                    "the scan is external",
                )?;
                let sub = l.subtitle();
                want(
                    sub.contains("External scan"),
                    format!("the mode line is {sub:?}"),
                )?;
                let bars = bar_texts(app);
                want(
                    bars.iter().any(|b| {
                        b.starts_with("Removed outside Purge.")
                            && b.contains("This list comes from")
                    }),
                    format!("the external bar: {bars:?}"),
                )?;
                Ok(format!("{}: {sub}", l.program_name()))
            },
            settle: 4500,
        },
    ]
}

// ---- M4-SETTINGS: the switches that work (docs/M4_PLAN.md F7) -------------------------------------

/// Scrolls the Settings page so the "Uninstalling" card is at the top, from where the last frame
/// drew its first row.
fn uninstalling_into_view(app: &mut PurgeApp) {
    let v = &mut app.view;
    if let Some(c) = app.ctls.iter().find(|c| c.id == id("ConfirmEach")) {
        let to = v.page_scroll.target() + (c.rect.y - v.page_area.y) - 24.0;
        v.page_scroll
            .jump_to(to.max(0.0), v.page_content, v.page_area.h);
    }
}

/// Chooses the drop-down `field`'s next entry by keyboard.
fn next_choice(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, field: Id) {
    app.focus.focus(field);
    app.press_key(cx, KeyName::Enter, NONE);
    app.press_key(cx, KeyName::Down, NONE);
    app.press_key(cx, KeyName::Enter, NONE);
}

/// "End it" when the question before another page's session is open.
fn end_the_other_session(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
    if app.model.flow.takeover.is_some() {
        app.click(cx, id("TakeoverEndButton"));
    } else if app.model.flow.elevation.showing().is_some() {
        app.click(cx, id("DialogPrimaryButton"));
    }
}

/// The "Find leftovers" button of the Uninstall page's bar, as the last frame drew it.
fn find_button(app: &PurgeApp) -> Option<Id> {
    app.ctls
        .iter()
        .find(|c| c.id.0 == "BarButton" && c.label == "Find leftovers")
        .map(|c| c.id)
}

fn settings_steps() -> Vec<Step> {
    use purge_rpc::methods::RestorePoint;
    use purge_ui_model::pipeline::AfterUninstall;
    vec![
        Step {
            name: "prefs-open",
            act: |app, cx| {
                app.press_key(cx, KeyName::Char('6'), CTRL);
                let v = &mut app.view;
                v.page_scroll.jump_to(0.0, v.page_content, v.page_area.h);
            },
            check: |app| {
                want(app.model.page == Page::Settings, "on Settings")?;
                has(app, "ConfirmEach")?;
                Ok("Settings from the top".to_string())
            },
            settle: 700,
        },
        Step {
            name: "prefs-rows",
            act: |app, _| uninstalling_into_view(app),
            check: |app| {
                for name in [
                    "PrefQuietSwitch",
                    "PrefRestorePoint",
                    "PrefAfterUninstall",
                    "PrefWeakSwitch",
                ] {
                    has(app, name)?;
                }
                // While the broker does not serve other profiles the row is absent.
                want(
                    app.ctl(id("PrefOtherProfilesSwitch")).is_some()
                        == crate::prefs::OTHER_PROFILES_SERVED,
                    "PrefOtherProfilesSwitch shows only once it is served",
                )?;
                let p = app.model.prefs;
                want(
                    p.prefer_quiet
                        && p.restore_point == RestorePoint::HighRisk
                        && p.after_uninstall == AfterUninstall::Scan
                        && !p.show_weak,
                    "the walk starts from the defaults",
                )?;
                Ok("the rows, at their defaults".to_string())
            },
            settle: 700,
        },
        Step {
            name: "prefs-quiet-off",
            act: |app, cx| {
                app.click(cx, id("PrefQuietSwitch"));
            },
            check: |app| {
                want(!app.model.prefs.prefer_quiet, "quiet starts off now")?;
                Ok("PrefQuietSwitch off".to_string())
            },
            settle: 600,
        },
        Step {
            name: "prefs-restore-always",
            act: |app, cx| next_choice(app, cx, id("PrefRestorePoint")),
            check: |app| {
                let rp = app.model.prefs.restore_point;
                want(rp == RestorePoint::Always, format!("{rp:?}"))?;
                Ok("PrefRestorePoint: Always".to_string())
            },
            settle: 700,
        },
        Step {
            name: "prefs-after-ask",
            act: |app, cx| next_choice(app, cx, id("PrefAfterUninstall")),
            check: |app| {
                let after = app.model.prefs.after_uninstall;
                want(after == AfterUninstall::Ask, format!("{after:?}"))?;
                Ok("PrefAfterUninstall: Ask".to_string())
            },
            settle: 700,
        },
        Step {
            name: "prefs-weak-on",
            act: |app, cx| {
                app.click(cx, id("PrefWeakSwitch"));
            },
            check: |app| {
                want(app.model.prefs.show_weak, "weak matches start shown")?;
                Ok("PrefWeakSwitch on".to_string())
            },
            settle: 600,
        },
        // An uninstall under these settings: the first listed program with a quiet command.
        Step {
            name: "prefs-pick-a-program",
            act: |app, cx| {
                app.press_key(cx, KeyName::Char('1'), CTRL);
                app.press_key(cx, KeyName::Char('f'), CTRL);
                app.press_key(cx, KeyName::Escape, NONE);
                app.click(cx, id("TabApps"));
                refocus(app, cx);
            },
            check: |app| {
                want(app.model.page == Page::Programs, "on Programs")?;
                want(!app.model.programs.rows.is_empty(), "programs are listed")?;
                Ok(format!("{} rows", app.model.programs.rows.len()))
            },
            settle: 700,
        },
        Step {
            name: "prefs-uninstall",
            act: |app, cx| {
                let pr = &app.model.programs;
                let row = pr
                    .rows
                    .iter()
                    .position(|&n| pr.all[n].quiet && !pr.all[n].removed)
                    .unwrap_or(0);
                click_row(app, cx, row);
                app.click(cx, id("DUninstallButton"));
            },
            check: |app| {
                want(
                    app.model.flow.confirm.is_some() || app.model.flow.takeover.is_some(),
                    format!("asked: {:?}", bar_texts(app)),
                )?;
                Ok("started".to_string())
            },
            settle: 2500,
        },
        Step {
            name: "prefs-confirm-starts-from-them",
            act: end_the_other_session,
            check: |app| {
                let c = app.model.flow.confirm.as_ref().ok_or("no confirmation")?;
                want(c.dialog.quiet_enabled, "the program has a quiet command")?;
                want(!c.quiet_on, "the quiet switch starts off")?;
                want(
                    c.restore_point == RestorePoint::Always,
                    format!("the restore point starts at {:?}", c.restore_point),
                )?;
                Ok(c.dialog.title.clone())
            },
            settle: 2500,
        },
        Step {
            name: "prefs-ask-waits",
            act: |app, cx| {
                app.click(cx, id("ConfirmUninstallButton"));
            },
            check: |app| {
                let page = &app.model.flow.page;
                want(
                    page.controller().is_asking() && !page.is_busy(),
                    format!("waiting for Find leftovers: {:?}", bar_texts(app)),
                )?;
                want(page.controller().completed_outcome().is_none(), "no scan")?;
                want(find_button(app).is_some(), "the bar offers Find leftovers")?;
                Ok(bar_texts(app).join(" | "))
            },
            settle: 5000,
        },
        Step {
            name: "prefs-find-leftovers",
            act: |app, cx| {
                if let Some(b) = find_button(app) {
                    app.click(cx, b);
                }
            },
            check: |app| {
                let l = &app.model.flow.leftovers;
                want(
                    l.phase() == LeftoversPhase::Review,
                    format!("the review is there, is {:?}", l.phase()),
                )?;
                want(l.show_weak(), "the weak matches start shown")?;
                want(
                    l.restore_point() == RestorePoint::Always,
                    "the cleanup asks for a restore point",
                )?;
                Ok(l.program_name().to_string())
            },
            settle: 4500,
        },
        Step {
            name: "prefs-weak-changed-on-the-page",
            act: |app, _| app.model.flow.leftovers.toggle_weak(),
            check: |app| {
                want(!app.model.flow.leftovers.show_weak(), "hidden again")?;
                want(app.model.prefs.show_weak, "the setting is as it was")?;
                Ok("the page's own button wins for this scan".to_string())
            },
            settle: 400,
        },
        // The About card's baseline line.
        Step {
            name: "prefs-about-baseline",
            act: |app, cx| {
                app.press_key(cx, KeyName::Char('6'), CTRL);
                let v = &mut app.view;
                v.page_scroll
                    .jump_to(v.page_content, v.page_content, v.page_area.h);
            },
            check: |app| {
                let line = label_of(app, "AboutBaselineText");
                want(
                    line == "Windows baseline: one made for exactly this Windows",
                    format!("AboutBaselineText says {line:?}"),
                )?;
                Ok(line)
            },
            settle: 900,
        },
        // "Empty quarantine…": the sample broker lists, and refuses the purge.
        Step {
            name: "prefs-empty-quarantine",
            act: |app, cx| {
                app.click(cx, id("NavVault"));
            },
            check: |app| {
                want(app.model.page == Page::Quarantine, "on Quarantine")?;
                want(
                    enabled(app, "EmptyQuarantineButton"),
                    "something is held: Empty quarantine is offered",
                )?;
                Ok(label_of(app, "EmptyQuarantineButton"))
            },
            settle: 900,
        },
        Step {
            name: "prefs-empty-quarantine-asks",
            act: |app, cx| {
                app.click(cx, id("EmptyQuarantineButton"));
            },
            check: |app| {
                want(
                    app.model.quarantine.page.busy() || app.model.flow.takeover.is_some(),
                    "it asks for the administrator part",
                )?;
                Ok("asked".to_string())
            },
            settle: 2500,
        },
        Step {
            name: "prefs-empty-quarantine-refused",
            act: end_the_other_session,
            check: |app| {
                let q = &app.model.quarantine.page;
                let error = q.action_error().unwrap_or_default();
                want(
                    error.contains("Sample data"),
                    format!(
                        "the error says {error:?}; busy {}, waiting {:?}, info {:?}, asks {:?}, explains {:?}",
                        q.busy(),
                        q.waiting(),
                        q.action_info(),
                        app.model.flow.takeover,
                        app.model.flow.elevation.showing(),
                    ),
                )?;
                want(q.batches().len() == 6, "nothing was deleted")?;
                Ok(error.to_string())
            },
            settle: 1500,
        },
    ]
}

// ---- M5-UI: watching the uninstaller ----------------------------------------------------------

/// To Programs, in a step of its own: the list's rows are where the next frame draws them.
fn to_programs(name: &'static str) -> Step {
    Step {
        name,
        act: |app, cx| app.press_key(cx, KeyName::Char('1'), CTRL),
        check: |app| {
            want(app.model.page == Page::Programs, "on Programs")?;
            Ok("Programs".to_string())
        },
        settle: 700,
    }
}

/// On Programs: every tick is taken back, on other tabs too (as `click_row` empties the
/// selection), the search is set to `query` and Down selects its first row.
fn select_found(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, query: &str) {
    app.click(cx, id("TabApps"));
    let pr = &mut app.model.programs;
    let ticked: Vec<_> = pr.page.ticked().iter().cloned().collect();
    let _ = pr.page.on_selection_changed(&[], &ticked);
    pr.sel.clear();
    retype_search(app, cx, query);
    app.press_key(cx, KeyName::Down, NONE);
}

/// `name` alone is selected and ticked, so Uninstall takes it alone.
fn selected_alone(app: &PurgeApp, name: &str) -> Result<String, String> {
    let pr = &app.model.programs;
    let shown = label_of(app, "DName");
    want(
        shown.starts_with(name) && pr.sel.len() == 1 && pr.page.ticked().len() == 1,
        format!(
            "the pane shows {shown:?}, {} selected, {} ticked",
            pr.sel.len(),
            pr.page.ticked().len()
        ),
    )?;
    Ok(shown)
}

/// The confirmation, or the question before another page's session, is open.
fn uninstall_asked(app: &PurgeApp) -> Result<String, String> {
    want(
        app.model.flow.confirm.is_some() || app.model.flow.takeover.is_some(),
        format!("asked: {:?}", bar_texts(app)),
    )?;
    Ok("asked".to_string())
}

/// The confirmation is open for `name`.
fn confirming(app: &PurgeApp, name: &str) -> Result<String, String> {
    let c = app.model.flow.confirm.as_ref().ok_or("no confirmation")?;
    want(
        c.dialog.title.contains(name),
        format!("the confirmation is {:?}", c.dialog.title),
    )?;
    Ok(c.dialog.title.clone())
}

/// The run is over and waits for "Find leftovers" (the settings walk left "Ask" on), with this
/// watch line.
fn watched_as(app: &PurgeApp, line: &str) -> Result<String, String> {
    let page = &app.model.flow.page;
    want(
        page.controller().is_asking() && !page.is_busy(),
        format!("waiting for Find leftovers: {:?}", bar_texts(app)),
    )?;
    let said = label_of(app, "TraceStatusText");
    want(said == line, format!("TraceStatusText says {said:?}"))?;
    Ok(said)
}

/// The Leftovers review is on screen.
fn reviewing(app: &PurgeApp) -> Result<(), String> {
    let l = &app.model.flow.leftovers;
    want(
        l.phase() == LeftoversPhase::Review,
        format!("the review is there, is {:?}", l.phase()),
    )
}

/// The leftover the watch found whose name ends with `end`.
fn traced_item(app: &PurgeApp, end: &str) -> Option<purge_rpc::methods::CandidateRef> {
    app.model
        .flow
        .leftovers
        .items()
        .iter()
        .find(|i| i.display_name.ends_with(end))
        .map(|i| i.candidate_id)
}

/// The watch's bar on the Leftovers page, when it shows.
fn incomplete_bar_shown(app: &PurgeApp) -> bool {
    use purge_ui_model::pipeline::watch::{INCOMPLETE_MESSAGE, INCOMPLETE_TITLE};
    bar_texts(app)
        .iter()
        .any(|t| t.contains(INCOMPLETE_TITLE) && t.contains(INCOMPLETE_MESSAGE))
}

/// The control whose label is `label`, as the last frame declared it (a bar's button).
fn labelled(app: &PurgeApp, host: &'static str, label: &str) -> Option<Id> {
    app.ctls
        .iter()
        .find(|c| c.id.0 == host && c.label == label)
        .map(|c| c.id)
}

/// The Programs page shows the level bar saying `message`, with "Restart normally" or not, and
/// "Dismiss".
fn level_bar_shown(app: &PurgeApp, message: &str, restart: bool) -> Result<String, String> {
    want(app.model.page == Page::Programs, "on Programs")?;
    let texts = bar_texts(app);
    want(
        texts.iter().any(|t| t == message),
        format!("the level bar says {message:?}: {texts:?}"),
    )?;
    match app.ctl(id("LevelRestartButton")) {
        Some(b) if restart => want(
            b.label == "Restart normally" && !b.disabled,
            format!("its button is {:?}", b.label),
        )?,
        Some(_) => return Err("Restart normally where a restart does not help".into()),
        None if restart => return Err("no LevelRestartButton".into()),
        None => {}
    }
    let dismiss = app
        .ctl(id("LevelDismissButton"))
        .ok_or("no LevelDismissButton")?;
    want(
        dismiss.label == "Dismiss",
        format!("Dismiss is {:?}", dismiss.label),
    )?;
    Ok(texts.join(" | "))
}

/// UI-LEVEL: the bar of a Purge above the desktop's level, at the start (as `main` leaves it
/// when its relaunch was not taken) and when the engine refuses a run by its level rule, with
/// "Restart normally" (the walk starts nothing: `fake_relaunch`) and "Dismiss".
fn level_steps() -> Vec<Step> {
    use purge_rpc::error::LevelRefusal;
    use purge_ui_model::level::{LevelBar, text};
    vec![
        Step {
            name: "level-startup-bar",
            act: |app, cx| {
                app.model.level = Some(LevelBar::Elevated);
                app.press_key(cx, KeyName::Char('1'), CTRL);
            },
            check: |app| level_bar_shown(app, text::ELEVATED, true),
            settle: 900,
        },
        Step {
            name: "level-restart-not-taken",
            act: |app, cx| {
                app.fake_relaunch = Err("FindWindowSW failed (0x80004005)".into());
                app.click(cx, id("LevelRestartButton"));
            },
            check: |app| {
                want(
                    app.relaunch_asked == 1,
                    format!("asked {} times", app.relaunch_asked),
                )?;
                want(
                    app.model.level == Some(LevelBar::RestartFailed),
                    format!("{:?}", app.model.level),
                )?;
                level_bar_shown(app, text::RESTART_FAILED, true)
            },
            settle: 700,
        },
        Step {
            name: "level-restart-taken",
            act: |app, cx| {
                app.fake_relaunch = Ok(());
                app.note.clear();
                app.click(cx, id("LevelRestartButton"));
            },
            check: |app| {
                want(
                    app.relaunch_asked == 2 && app.note == "restarted",
                    format!("asked {} times, {:?}", app.relaunch_asked, app.note),
                )?;
                Ok("the shell took it (the walk closes nothing)".to_string())
            },
            settle: 500,
        },
        Step {
            name: "level-dismiss",
            act: |app, cx| {
                app.click(cx, id("LevelDismissButton"));
            },
            check: |app| {
                want(app.model.level.is_none(), "the bar is closed")?;
                want(
                    app.ctl(id("LevelRestartButton")).is_none()
                        && app.ctl(id("LevelDismissButton")).is_none(),
                    "its buttons are gone",
                )?;
                Ok(bar_texts(app).join(" | "))
            },
            settle: 700,
        },
        Step {
            name: "level-other-user",
            act: |app, _| app.model.level = Some(LevelBar::OtherUser),
            check: |app| level_bar_shown(app, text::OTHER_USER, false),
            settle: 700,
        },
        Step {
            name: "level-other-user-dismiss",
            act: |app, cx| {
                app.click(cx, id("LevelDismissButton"));
            },
            check: |app| {
                want(app.model.level.is_none(), "the bar is closed")?;
                Ok("dismissed".to_string())
            },
            settle: 600,
        },
        // The engine's level rule refuses the medium-route sample: the Uninstall page's bar.
        Step {
            name: "level-refusal-select",
            act: |app, cx| {
                purge_client::sample::set_sample_level_refusal(Some(LevelRefusal::AboveShell));
                select_found(app, cx, "obsidian");
            },
            check: |app| selected_alone(app, "Obsidian"),
            settle: 700,
        },
        Step {
            name: "level-refusal-uninstall",
            act: |app, cx| {
                app.click(cx, id("DUninstallButton"));
            },
            check: uninstall_asked,
            settle: 2500,
        },
        Step {
            name: "level-refusal-confirm",
            act: end_the_other_session,
            check: |app| confirming(app, "Obsidian"),
            settle: 2500,
        },
        Step {
            name: "level-refusal-bar",
            act: |app, cx| {
                app.click(cx, id("ConfirmUninstallButton"));
            },
            check: |app| {
                let texts = bar_texts(app);
                let said = format!("{} {}", text::NOT_RUN_TITLE, text::ELEVATED);
                want(texts.contains(&said), format!("the level bar: {texts:?}"))?;
                want(
                    !texts
                        .iter()
                        .any(|t| t.contains("S-1-") || t.contains("runtime")),
                    format!("never the engine's words: {texts:?}"),
                )?;
                let restart =
                    labelled(app, "BarButton", "Restart normally").ok_or("no Restart normally")?;
                want(
                    app.ctl(restart).is_some_and(|c| !c.disabled),
                    "Restart normally can be pressed",
                )?;
                want(
                    labelled(app, "BarButton", "Start over").is_none(),
                    "no Start over, which would meet the same refusal",
                )?;
                Ok(said)
            },
            settle: 6000,
        },
        Step {
            name: "level-refusal-restart",
            act: |app, cx| {
                app.fake_relaunch = Ok(());
                app.note.clear();
                if let Some(b) = labelled(app, "BarButton", "Restart normally") {
                    app.click(cx, b);
                }
            },
            check: |app| {
                want(
                    app.relaunch_asked == 3 && app.note == "restarted",
                    format!("asked {} times, {:?}", app.relaunch_asked, app.note),
                )?;
                Ok("Restart normally from the Uninstall page".to_string())
            },
            settle: 500,
        },
        Step {
            name: "level-refusal-off",
            act: |app, cx| {
                purge_client::sample::set_sample_level_refusal(None);
                app.press_key(cx, KeyName::Char('1'), CTRL);
                // The list as the steps after expect it: nothing ticked, no selection and no
                // cursor, so Down from the search field picks the first row it finds.
                let pr = &mut app.model.programs;
                let ticked: Vec<_> = pr.page.ticked().iter().cloned().collect();
                let _ = pr.page.on_selection_changed(&[], &ticked);
                pr.sel.reset();
            },
            check: |app| {
                want(app.model.page == Page::Programs, "on Programs")?;
                Ok("the sample runs again".to_string())
            },
            settle: 700,
        },
    ]
}

fn watch_steps() -> Vec<Step> {
    use purge_ui_model::pipeline::WatchStatus;
    use purge_ui_model::pipeline::watch::WATCHING;
    vec![
        // Watching starts on (DECISIONS 2026-12-03, the M5 VM rerun): the sample uninstalls are watched as is.
        Step {
            name: "watch-settings",
            act: |app, cx| {
                app.press_key(cx, KeyName::Char('6'), CTRL);
                let v = &mut app.view;
                v.page_scroll.jump_to(0.0, v.page_content, v.page_area.h);
            },
            check: |app| {
                want(app.model.page == Page::Settings, "on Settings")?;
                Ok("Settings".to_string())
            },
            settle: 700,
        },
        Step {
            name: "watch-switch-default-on",
            act: |app, _| uninstalling_into_view(app),
            check: |app| {
                want(app.model.prefs.watch, "watching starts on")?;
                let c = app.ctl(id("PrefWatchSwitch")).ok_or("no switch")?;
                want(c.role == Role::Switch(true), format!("{:?}", c.role))?;
                Ok("PrefWatchSwitch on by default".to_string())
            },
            settle: 700,
        },
        // The medium route's sample: `uninstall.watch` before `uninstall.run_user`, watched in full.
        to_programs("watch-medium-programs"),
        Step {
            name: "watch-medium-select",
            act: |app, cx| select_found(app, cx, "obsidian"),
            check: |app| selected_alone(app, "Obsidian"),
            settle: 700,
        },
        Step {
            name: "watch-medium-uninstall",
            act: |app, cx| {
                app.click(cx, id("DUninstallButton"));
            },
            check: uninstall_asked,
            settle: 2500,
        },
        Step {
            name: "watch-medium-confirm",
            act: end_the_other_session,
            check: |app| {
                let said = confirming(app, "Obsidian")?;
                let c = app.model.flow.confirm.as_ref().ok_or("no confirmation")?;
                want(
                    c.dialog.steps.iter().any(|s| s.contains("at your level")),
                    format!("the medium route: {:?}", c.dialog.steps),
                )?;
                Ok(said)
            },
            settle: 2500,
        },
        Step {
            name: "watch-medium-watched",
            act: |app, cx| {
                app.click(cx, id("ConfirmUninstallButton"));
            },
            check: |app| {
                let said = watched_as(app, "Watched: 46 changes by 2 processes")?;
                want(
                    matches!(
                        app.model.flow.page.controller().watch(),
                        WatchStatus::Reported(_)
                    ),
                    "the broker's own summary",
                )?;
                Ok(said)
            },
            settle: 6000,
        },
        Step {
            name: "watch-count-hint",
            act: |app, cx| {
                if let Some(status) = app.ctl(id("TraceStatusText")) {
                    app.event(
                        cx,
                        Event::PointerMove {
                            x: status.rect.x + 10.0,
                            y: status.rect.cy(),
                        },
                    );
                }
            },
            check: |app| {
                let tip = app
                    .ctl(id("TraceStatusTip"))
                    .ok_or("the watch count has no tooltip")?;
                want(
                    tip.label == purge_ui_model::pipeline::watch::COUNT_HINT,
                    &tip.label,
                )?;
                Ok(tip.label.clone())
            },
            settle: 500,
        },
        Step {
            name: "watch-medium-review",
            act: |app, cx| {
                if let Some(b) = find_button(app) {
                    app.click(cx, b);
                }
            },
            check: |app| {
                reviewing(app)?;
                let l = &app.model.flow.leftovers;
                let traced: Vec<_> = l
                    .items()
                    .iter()
                    .filter(|i| {
                        i.display_name.ends_with(r"\Un_A.exe")
                            || i.display_name.ends_with("-updater")
                    })
                    .collect();
                want(
                    traced.len() == 2,
                    format!("{} watched leftovers", traced.len()),
                )?;
                want(
                    traced.iter().all(|i| !i.checked),
                    "what the watch found starts unticked",
                )?;
                want(!incomplete_bar_shown(app), "no bar after a whole watch")?;
                Ok(format!("{} leftovers, 2 from the watch", l.items().len()))
            },
            settle: 4500,
        },
        Step {
            name: "watch-medium-evidence",
            act: |app, _| {
                if let Some(c) = traced_item(app, r"\Un_A.exe") {
                    let calls = app.model.flow.leftovers.select(c);
                    app.model.flow.ltake(calls);
                }
            },
            check: |app| {
                let evidence = label_of(app, "DEvidence");
                want(
                    evidence.contains(purge_model::TRACED_LINE),
                    format!("DEvidence says {evidence:?}"),
                )?;
                let found = label_of(app, "DFoundBy");
                want(
                    found.contains("Watching the uninstaller"),
                    format!("DFoundBy says {found:?}"),
                )?;
                Ok(evidence)
            },
            settle: 2000,
        },
        // A machine-wide NSIS sample whose watch had gaps: the watch line while it runs, the
        // losses after, and the Leftovers page's bar.
        to_programs("watch-gaps-programs"),
        Step {
            name: "watch-gaps-select",
            act: |app, cx| select_found(app, cx, "vlc"),
            check: |app| selected_alone(app, "VLC media player"),
            settle: 700,
        },
        Step {
            name: "watch-gaps-uninstall",
            act: |app, cx| {
                app.click(cx, id("DUninstallButton"));
            },
            check: uninstall_asked,
            settle: 2500,
        },
        Step {
            name: "watch-gaps-confirm",
            act: end_the_other_session,
            check: |app| confirming(app, "VLC"),
            settle: 2500,
        },
        Step {
            name: "watch-gaps-watching",
            act: |app, cx| {
                app.click(cx, id("ConfirmUninstallButton"));
            },
            check: |app| {
                want(app.model.flow.page.is_busy(), "running")?;
                let said = label_of(app, "TraceStatusText");
                want(said == WATCHING, format!("TraceStatusText says {said:?}"))?;
                Ok(said)
            },
            settle: 1500,
        },
        Step {
            name: "watch-gaps-reported",
            act: nothing,
            check: |app| watched_as(app, "Watched with gaps: Windows dropped 37 events"),
            settle: 6000,
        },
        Step {
            name: "watch-gaps-review",
            act: |app, cx| {
                if let Some(b) = find_button(app) {
                    app.click(cx, b);
                }
            },
            check: |app| {
                reviewing(app)?;
                want(
                    incomplete_bar_shown(app),
                    format!("the watch's bar: {:?}", bar_texts(app)),
                )?;
                Ok(bar_texts(app).join(" | "))
            },
            settle: 4500,
        },
        // The switch off: nothing is watched and the line says why.
        Step {
            name: "watch-settings-again",
            act: |app, cx| {
                app.press_key(cx, KeyName::Char('6'), CTRL);
                let v = &mut app.view;
                v.page_scroll.jump_to(0.0, v.page_content, v.page_area.h);
            },
            check: |app| {
                want(app.model.page == Page::Settings, "on Settings")?;
                Ok("Settings".to_string())
            },
            settle: 700,
        },
        Step {
            name: "watch-switch-in-view",
            act: |app, _| uninstalling_into_view(app),
            check: |app| has(app, "PrefWatchSwitch").map(|()| "in view".to_string()),
            settle: 700,
        },
        Step {
            name: "watch-switch-off",
            act: |app, cx| {
                app.click(cx, id("PrefWatchSwitch"));
            },
            check: |app| {
                want(!app.model.prefs.watch, "watching is off now")?;
                Ok("PrefWatchSwitch off".to_string())
            },
            settle: 600,
        },
        to_programs("watch-off-programs"),
        Step {
            name: "watch-off-select",
            act: |app, cx| select_found(app, cx, "notepad++"),
            check: |app| selected_alone(app, "Notepad++"),
            settle: 700,
        },
        Step {
            name: "watch-off-uninstall",
            act: |app, cx| {
                app.click(cx, id("DUninstallButton"));
            },
            check: uninstall_asked,
            settle: 2500,
        },
        Step {
            name: "watch-off-confirm",
            act: end_the_other_session,
            check: |app| confirming(app, "Notepad++"),
            settle: 2500,
        },
        Step {
            name: "watch-off-not-watched",
            act: |app, cx| {
                app.click(cx, id("ConfirmUninstallButton"));
            },
            check: |app| watched_as(app, "Not watched: watching is off in Settings"),
            settle: 7000,
        },
        Step {
            name: "watch-off-review",
            act: |app, cx| {
                if let Some(b) = find_button(app) {
                    app.click(cx, b);
                }
            },
            check: |app| {
                reviewing(app)?;
                want(
                    traced_item(app, r"\Un_A.exe").is_none(),
                    "nothing from a watch",
                )?;
                want(!incomplete_bar_shown(app), "no bar for a watch turned off")?;
                Ok(format!(
                    "{} leftovers",
                    app.model.flow.leftovers.items().len()
                ))
            },
            settle: 4500,
        },
        // History: the watch line of a cleanup, once its items are read.
        Step {
            name: "watch-history",
            act: |app, cx| {
                app.click(cx, id("NavHistory"));
            },
            check: |app| {
                want(app.model.page == Page::History, "on History")?;
                Ok("History".to_string())
            },
            settle: 700,
        },
        Step {
            name: "watch-history-newest",
            act: |app, cx| {
                app.click(cx, Id("Op", 1));
            },
            check: |app| {
                let h = &app.model.history.page;
                let name = h.selected().map(|s| s.name.clone()).unwrap_or_default();
                want(name == "Zoom Workplace", format!("{name:?} selected"))?;
                Ok(name)
            },
            settle: 700,
        },
        Step {
            name: "watch-history-show-items",
            act: |app, cx| {
                app.click(cx, id("ShowItems"));
            },
            check: |app| {
                let asked = app.model.flow.takeover.is_some();
                want(
                    asked || app.model.history.page.items().is_some(),
                    "the items are read, or the Leftovers session is to end first",
                )?;
                Ok(if asked {
                    "asked to end the session"
                } else {
                    "read"
                }
                .to_string())
            },
            settle: 900,
        },
        Step {
            name: "watch-history-items",
            act: |app, cx| {
                // "End it": History's read goes on by itself.
                end_the_other_session(app, cx);
            },
            check: |app| {
                let h = &app.model.history.page;
                want(
                    h.items().is_some(),
                    format!("the items are read; page {:?}", app.model.page),
                )?;
                let said = label_of(app, "HTraceText");
                want(
                    said == "Watched: 214 changes by 3 processes",
                    format!("HTraceText says {said:?}"),
                )?;
                Ok(said)
            },
            settle: 900,
        },
        Step {
            name: "watch-settings-last",
            act: |app, cx| {
                app.click(cx, id("NavSettings"));
                let v = &mut app.view;
                v.page_scroll.jump_to(0.0, v.page_content, v.page_area.h);
            },
            check: |app| {
                want(app.model.page == Page::Settings, "on Settings")?;
                Ok("Settings".into())
            },
            settle: 700,
        },
        Step {
            name: "watch-switch-restored",
            act: |app, _| uninstalling_into_view(app),
            check: |app| {
                let c = app.ctl(id("PrefWatchSwitch")).ok_or("no switch")?;
                want(c.role == Role::Switch(false), "the switch is still off")?;
                Ok("PrefWatchSwitch off".into())
            },
            settle: 700,
        },
    ]
}

fn assist_steps() -> Vec<Step> {
    use purge_ui_model::assist::{AssistMode, Card, FailReason, PaneState, WarningState};

    const QUESTION: &str = "why keep these?";

    fn assist_click<const N: usize>(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
        const CONTROLS: [&str; 11] = [
            "OpenAssistantSettings",
            "AssistModeLocal",
            "AssistantToggle",
            "AssistReviewButton",
            "DialogPrimaryButton",
            "AssistLookButton",
            "DialogCloseButton",
            "AssistOutboxLink",
            "AssistModeOff",
            "AssistModeOnline",
            "AssistTestButton",
        ];
        app.click(cx, id(CONTROLS[N]));
    }

    fn preview(app: &PurgeApp) -> Result<String, String> {
        let a = &app.model.assist;
        let Some(crate::link::assist::Dialog::Preview { body, destination }) = &a.dialog else {
            return Err(format!("No preview; {}", a.pane.state_text(&a.settings)));
        };
        let shown = app
            .ctl(id("AssistPreviewText"))
            .ok_or("No exact text control")?;
        want(
            shown.label.as_bytes() == body.as_bytes(),
            "preview must expose the exact UTF-8 body",
        )?;
        want(
            body.contains("purge.agent-view/1") && !body.contains("c-5a5a"),
            "only the redacted view",
        )?;
        want(
            label_of(app, "AssistDestination") == format!("Address: {}", destination.address),
            "the preview shows the whole service address separately",
        )?;
        Ok(format!("{} exact bytes", body.len()))
    }

    fn outbox_count(app: &PurgeApp) -> usize {
        app.model
            .assist
            .outbox
            .as_ref()
            .and_then(|outbox| outbox.entries().ok())
            .map_or(0, |e| e.len())
    }

    fn question_field(app: &PurgeApp) -> Result<&str, String> {
        app.view
            .assist
            .edits
            .iter()
            .find(|edit| edit.id == id("AssistPromptField"))
            .map(|edit| edit.field.text())
            .ok_or_else(|| "no question field".into())
    }

    vec![
        Step {
            name: "assist-settings",
            act: assist_click::<0>,
            check: |app| {
                has(app, "CardAssistant")?;
                want(
                    app.model.assist.settings.mode() == AssistMode::Off,
                    "assistant starts Off",
                )?;
                Ok("Off".into())
            },
            settle: 500,
        },
        Step {
            name: "assist-enable-local",
            act: assist_click::<1>,
            check: |app| {
                has(app, "AssistAddressField")?;
                want(
                    app.model.assist.settings.mode() == AssistMode::Local,
                    "Local model enabled",
                )?;
                Ok("Local model".into())
            },
            settle: 450,
        },
        Step {
            name: "assist-enter-model",
            act: |app, cx| {
                app.click(cx, id("AssistModelBox"));
                app.type_text(cx, "fake-model");
                app.press_key(cx, KeyName::Enter, NONE);
            },
            check: |app| {
                let ready = app
                    .model
                    .assist
                    .settings
                    .ready()
                    .ok_or("No local model selected")?;
                want(
                    ready.endpoint.is_some_and(|e| e.model == "fake-model"),
                    "saved model field input",
                )?;
                Ok("local fake-model saved".into())
            },
            settle: 450,
        },
        to_programs("assist-programs"),
        Step {
            name: "assist-scan",
            act: |app, cx| {
                select_found(app, cx, "7-zip");
            },
            check: |app| selected_alone(app, "7-Zip"),
            settle: 700,
        },
        Step {
            name: "assist-scan-uninstall",
            act: |app, cx| {
                app.click(cx, id("DUninstallButton"));
            },
            check: uninstall_asked,
            settle: 2500,
        },
        Step {
            name: "assist-scan-confirm",
            act: end_the_other_session,
            check: |app| confirming(app, "7-Zip"),
            settle: 2500,
        },
        Step {
            name: "assist-scan-run",
            act: |app, cx| {
                app.click(cx, id("ConfirmUninstallButton"));
            },
            check: |app| {
                want(
                    find_button(app).is_some(),
                    "Find leftovers offered for the sample",
                )?;
                Ok("sample uninstall finished".into())
            },
            settle: 7000,
        },
        Step {
            name: "assist-scan-ready",
            act: |app, cx| {
                if let Some(control) = find_button(app) {
                    app.click(cx, control);
                }
            },
            check: |app| {
                reviewing(app)?;
                want(
                    app.model.flow.leftovers.program_name().starts_with("7-Zip"),
                    "7-Zip's new scan is shown",
                )?;
                has(app, "AssistantToggle")?;
                Ok(format!(
                    "{} ticked",
                    app.model.flow.leftovers.selected_count()
                ))
            },
            settle: 4600,
        },
        Step {
            name: "assist-pane",
            act: assist_click::<2>,
            check: |app| {
                has(app, "AssistantPane")?;
                want(
                    label_of(app, "AssistPrivacyChip") == "On this PC",
                    "local privacy chip",
                )?;
                Ok("local assistant pane".into())
            },
            settle: 400,
        },
        Step {
            name: "assist-review-preview",
            act: assist_click::<3>,
            check: preview,
            settle: 1550,
        },
        Step {
            name: "assist-review-send",
            act: |app, cx| {
                if let Some(crate::link::assist::Dialog::Preview { body, .. }) =
                    &app.model.assist.dialog
                {
                    app.note.clone_from(body);
                }
                assist_click::<4>(app, cx);
            },
            check: |app| {
                let entries = app
                    .model
                    .assist
                    .outbox
                    .as_ref()
                    .ok_or("no outbox")?
                    .entries()
                    .map_err(|e| e.to_string())?;
                want(
                    entries.len() == 1 && entries[0].body == app.note,
                    "outbox equals the preview byte for byte",
                )?;
                let cards = app.model.assist.pane.cards();
                want(
                    cards
                        .iter()
                        .any(|c| matches!(c, Card::Opinion { settled: true, .. })),
                    "the broker settled the opinion",
                )?;
                want(
                    cards.iter().any(|c| {
                        matches!(
                            c,
                            Card::Warning {
                                state: WarningState::Unticked,
                                ..
                            }
                        )
                    }),
                    "a tick was removed by the warning",
                )?;
                Ok("review settled; exact request saved; one warning unticked".into())
            },
            settle: 3200,
        },
        Step {
            name: "assist-tick-again",
            act: |app, cx| {
                if let Some(control) = app
                    .ctls
                    .iter()
                    .find(|c| c.id.0 == "AssistRetick")
                    .map(|c| c.id)
                {
                    app.click(cx, control);
                }
            },
            check: |app| {
                let item = app
                    .model
                    .assist
                    .pane
                    .cards()
                    .iter()
                    .find_map(|c| match c {
                        Card::Warning {
                            id,
                            state: WarningState::TickedAgain,
                            ..
                        } => app.model.flow.leftovers.item(id),
                        _ => None,
                    })
                    .ok_or("no restored warning")?;
                want(item.checked, "the original tick was restored")?;
                Ok("original tick restored".into())
            },
            settle: 400,
        },
        Step {
            name: "assist-look-preview",
            act: assist_click::<5>,
            check: preview,
            settle: 1550,
        },
        Step {
            name: "assist-look-send",
            act: assist_click::<4>,
            check: |app| {
                let a = &app.model.assist;
                want(
                    a.probe_lines
                        .values()
                        .any(|l| l == "Refused: still used by Mozilla Thunderbird"),
                    "the local verdict names the other program",
                )?;
                let (id, _) = a
                    .pane
                    .marks()
                    .iter()
                    .find(|(_, m)| m.suggested)
                    .ok_or("no suggested candidate")?;
                let row = app
                    .model
                    .flow
                    .leftovers
                    .item(id)
                    .ok_or("suggestion not in refreshed list")?;
                want(
                    !row.checked && row.wire_band == purge_model::Band::Likely,
                    "the new item is Likely and unticked",
                )?;
                Ok("one Likely and unticked; one refused".into())
            },
            settle: 3300,
        },
        Step {
            name: "assist-question",
            act: |app, cx| {
                app.click(cx, id("AssistPromptField"));
                app.type_text(cx, QUESTION);
                app.press_key(cx, KeyName::Enter, NONE);
            },
            check: |app| {
                want(
                    question_field(app)? == QUESTION,
                    "preview keeps the typed question",
                )?;
                preview(app)
            },
            settle: 1550,
        },
        Step {
            name: "assist-dont-send",
            act: assist_click::<6>,
            check: |app| {
                want(
                    app.model.assist.dialog.is_none() && outbox_count(app) == 2,
                    "declining a preview neither sends nor records a request",
                )?;
                want(
                    question_field(app)? == QUESTION,
                    "Don't send keeps the typed question",
                )?;
                Ok("question kept; outbox still has two requests".into())
            },
            settle: 400,
        },
        Step {
            name: "assist-preview-not-armed",
            act: |app, cx| {
                app.click(cx, id("AssistPromptField"));
                app.press_key(cx, KeyName::Enter, NONE);
                app.activate(cx, id("DialogPrimaryButton"));
            },
            check: |app| {
                preview(app)?;
                want(
                    app.ctl(id("DialogPrimaryButton"))
                        .is_some_and(|c| c.disabled)
                        && outbox_count(app) == 2
                        && question_field(app)? == QUESTION,
                    "an early Send leaves the question and outbox as they were",
                )?;
                Ok("Send is disabled and the outbox is unchanged".into())
            },
            settle: 100,
        },
        Step {
            name: "assist-offline-preview",
            act: nothing,
            check: preview,
            settle: 700,
        },
        Step {
            name: "assist-offline",
            act: assist_click::<4>,
            check: |app| {
                let a = &app.model.assist;
                want(
                    matches!(
                        a.pane.state(&a.settings),
                        PaneState::Failed(FailReason::Offline { .. })
                    ),
                    a.pane.state_text(&a.settings),
                )?;
                want(
                    app.model.flow.leftovers.phase() == LeftoversPhase::Review,
                    "the scan stays available",
                )?;
                want(
                    question_field(app)?.is_empty(),
                    "Send clears the submitted question",
                )?;
                Ok(a.pane.state_text(&a.settings))
            },
            settle: 850,
        },
        Step {
            name: "assist-outbox",
            act: assist_click::<7>,
            check: |app| {
                has(app, "OutboxList")?;
                want(
                    app.model.assist.entries.len() == 3,
                    "three attempted requests recorded",
                )?;
                Ok("three entries".into())
            },
            settle: 500,
        },
        Step {
            name: "assist-outbox-entry",
            act: |app, cx| {
                app.click(cx, Id("OutboxEntry", 3));
            },
            check: |app| {
                let shown = app
                    .ctl(id("AssistPreviewText"))
                    .ok_or("no body for the outbox entry")?;
                want(
                    shown.label == app.note,
                    "the oldest entry matches the original preview",
                )?;
                Ok(format!("{} matching bytes", shown.label.len()))
            },
            settle: 500,
        },
        Step {
            name: "assist-online-settings",
            act: |app, cx| {
                assist_click::<6>(app, cx);
                app.click(cx, id("NavSettings"));
            },
            check: |app| {
                has(app, "OpenAssistantSettings")?;
                Ok("Settings".into())
            },
            settle: 500,
        },
        Step {
            name: "assist-off-before-consent",
            act: assist_click::<0>,
            check: |app| {
                has(app, "AssistModeOff")?;
                Ok("mode controls".into())
            },
            settle: 500,
        },
        Step {
            name: "assist-disable",
            act: assist_click::<8>,
            check: |app| {
                want(
                    app.model.assist.settings.mode() == AssistMode::Off,
                    "Off before requesting consent",
                )?;
                Ok("Off".into())
            },
            settle: 350,
        },
        Step {
            name: "assist-online-consent",
            act: |app, cx| {
                assist_click::<9>(app, cx);
                app.activate(cx, id("DialogPrimaryButton"));
            },
            check: |app| {
                let title = label_of(app, "DialogTitle");
                want(
                    label_of(app, "AssistDestination") == "Address: https://api.anthropic.com"
                        && app.model.assist.settings.mode() == AssistMode::Off
                        && app
                            .ctl(id("DialogPrimaryButton"))
                            .is_some_and(|c| c.disabled),
                    format!("mode stays Off during consent: {title}"),
                )?;
                Ok(title)
            },
            settle: 100,
        },
        Step {
            name: "assist-no-consent",
            act: assist_click::<6>,
            check: |app| {
                want(
                    app.model.assist.settings.mode() == AssistMode::Off && outbox_count(app) == 3,
                    "Not now leaves the mode off",
                )?;
                Ok("Off; no new sends".into())
            },
            settle: 450,
        },
        Step {
            name: "assist-consent-again",
            act: assist_click::<9>,
            check: |app| {
                has(app, "DialogPrimaryButton")?;
                Ok("asks again".into())
            },
            settle: 450,
        },
        Step {
            name: "assist-consent-allow",
            act: assist_click::<4>,
            check: |app| {
                let a = &app.model.assist;
                let e = a.settings.active().ok_or("no consented service")?;
                want(
                    a.settings.mode() == AssistMode::Online
                        && a.settings.has_consent(e.id)
                        && outbox_count(app) == 3,
                    "consent activates that address without sending",
                )?;
                Ok("online address allowed; no new sends".into())
            },
            settle: 450,
        },
        Step {
            name: "assist-long-destination",
            act: |app, cx| {
                let settings = &mut app.model.assist.settings;
                if let Some(id) = settings.active().map(|e| e.id) {
                    settings.remove_endpoint(id);
                }
                settings.add_custom(
                    &"Long display name ".repeat(24),
                    &format!("https://sample.example/v1/{}", "long-segment".repeat(28)),
                    "sample-model",
                );
                app.activate(cx, id("AssistModeOnline"));
            },
            check: |app| {
                let destination = app
                    .ctl(id("AssistDestination"))
                    .ok_or("no separate address")?;
                want(
                    destination.label
                        == format!(
                            "Address: https://sample.example/v1/{}",
                            "long-segment".repeat(28)
                        )
                        && destination.rect.h > 36.0,
                    "the long address is complete and wraps",
                )?;
                Ok(format!(
                    "{} address-line characters wrap",
                    destination.label.len()
                ))
            },
            settle: 500,
        },
        Step {
            name: "assist-long-destination-allow",
            act: assist_click::<4>,
            check: |app| {
                want(
                    app.model.assist.settings.mode() == AssistMode::Online,
                    "the wrapped address was allowed",
                )?;
                Ok("the online endpoint is ready".into())
            },
            settle: 500,
        },
        Step {
            name: "assist-test-not-armed",
            act: |app, cx| {
                assist_click::<10>(app, cx);
                app.activate(cx, id("DialogPrimaryButton"));
            },
            check: |app| {
                let destination = app
                    .ctl(id("AssistDestination"))
                    .ok_or("no model-list destination")?;
                want(
                    destination.label
                        == format!(
                            "Address: https://sample.example/v1/{}",
                            "long-segment".repeat(28)
                        )
                        && destination.rect.h > 36.0,
                    "the model-list preview wraps the same address",
                )?;
                want(
                    app.ctl(id("DialogPrimaryButton"))
                        .is_some_and(|c| c.disabled)
                        && outbox_count(app) == 3,
                    "the model-list Send is initially disabled",
                )?;
                Ok("whole address shown; no early send".into())
            },
            settle: 100,
        },
        Step {
            name: "assist-test-armed",
            act: nothing,
            check: |app| {
                want(
                    app.ctl(id("DialogPrimaryButton"))
                        .is_some_and(|c| !c.disabled)
                        && outbox_count(app) == 3,
                    "Send arms without sending on its own",
                )?;
                Ok("Send is armed; the outbox is unchanged".into())
            },
            settle: 450,
        },
        Step {
            name: "assist-test-declined",
            act: assist_click::<6>,
            check: |app| {
                want(
                    app.model.assist.dialog.is_none() && outbox_count(app) == 3,
                    "declining does not send a test request",
                )?;
                Ok("no model-list request sent".into())
            },
            settle: 300,
        },
        Step {
            name: "assist-outside-consent",
            act: |app, cx| app.activate(cx, id("AssistModeClient")),
            check: |app| {
                has(app, "DialogPrimaryButton")?;
                want(
                    app.ctl(id("DialogTitle"))
                        .is_some_and(|c| c.label == "Send leftover lists to the outside client?"),
                    "outside client has its own consent dialog",
                )?;
                Ok("asked before enabling outside client mode".into())
            },
            settle: 450,
        },
        Step {
            name: "assist-outside-declined",
            act: assist_click::<6>,
            check: |app| {
                want(
                    app.model.assist.dialog.is_none()
                        && app.model.assist.settings.mode() == AssistMode::Online,
                    "declining settles consent and keeps the previous mode",
                )?;
                Ok("outside client declined".into())
            },
            settle: 200,
        },
        Step {
            name: "assist-outside-allow",
            act: |app, cx| app.activate(cx, id("AssistModeClient")),
            check: |app| {
                has(app, "DialogPrimaryButton")?;
                Ok("asked again after declining".into())
            },
            settle: 450,
        },
        Step {
            name: "assist-outside-settings",
            act: assist_click::<4>,
            check: |app| {
                want(
                    app.model.assist.settings.mode() == AssistMode::OutsideClient,
                    "Allow enabled outside client mode",
                )?;
                has(app, "CopyMcpConfigButton")?;
                want(
                    app.ctl(id("McpStatusText"))
                        .is_some_and(|c| c.label == "No client connected"),
                    "outside client connection status is shown",
                )?;
                want(
                    outbox_count(app) == 3,
                    "changing mode did not share a leftover list",
                )?;
                Ok("copy control and disconnected status".into())
            },
            settle: 300,
        },
    ]
}
