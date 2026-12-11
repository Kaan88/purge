use super::scroll_state::{
    evidence, grow_viewport, heading_at_top, insert_after, long_details, restore_viewport, step,
};
use super::*;
use crate::bars::Pane;

pub(super) fn add_steps(steps: &mut Vec<Step>) {
    insert_after(
        steps,
        "leftovers-moved",
        [
            step(
                "receipt-scroll-seed-history",
                |app, _| {
                    body_scroll(app, 24.0);
                    app.go(Page::History);
                    app.view.hist.list = true;
                },
                ok,
            ),
            step(
                "receipt-scroll-return-from-history",
                |app, _| {
                    position_history(app);
                    app.note = app.view.page_scroll.target().to_string();
                    app.go(Page::Pipeline);
                },
                |app| {
                    want(
                        app.view.page_scroll.target() == 24.0,
                        "receipt did not restore its 24 px offset",
                    )?;
                    Ok("receipt at 24".into())
                },
            ),
            step(
                "receipt-scroll-model-opens-history",
                |app, cx| {
                    app.model
                        .flow
                        .ltake(vec![purge_ui_model::leftovers::LeftoversCall::OpenHistory]);
                    app.pump(cx);
                },
                |app| {
                    let expected = app
                        .note
                        .parse::<f32>()
                        .map_err(|_| "missing History offset")?;
                    let actual = app.view.page_scroll.target();
                    want(
                        app.model.page == Page::History
                            && expected > 24.0
                            && (actual - expected).abs() < 0.5,
                        format!("History wanted {expected}, got {actual}"),
                    )?;
                    Ok(format!("History restored {actual}"))
                },
            ),
            step(
                "receipt-scroll-model-route-saved-receipt",
                |app, _| app.go(Page::Pipeline),
                |app| {
                    want(
                        app.view.page_scroll.target() == 24.0,
                        "model route overwrote the receipt position",
                    )?;
                    Ok("receipt at 24".into())
                },
            ),
            step(
                "receipt-view-in-history-seeks-cleanup",
                |app, cx| {
                    app.click(cx, id("OpenHistory"));
                },
                |app| {
                    want(
                        app.view.page_scroll.target() == 0.0,
                        "the receipt's History fallback did not open at the top",
                    )?;
                    visible_control(app, Page::History, "StorageCard")
                },
            ),
            step(
                "receipt-scroll-resume-existing-walk",
                |app, _| {
                    app.go(Page::Pipeline);
                    app.view.hist.list = false;
                },
                ok,
            ),
        ],
    );

    insert_after(
        steps,
        "details-scroll-return-to-first-program",
        [
            step(
                "details-thumb-held-across-program-change",
                |app, cx| hold_and_switch(app, cx, Pane::Details, false),
                |app| check_released(app, Pane::Details),
            ),
            step(
                "details-thumb-release-after-object-change",
                |app, cx| release_inspector(app, cx, Pane::Details),
                |app| check_released(app, Pane::Details),
            ),
            step(
                "details-track-held-across-program-change",
                |app, cx| hold_and_switch(app, cx, Pane::Details, true),
                |app| check_released(app, Pane::Details),
            ),
            step(
                "details-scroll-release-after-object-change",
                |app, cx| {
                    release_inspector(app, cx, Pane::Details);
                },
                |app| heading_at_top(app, "DName", app.view.details_scroll.target()),
            ),
            step(
                "details-scroll-restore-program",
                |app, _| long_details(app, 3, 30),
                ok,
            ),
        ],
    );

    insert_after(
        steps,
        "evidence-scroll-return-to-first-item",
        [
            step(
                "evidence-scroll-held-fixture",
                |app, _| {
                    expand_review(app);
                    crate::sample_broker::LONG_EXPLANATION
                        .store(true, std::sync::atomic::Ordering::Relaxed);
                },
                ok,
            ),
            step(
                "evidence-thumb-held-across-item-change",
                |app, cx| hold_and_switch(app, cx, Pane::Evidence, false),
                |app| check_released(app, Pane::Evidence),
            ),
            step(
                "evidence-thumb-release-after-object-change",
                |app, cx| release_inspector(app, cx, Pane::Evidence),
                |app| check_released(app, Pane::Evidence),
            ),
            step(
                "evidence-track-held-across-item-change",
                |app, cx| hold_and_switch(app, cx, Pane::Evidence, true),
                |app| check_released(app, Pane::Evidence),
            ),
            step(
                "evidence-scroll-release-after-object-change",
                |app, cx| {
                    release_at(
                        app,
                        cx,
                        app.view.ev_area.right() - 4.0,
                        app.view.ev_area.cy(),
                    );
                    crate::sample_broker::LONG_EXPLANATION
                        .store(false, std::sync::atomic::Ordering::Relaxed);
                },
                |app| heading_at_top(app, "DPath", app.view.ev_scroll.target()),
            ),
            step(
                "evidence-scroll-restore-candidate",
                |app, _| {
                    evidence(app, 0, 40);
                    app.view.ev_scroll = Default::default();
                },
                ok,
            ),
        ],
    );

    insert_after(
        steps,
        "u4-next-skip-review",
        [step(
            "queued-review-scroll-fixture",
            |app, _| {
                // The previous review's saved position is still live during the next uninstall.
                app.view.left_scroll.jump_to(70.0, 200.0, 100.0);
            },
            ok,
        )],
    );
    insert_after(
        steps,
        "u4-next-second-review",
        [step("queued-review-starts-at-top", nothing, |app| {
            reviewing(app)?;
            want(
                app.view.left_scroll.target() == 0.0,
                format!(
                    "the queued review inherited list offset {}",
                    app.view.left_scroll.target()
                ),
            )?;
            Ok("next review at the top".into())
        })],
    );

    insert_after(
        steps,
        "evidence-scroll-restore-candidate",
        [
            step(
                "scroll-review-sample-fixture",
                |app, _| {
                    app.script_saved_review = Some(app.model.flow.leftovers.clone());
                    app.model.flow.leftovers.load_sample("First review", 100);
                    expand_review(app);
                    evidence(app, 0, 50);
                },
                ok,
            ),
            step(
                "scroll-review-reused-scan-id",
                |app, _| {
                    leftovers_scroll(app, true);
                    let v = &mut app.view;
                    v.ev_scroll.jump_to(100.0, v.ev_content, v.ev_area.h);
                    let l = &app.model.flow.leftovers;
                    app.note = format!(
                        "{} {} {:?} {:?}",
                        v.left_scroll.target(),
                        v.ev_scroll.target(),
                        l.scan(),
                        l.selected()
                    );
                    app.model.flow.leftovers.load_sample("Second review", 100);
                    expand_review(app);
                    evidence(app, 0, 50);
                },
                |app| {
                    let mut note = app.note.splitn(3, ' ');
                    let before: Vec<f32> = note
                        .by_ref()
                        .take(2)
                        .filter_map(|s| s.parse().ok())
                        .collect();
                    let l = &app.model.flow.leftovers;
                    want(
                        note.next() == Some(format!("{:?} {:?}", l.scan(), l.selected()).as_str()),
                        "the two scans must share their ID, mode and selected candidate",
                    )?;
                    want(
                        before.len() == 2 && before.iter().all(|offset| *offset > 0.0),
                        "fixture did not scroll both panes",
                    )?;
                    let list = app.view.left_scroll.target();
                    let item = app.view.ev_scroll.target();
                    want(
                        list == 0.0 && item == 0.0,
                        format!("the reused scan ID inherited list {list} and Evidence {item}"),
                    )?;
                    heading_at_top(app, "DPath", app.view.ev_scroll.target())
                },
            ),
            step(
                "scroll-review-restore-live-scan",
                |app, _| {
                    if let Some(review) = app.script_saved_review.take() {
                        app.model.flow.leftovers = review;
                    }
                },
                ok,
            ),
        ],
    );
    steps.extend([
        step("history-layout-fixture", |app, _| {
            app.go(Page::History);
            app.view.hist.list = true;
        }, ok),
        step("history-layout-shrinks-on-return", |app, _| {
            position_history(app);
            app.note = app.view.page_scroll.target().to_string();
            app.go(Page::Settings);
            app.view.hist.list = false;
        }, ok),
        step("history-layout-first-frame-after-shrink", |app, _| {
            app.script_history_frame = None;
            app.script_history_capture = Some(0.0);
            app.go(Page::History);
        }, |app| {
            let old: f32 = app.note.parse().map_err(|_| "missing old History offset")?;
            let (painted, max, target) = app.script_history_frame.ok_or("missing first History frame")?;
            want(old > max + 0.5 && painted <= max + 0.5 && target <= max + 0.5,
                format!("old {old}, first painted {painted}, target {target}, current maximum {max}"))?;
            want((app.view.page_scroll.target() - max).abs() < 0.5, "History did not settle at the current end")?;
            Ok(format!("first frame {painted}, current end {max}"))
        }),
        step("history-layout-grows-with-viewport", |app, cx| {
            position_history(app);
            let offset = app.view.page_scroll.target();
            grow_viewport(app, cx, offset);
            app.script_history_frame = None;
            app.script_history_capture = Some(app.view.drawn_size.1 + 1.0);
            app.view.hist.list = true;
        }, |app| {
            let expected: f32 = app.note.split_whitespace().next().and_then(|s| s.parse().ok()).ok_or("missing old offset")?;
            let (painted, max, target) = app.script_history_frame.ok_or("missing first larger History frame")?;
            want(expected > 0.0 && max >= expected && (painted - expected).abs() < 0.5
                && (target - expected).abs() < 0.5 && (app.view.page_scroll.target() - expected).abs() < 0.5,
                format!("expected {expected}, first painted {painted}, first target {target}, maximum {max}"))?;
            Ok(format!("first frame and settled at {expected}"))
        }),
        step("history-layout-restore-window", |app, cx| restore_viewport(app, cx), ok),
        step("history-stat-directed-fixture", history_detour, ok),
        step("history-quarantine-stat-opens-storage", |app, cx| app.activate(cx, id("StatQuarantine")), storage_visible),
        step("history-retention-directed-fixture", history_detour, ok),
        step("history-retention-opens-storage", |app, cx| app.activate(cx, id("RetentionReview")), storage_visible),
        step("history-search-review-fixture", history_detour, ok),
        step("history-search-review-opens-storage", |app, cx| app.run_search_command(cx, 33), storage_visible),
        step("history-search-interrupted-fixture", history_detour, ok),
        step("history-search-interrupted-opens-top", |app, cx| app.run_search_command(cx, 34), |app| {
            visible_control(app, Page::History, "CheckInterrupted")?;
            storage_visible(app)
        }),
        step("history-search-empty-fixture", history_detour, ok),
        step("history-search-empty-opens-storage", |app, cx| app.run_search_command(cx, 36), storage_visible),
        step("storage-directed-link-fixture", |app, cx| {
            if app.model.flow.dialog_open() { app.press_key(cx, KeyName::Escape, NONE); }
            position_history(app);
            app.go(Page::Quarantine);
        }, ok),
        step("storage-details-links-to-selected-cleanup", |app, cx| {
            app.note = app.model.quarantine.selected.as_ref().map(ToString::to_string).unwrap_or_default();
            app.activate(cx, id("VDetails"));
        }, |app| {
            let selected = app.model.history.page.selected().map(|s| s.id.to_string());
            want(selected.as_deref() == Some(app.note.as_str()), "History shows a different cleanup")?;
            visible_control(app, Page::History, "DTitle")
        }),
        step("storage-banner-history-fixture", |app, _| {
            position_history(app);
            app.note = app.view.page_scroll.target().to_string();
            app.go(Page::Quarantine);
        }, |app| {
            want(app.note.parse::<f32>().is_ok_and(|offset| offset > 0.0), "History was already at the top")?;
            Ok("History is parked below the top".into())
        }),
        step("storage-banner-opens-history-top", |app, cx| app.activate(cx, id("BarOpenHistory")), |app| {
            want(app.view.page_scroll.target() == 0.0, "the Storage banner reopened History at its saved offset")?;
            storage_visible(app)
        }),
        step("storage-fallback-prepare", |app, _| app.go(Page::Quarantine), ok),
        step("storage-fallback-read-items", |app, cx| {
            app.activate(cx, id("VChooseItems"));
        }, |app| {
            want(app.model.quarantine.page.items_for().is_some(), "fixture did not open Storage items")?;
            Ok("Storage items loaded".into())
        }),
        step("storage-fallback-to-another-cleanup", |app, _| {
            let q = &mut app.model.quarantine;
            let Some(fallback) = q.page.items_for().cloned() else { return; };
            let Some(old) = q.page.batches().iter().find(|b| b.id != fallback).map(|b| b.id.clone()) else { return; };
            q.selected = Some(old.clone());
            app.view.storage_session = Some(old.clone());
            app.view.items_revealed = Some(fallback.clone());
            app.view.page_scroll.jump_to(48.0, f32::MAX, 0.0);
            let mut index = purge_client::sample_history::index();
            index.sessions.retain(|s| s.id == fallback);
            q.page.on_index(Ok(index), &q.clock);
            q.sync();
            app.note = fallback.to_string();
        }, |app| {
            want(app.model.quarantine.selected.as_ref().map(ToString::to_string).as_deref() == Some(app.note.as_str()), "Storage did not fall back to the expected cleanup")?;
            want(app.view.page_scroll.target() == 0.0, "fallback cleanup inherited the previous detail offset")?;
            let painted = app.ctl(id("VDetails"))
                .and_then(|control| control.scroll_targets.iter().flatten().find(|target| target.pane == Pane::Page))
                .ok_or("fallback cleanup did not draw its detail pane")?;
            want(painted.offset == 0.0, format!("fallback cleanup painted at {}", painted.offset))?;
            Ok("fallback cleanup painted at the top".into())
        }),
        step("settings-record-now-fixture", |app, _| app.go(Page::Settings), ok),
        step("settings-record-now-save-away-from-card", |app, _| {
            body_scroll(app, f32::MAX);
            app.go(Page::Programs);
        }, ok),
        step("programs-more-record-now-opens-records", |app, cx| {
            if app.model.flow.dialog_open()
                || app.model.assist.dialog.is_some()
                || app.view.pmodal.is_some()
            {
                app.press_key(cx, KeyName::Escape, NONE);
            }
            app.open_button_menu(crate::view::MenuKind::PageMore, crate::screens::MORE);
            let Some(at) = app.view.menu.as_ref().and_then(|menu| {
                menu.menu.items.iter().position(|item| item.label == "Record installed programs now")
            }) else {
                app.note = "the Programs More menu did not open".into();
                return;
            };
            app.note.clear();
            for _ in 0..=at {
                if app.view.menu.as_ref().and_then(|menu| menu.menu.hover) == Some(at) {
                    app.menu_key(cx, &KeyName::Enter);
                    break;
                }
                app.menu_key(cx, &KeyName::Down);
            }
        }, |app| {
            want(app.note.is_empty(), &app.note)?;
            visible_control(app, Page::Settings, "CardRecords")
        }),
    ]);
}

fn body_scroll(app: &mut PurgeApp, to: f32) {
    let v = &mut app.view;
    v.page_scroll.jump_to(to, v.page_content, v.page_area.h);
}

fn position_history(app: &mut PurgeApp) {
    body_scroll(app, f32::MAX);
}

fn history_detour(app: &mut PurgeApp, cx: &mut Cx<'_, ()>) {
    if app.model.flow.dialog_open() {
        app.press_key(cx, KeyName::Escape, NONE);
    }
    position_history(app);
    app.go(Page::Programs);
}

fn storage_visible(app: &PurgeApp) -> Result<String, String> {
    visible_control(app, Page::History, "StorageCard")
}

fn visible_control(app: &PurgeApp, page: Page, name: &'static str) -> Result<String, String> {
    want(
        app.model.page == page,
        format!("expected {page:?}, opened {:?}", app.model.page),
    )?;
    let control = app.ctl(id(name)).ok_or_else(|| format!("missing {name}"))?;
    want(
        control.rect.h >= 18.0,
        format!("{name} is outside the viewport"),
    )?;
    Ok(format!("{name} visible"))
}

fn expand_review(app: &mut PurgeApp) {
    let l = &mut app.model.flow.leftovers;
    if l.groups().iter().any(|g| !g.expanded) {
        l.expand_all();
    }
}

fn hold_and_switch(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, pane: Pane, track: bool) {
    app.note.clear();
    if let Some((_, (rail, thumb))) = page_bar(app, pane) {
        let y = if track {
            (thumb.bottom() + rail.bottom()) / 2.0
        } else {
            thumb.cy()
        };
        if app.bar_ptrs.get(pane).held().is_some() {
            release_at(app, cx, rail.cx(), y);
        }
        press_at(app, cx, rail.cx(), y, Button::Left);
        if app.bar_ptrs.get(pane).held().is_some() {
            app.note = format!("{} {}", rail.cx(), y);
        }
        if pane == Pane::Details {
            app.focus.focus(LIST);
            let before = app.model.programs.page.current().cloned();
            app.press_key(cx, KeyName::Down, NONE);
            if app.model.programs.page.current() == before.as_ref() {
                app.note.clear();
            }
            if let Some(details) = &mut app.model.programs.view.details {
                details.location = format!("C:\\{}", "Sample folder\\".repeat(45));
                details.location_tooltip = Some(details.location.clone());
            }
        } else {
            let before = app.model.flow.leftovers.selected().copied();
            let rows: Vec<_> = app.ctls.iter().filter(|c| c.id.0 == "Item").collect();
            if let Some(index) = rows.iter().position(|c|
                matches!(c.key, Some(crate::ui::Key::Candidate(candidate)) if Some(candidate) == before))
            {
                let key = if index + 1 < rows.len() { KeyName::Down } else { KeyName::Up };
                app.focus.focus(rows[index].id);
                app.press_key(cx, key, NONE);
            }
            let l = &mut app.model.flow.leftovers;
            if let Some(candidate) = l.selected().copied().filter(|c| Some(*c) != before) {
                l.on_explain(
                    &candidate,
                    Ok(purge_rpc::methods::Explanation {
                        candidate_id: candidate,
                        evidence: (0..50).map(|n| format!("Sample evidence {n}")).collect(),
                        blockers: Vec::new(),
                    }),
                );
            } else {
                app.note.clear();
            }
        }
        app.event(
            cx,
            Event::PointerMove {
                x: rail.cx(),
                y: y + 60.0,
            },
        );
    }
}

fn release_inspector(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, pane: Pane) {
    let area = if pane == Pane::Details {
        app.view.details_area
    } else {
        app.view.ev_area
    };
    release_at(app, cx, area.right() - 4.0, area.cy());
}

fn check_released(app: &PurgeApp, pane: Pane) -> Result<String, String> {
    want(
        !app.note.is_empty(),
        "fixture did not hold a scrollbar and change the object by keyboard",
    )?;
    want(
        app.bar_ptrs.get(pane).held().is_none(),
        "the old scrollbar press survived the object change",
    )?;
    if pane == Pane::Details {
        heading_at_top(app, "DName", app.view.details_scroll.target())
    } else {
        heading_at_top(app, "DPath", app.view.ev_scroll.target())
    }
}
