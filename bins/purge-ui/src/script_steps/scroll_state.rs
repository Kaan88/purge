use super::*;
use crate::bars::Pane;
use purge_rpc::methods::Explanation;

pub(super) fn add_steps(steps: &mut Vec<Step>) {
    insert_after(
        steps,
        "click-selects-details-follow",
        [
            step(
                "details-scroll-fixture",
                |app, _| long_details(app, 3, 30),
                ok,
            ),
            step(
                "details-scroll-same-program",
                |app, cx| {
                    let v = &mut app.view;
                    let end = v.details_content - v.details_area.h;
                    v.details_scroll
                        .jump_to(end, v.details_content, v.details_area.h);
                    grow_viewport(app, cx, end);
                    long_details(app, 3, 50);
                },
                |app| refresh_kept(app, app.view.details_scroll.target()),
            ),
            step(
                "details-scroll-different-program",
                |app, cx| {
                    restore_viewport(app, cx);
                    long_details(app, 5, 50);
                },
                |app| heading_at_top(app, "DName", app.view.details_scroll.target()),
            ),
            step(
                "details-scroll-return-to-first-program",
                |app, _| {
                    let v = &mut app.view;
                    v.details_scroll
                        .jump_to(64.0, v.details_content, v.details_area.h);
                    long_details(app, 3, 30);
                },
                |app| heading_at_top(app, "DName", app.view.details_scroll.target()),
            ),
        ],
    );
    insert_after(
        steps,
        "leftovers-holder-escape",
        [
            step("evidence-scroll-fixture", |app, _| evidence(app, 0, 40), ok),
            step(
                "evidence-scroll-same-item",
                |app, cx| {
                    let v = &mut app.view;
                    let end = v.ev_content - v.ev_area.h;
                    v.ev_scroll.jump_to(end, v.ev_content, v.ev_area.h);
                    grow_viewport(app, cx, end);
                    evidence(app, 0, 60);
                },
                |app| refresh_kept(app, app.view.ev_scroll.target()),
            ),
            step(
                "evidence-scroll-different-item",
                |app, cx| {
                    restore_viewport(app, cx);
                    evidence(app, 1, 60);
                },
                |app| heading_at_top(app, "DPath", app.view.ev_scroll.target()),
            ),
            step(
                "evidence-scroll-return-to-first-item",
                |app, _| {
                    let v = &mut app.view;
                    v.ev_scroll.jump_to(64.0, v.ev_content, v.ev_area.h);
                    evidence(app, 0, 40);
                },
                |app| heading_at_top(app, "DPath", app.view.ev_scroll.target()),
            ),
        ],
    );
    insert_after(
        steps,
        "evidence-scroll-return-to-first-item",
        [
            step(
                "review-scroll-cancel-fixture",
                |app, _| {
                    let review = &mut app.model.flow.leftovers;
                    if review.groups().iter().any(|group| !group.expanded) {
                        review.expand_all();
                    }
                },
                ok,
            ),
            step(
                "review-scroll-deep",
                |app, _| leftovers_scroll(app, true),
                |app| {
                    let (row, top) = review_anchor(app).ok_or("no visible review row")?;
                    want(
                        app.view.left_scroll.target() > 0.0,
                        "the review is at the top",
                    )?;
                    Ok(format!("row {row} at {top}"))
                },
            ),
            step(
                "review-scroll-open-holder-choice",
                |app, cx| {
                    let (row, top) = review_anchor(app).unwrap_or_default();
                    app.note = format!(
                        "{} {} {row} {top}",
                        app.view.left_scroll.target(),
                        selected_candidate(app)
                    );
                    app.click(cx, id("MoveButton"));
                },
                |app| {
                    has(app, "BackToReview")?;
                    Ok(app.note.clone())
                },
            ),
            step(
                "review-scroll-back-to-review",
                |app, cx| {
                    app.click(cx, id("BackToReview"));
                },
                review_position,
            ),
            step(
                "review-scroll-reopen-holder-choice",
                |app, cx| {
                    leftovers_scroll(app, true);
                    app.click(cx, id("MoveButton"));
                },
                |app| {
                    has(app, "CloseLockersButton")?;
                    Ok(app.note.clone())
                },
            ),
            Step {
                name: "review-scroll-decline-confirmation",
                act: |app, cx| {
                    crate::sample_broker::DECLINE_NEXT_MOVE
                        .store(true, std::sync::atomic::Ordering::Relaxed);
                    app.click(cx, id("CloseLockersButton"));
                },
                check: |app| {
                    want(
                        app.model.flow.leftovers.info() == Some(ltext::MOVE_DECLINED),
                        "broker decline did not return to review",
                    )?;
                    review_position(app)
                },
                settle: 4600,
                early: true,
            },
        ],
    );
    insert_after(
        steps,
        "history-items",
        [step(
            "history-scroll-long-items",
            |app, _| {
                let page = &mut app.model.history.page;
                if let Some(mut detail) = page
                    .selected()
                    .and_then(|s| purge_client::sample_history::detail(&s.id))
                    && let Some(first) = detail.items.first().cloned()
                {
                    for op in 101..125 {
                        let mut item = first.clone();
                        item.op = purge_model::exec::op::OpId(op);
                        item.display_name = format!("Sample moved item {op}");
                        detail.items.push(item);
                    }
                    page.show_items();
                    page.on_items(Ok(detail));
                }
            },
            |app| {
                want(
                    app.view.left_content > app.view.left_area.h && app.view.left_area.h > 0.0,
                    "History items do not overflow",
                )?;
                Ok("History page and its items both scroll".into())
            },
        )],
    );
    for (after, page, names) in [
        (
            "details-scroll-return-to-first-program",
            Page::Programs,
            [
                "programs-scroll-before-detour",
                "programs-scroll-detour",
                "programs-scroll-restored",
            ],
        ),
        (
            "review-scroll-decline-confirmation",
            Page::Pipeline,
            [
                "review-scroll-before-detour",
                "review-scroll-detour",
                "review-scroll-restored",
            ],
        ),
        (
            "history-scroll-long-items",
            Page::History,
            [
                "history-scroll-before-detour",
                "history-scroll-detour",
                "history-scroll-restored",
            ],
        ),
        (
            "quarantine-items",
            Page::Quarantine,
            [
                "storage-scroll-before-detour",
                "storage-scroll-detour",
                "storage-scroll-restored",
            ],
        ),
        (
            "settings",
            Page::Settings,
            [
                "settings-scroll-before-detour",
                "settings-scroll-detour",
                "settings-scroll-restored",
            ],
        ),
    ] {
        let back: fn(&mut PurgeApp, &mut Cx<'_, ()>) = match page {
            Page::Programs => |app, cx| app.press_key(cx, KeyName::Char('1'), CTRL),
            Page::Pipeline | Page::Leftovers => {
                |app, cx| app.press_key(cx, KeyName::Char('2'), CTRL)
            }
            Page::History => |app, cx| app.press_key(cx, KeyName::Char('3'), CTRL),
            Page::Settings => |app, cx| app.press_key(cx, KeyName::Char('4'), CTRL),
            Page::Quarantine => |app, _| app.go(Page::Quarantine),
        };
        insert_after(
            steps,
            after,
            [
                step(names[0], position_page, |app| {
                    let offsets = page_offsets(app);
                    want(
                        if matches!(app.model.page, Page::History | Page::Quarantine) {
                            offsets.0 > 0.0 && offsets.1 > 0.0
                        } else {
                            offsets.0 > 0.0 || offsets.1 > 0.0
                        },
                        format!("page must scroll: {offsets:?}"),
                    )?;
                    Ok(format!("{offsets:?}"))
                }),
                step(
                    names[1],
                    |app, cx| {
                        app.note = format!("{:?}", page_offsets(app));
                        if app.model.page == Page::Settings {
                            if let Some((_, (_, thumb))) = page_bar(app, Pane::Page) {
                                press_at(app, cx, thumb.cx(), thumb.cy(), Button::Left);
                                app.note.push_str(
                                    if app.bar_ptrs.get(Pane::Page).held().is_some() {
                                        "|held"
                                    } else {
                                        "|missed"
                                    },
                                );
                            }
                            app.press_key(cx, KeyName::Char('1'), CTRL);
                        } else {
                            app.press_key(cx, KeyName::Char('4'), CTRL);
                        }
                    },
                    |app| {
                        if app.model.page == Page::Programs {
                            want(
                                app.note.ends_with("|held"),
                                "Settings thumb was not held before navigation",
                            )?;
                            want(
                                app.bar_ptrs.get(Pane::Page).held().is_none(),
                                "Settings thumb stayed held",
                            )?;
                        } else {
                            want(
                                app.model.page == Page::Settings,
                                "the detour did not open Settings",
                            )?;
                        }
                        Ok("detour painted".into())
                    },
                ),
                step(names[2], back, |app| {
                    let actual = format!("{:?}", page_offsets(app));
                    let expected = app.note.split('|').next().unwrap_or_default();
                    want(
                        actual == expected,
                        format!("before {expected}, after {actual}"),
                    )?;
                    Ok(actual)
                }),
            ],
        );
    }
    insert_after(
        steps,
        "history-scroll-restored",
        [step(
            "history-scroll-return-to-item-actions",
            |app, cx| {
                let calls = app.model.history.page.show_items();
                app.model.history.take(calls);
                history_end(app, cx);
            },
            ok,
        )],
    );
    insert_after(
        steps,
        "programs-scroll-restored",
        [step(
            "programs-scroll-return-to-selection",
            |app, _| {
                app.view.list.jump_top();
                app.model.programs.inspect_row(3);
            },
            ok,
        )],
    );
    insert_after(
        steps,
        "storage-scroll-restored",
        [step(
            "storage-scroll-return-to-item-actions",
            |app, _| {
                let v = &mut app.view;
                v.page_scroll
                    .jump_to(v.page_content, v.page_content, v.page_area.h);
            },
            ok,
        )],
    );
}

pub(super) fn insert_after<const N: usize>(steps: &mut Vec<Step>, name: &str, new: [Step; N]) {
    let at = steps.iter().position(|step| step.name == name).expect(name);
    steps.splice(at + 1..at + 1, new);
}

pub(super) fn step(
    name: &'static str,
    act: fn(&mut PurgeApp, &mut Cx<'_, ()>),
    check: fn(&PurgeApp) -> Result<String, String>,
) -> Step {
    Step {
        name,
        act,
        check,
        settle: 700,
        early: false,
    }
}

pub(super) fn long_details(app: &mut PurgeApp, row: usize, segments: usize) {
    app.model.programs.inspect_row(row);
    if let Some(d) = app.model.programs.view.details.as_mut() {
        d.location = format!(r"C:\{}", r"Sample Folder\".repeat(segments));
        d.location_tooltip = Some(d.location.clone());
    }
}

pub(super) fn evidence(app: &mut PurgeApp, index: usize, lines: usize) {
    let l = &mut app.model.flow.leftovers;
    let candidate_id = l.items()[index].candidate_id;
    l.select(candidate_id);
    l.on_explain(
        &candidate_id,
        Ok(Explanation {
            candidate_id,
            evidence: (1..=lines)
                .map(|line| format!("Sample evidence line {line}"))
                .collect(),
            blockers: Vec::new(),
        }),
    );
}

// Grow the viewport and the body together. A clamp against the previous height loses part
// of the offset even though the new body still has room for it.
pub(super) fn grow_viewport(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, offset: f32) {
    let mut size = cx.window().inner_size();
    app.note = format!("{offset} {} {}", size.height, app.view.drawn_size.1);
    size.height += 72;
    let _ = cx.window().request_inner_size(size);
}

pub(super) fn restore_viewport(app: &PurgeApp, cx: &mut Cx<'_, ()>) {
    let mut size = cx.window().inner_size();
    size.height = app
        .note
        .split_whitespace()
        .nth(1)
        .unwrap_or_default()
        .parse()
        .unwrap_or(size.height);
    let _ = cx.window().request_inner_size(size);
}

fn refresh_kept(app: &PurgeApp, offset: f32) -> Result<String, String> {
    let values: Vec<f32> = app
        .note
        .split_whitespace()
        .filter_map(|s| s.parse().ok())
        .collect();
    let [before, _, height] = values.as_slice() else {
        return Err("missing resize fixture".into());
    };
    want(app.view.drawn_size.1 > *height, "the viewport did not grow")?;
    want(
        *before > 0.0 && (offset - before).abs() < 0.5,
        format!("same object moved from {before} to {offset}"),
    )?;
    Ok(format!("kept {offset} after refresh and resize"))
}

pub(super) fn heading_at_top(
    app: &PurgeApp,
    heading: &'static str,
    offset: f32,
) -> Result<String, String> {
    want(
        offset == 0.0,
        format!("different object inherited offset {offset}"),
    )?;
    let control = app
        .ctl(id(heading))
        .ok_or_else(|| format!("missing {heading}"))?;
    want(
        control.rect.h > 0.0,
        format!("{} is offscreen", control.label),
    )?;
    Ok(control.label.clone())
}

fn selected_candidate(app: &PurgeApp) -> String {
    app.model
        .flow
        .leftovers
        .selected()
        .map(ToString::to_string)
        .unwrap_or_default()
}

fn review_position(app: &PurgeApp) -> Result<String, String> {
    reviewing(app)?;
    let values: Vec<_> = app.note.split_whitespace().collect();
    let [before, candidate, row, top] = values.as_slice() else {
        return Err("missing review anchor".into());
    };
    let before: f32 = before.parse().map_err(|_| "invalid review offset")?;
    let after = app.view.left_scroll.target();
    want(
        before > 0.0 && after == before && selected_candidate(app) == *candidate,
        format!(
            "review was at {before} on {candidate}; now at {after} on {}",
            selected_candidate(app)
        ),
    )?;
    let (after_row, after_top) = review_anchor(app).ok_or("no visible review row")?;
    let row: u32 = row.parse().map_err(|_| "invalid review row")?;
    let top: f32 = top.parse().map_err(|_| "invalid review row position")?;
    want(
        after_row == row && (after_top - top).abs() < 0.5,
        format!("review row anchor moved from {row} at {top} to {after_row} at {after_top}"),
    )?;
    Ok(format!("{candidate} at {after}"))
}

fn review_anchor(app: &PurgeApp) -> Option<(u32, f32)> {
    let row = app
        .ctls
        .iter()
        .find(|c| c.id.0 == "Item" && c.rect.h > 0.0)?;
    Some((row.id.1, row.layout_rect.y - app.view.left_area.y))
}

fn position_page(app: &mut PurgeApp, _: &mut Cx<'_, ()>) {
    let v = &mut app.view;
    if app.model.page == Page::Programs {
        v.list
            .scroll
            .jump_to(112.0, v.list.content(), v.list.area.h);
    } else {
        v.left_scroll.jump_to(72.0, v.left_content, v.left_area.h);
        v.page_scroll.jump_to(24.0, v.page_content, v.page_area.h);
    }
}

fn page_offsets(app: &PurgeApp) -> (f32, f32) {
    let v = &app.view;
    if app.model.page == Page::Programs {
        return (v.list.offset, 0.0);
    }
    (
        if v.left_area.h > 0.0 {
            v.left_scroll.target()
        } else {
            0.0
        },
        if v.page_area.h > 0.0 {
            v.page_scroll.target()
        } else {
            0.0
        },
    )
}
