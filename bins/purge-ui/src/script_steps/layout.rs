//! Regressions for oversized Details values and variable-height cards.

use mdshared_ui::gfx::Wrap;
use purge_ui_model::assist::{Preset, text};

use super::*;

const VALUES: [&str; 4] = ["DLocationText", "DProductCode", "DKey", "DUninstall"];

fn value(control: &str) -> String {
    match control {
        "DLocationText" => format!(r"C:\Vendor\{}.exe", "OversizedFilename".repeat(10)),
        "DProductCode" => format!("{{{}}}", "01234567-89AB-CDEF-0123-456789ABCDEF".repeat(4)),
        "DKey" => format!(
            r"HKLM\Software\Vendor\{}",
            "OversizedRegistryComponent".repeat(7)
        ),
        "DUninstall" => format!(
            r#""C:\Vendor\uninstall.exe" /data="{}""#,
            "OversizedArgument".repeat(10)
        ),
        _ => unreachable!(),
    }
}

fn reveal_details(app: &mut PurgeApp, control: &'static str) {
    app.note = format!("layout-details:{control}");
    let Some(rect) = app.ctl(id(control)).map(|c| c.layout_rect) else {
        return;
    };
    let v = &mut app.view;
    let top = v.details_scroll.target() + rect.y - v.details_area.y - 8.0;
    v.details_scroll
        .jump_to(top, v.details_content, v.details_area.h);
}

pub(crate) fn details_frame(app: &PurgeApp, p: &mut Painter) -> Option<Result<String, String>> {
    let name = app.note.strip_prefix("layout-details:")?;
    let control = VALUES.into_iter().find(|&v| name == v)?;
    Some(check_details(app, p, control))
}

fn check_details(app: &PurgeApp, p: &mut Painter, control: &'static str) -> Result<String, String> {
    let c = app.ctl(id(control)).ok_or(format!("no {control}"))?;
    let expected = value(control);
    want(
        c.label == expected,
        format!("{control} lost its full value"),
    )?;
    let pad = if control == "DLocationText" { 0.0 } else { 8.0 };
    let w = c.layout_rect.w - if pad == 0.0 { 0.0 } else { 20.0 };
    let lines = p.paragraph_lines_wrapped(Face::Mono, 12.0, w, &expected, [0; 3], Wrap::Anywhere);
    let h = p.paragraph_height_wrapped(Face::Mono, 12.0, w, &expected, Wrap::Anywhere);
    want(
        lines.len() > 2
            && lines
                .iter()
                .map(|line| &expected[line.range.clone()])
                .collect::<String>()
                == expected,
        format!("{control} fixture did not wrap across at least three full lines"),
    )?;
    want(
        (c.layout_rect.h - (h + 2.0 * pad)).abs() < 0.5,
        format!(
            "{control} reserves {:.1} DIP for {:.1} DIP of wrapped text and padding",
            c.layout_rect.h,
            h + 2.0 * pad
        ),
    )?;
    let view = app.view.details_area;
    let x = c.layout_rect.x + if pad == 0.0 { 0.0 } else { 10.0 };
    let device = |dip: f32| (dip * p.scale).round() as usize;
    let pixel = |x: usize, y: usize| {
        let at = (y * p.bmp.width as usize + x) * 4;
        p.bmp.pixels.get(at..at + 3)
    };
    for (i, line) in lines.iter().enumerate() {
        let y = c.layout_rect.y + pad + line.y;
        want(
            y >= view.y - 0.5 && y + line.height <= view.bottom() + 0.5,
            format!("{control} line {} is clipped at {y:.1} in {view:?}", i + 1),
        )?;
        // Look for ink at the tail of each line, including the last line of the value.
        let end = expected[line.range.clone()].trim_end().chars().count();
        let tail = device(x + line.stops[end.saturating_sub(2)]);
        let right = device(x + line.stops[end].min(w));
        let top = device(y + line.height * 0.25);
        let bottom = device(y + line.height * 0.8);
        want(
            (top..bottom).any(|row| {
                let background = pixel(device(x - 3.0), row);
                (tail..right).any(|col| pixel(col, row) != background)
            }),
            format!("{control} line {} has no ink at its end", i + 1),
        )?;
    }
    Ok(format!(
        "{} lines of {control} fit and are reachable",
        lines.len()
    ))
}

pub(super) fn steps() -> Vec<Step> {
    vec![
        Step {
            name: "layout-details-oversized-values",
            act: |app, cx| {
                plain_programs(app, cx);
                app.model.programs.inspect_row(0);
                if let Some(d) = &mut app.model.programs.view.details {
                    d.location = value(VALUES[0]);
                    d.location_tooltip = Some(d.location.clone());
                    d.product_code = Some(value(VALUES[1]));
                    d.key_path = value(VALUES[2]);
                    d.uninstall_command = value(VALUES[3]);
                }
                app.view.commands_open = true;
            },
            check: |app| {
                for control in VALUES {
                    has(app, control)?;
                }
                Ok("oversized Details fixture drawn".into())
            },
            settle: 700,
            early: false,
        },
        details_step("layout-details-filename", |app, _| {
            reveal_details(app, VALUES[0])
        }),
        details_step("layout-details-guid", |app, _| {
            reveal_details(app, VALUES[1])
        }),
        details_step("layout-details-registry", |app, _| {
            reveal_details(app, VALUES[2])
        }),
        details_step("layout-details-quoted-argument", |app, _| {
            reveal_details(app, VALUES[3])
        }),
        Step {
            name: "layout-assistant-legacy-editor",
            act: |app, _| {
                app.note.clear();
                app.go(Page::Settings);
                let a = &mut app.model.assist;
                a.sample = false;
                let service = a.settings.add_preset(Preset::OpenAi);
                a.settings.on_key_stored(service);
                app.edit_saved_service(service, false);
            },
            check: |app| {
                want(
                    label_of_id(app, id("AssistLegacyKey")) == text::KEY_LEGACY_GUIDANCE,
                    "the legacy-key guidance was not drawn",
                )
                .map(|()| "legacy saved key with matching destination".into())
            },
            settle: 700,
            early: false,
        },
        Step {
            name: "layout-assistant-following-section",
            act: |app, _| {
                let Some(save) = app.ctl(id("AssistUse")) else {
                    return;
                };
                let Some(target) = save.scroll_targets[0] else {
                    return;
                };
                let y =
                    target.offset + save.layout_rect.bottom() - target.view.y - target.view.h / 2.0;
                // Keep keyboard reveal from pulling the view back to the editor's Name field.
                app.focus.focus(crate::screens::section_id(
                    crate::screens::ASSISTANT_SECTION,
                ));
                app.view
                    .page_scroll
                    .jump_to(y, target.content, target.view.h);
            },
            check: |app| {
                let save = app.ctl(id("AssistUse")).ok_or("no Save button")?;
                let cancel = app
                    .ctl(id("AssistEditorCancel"))
                    .ok_or("no Cancel button")?;
                let next = app
                    .ctls
                    .iter()
                    .find(|c| c.id.0 == "SettingsPartCaption" && c.label == "Request history")
                    .ok_or("no following Request history caption")?;
                let bottom = save.layout_rect.bottom().max(cancel.layout_rect.bottom());
                want(
                    save.rect.h >= BUTTON_H - 0.5 && cancel.rect.h >= BUTTON_H - 0.5,
                    "the last editor controls are not fully visible",
                )?;
                want(
                    next.layout_rect.y >= bottom,
                    format!(
                        "Request history starts at {:.1}, inside the editor ending at {bottom:.1}",
                        next.layout_rect.y
                    ),
                )?;
                Ok(format!(
                    "Request history starts {:.1} DIP below the editor",
                    next.layout_rect.y - bottom
                ))
            },
            settle: 400,
            early: false,
        },
    ]
}

fn details_step(name: &'static str, act: fn(&mut PurgeApp, &mut Cx<'_, ()>)) -> Step {
    Step {
        name,
        act,
        check: |app| {
            app.details_wrap_check
                .clone()
                .ok_or("Details frame not checked")?
        },
        settle: 350,
        early: false,
    }
}

pub(super) fn receipt_step() -> Step {
    Step {
        name: "layout-receipt-wrapped-actions",
        act: |app, _| {
            use purge_rpc::methods::{ExecResult, PlanCreated};

            // Supply an in-memory broker response with both a partial delete and a held item.
            let l = &mut app.model.flow.leftovers;
            l.load_sample("Layout fixture", 0);
            if let Some(item) = l.items().iter().find(|i| i.selectable() && !i.checked) {
                l.click_row(item.candidate_id);
            }
            l.set_delete_after(true);
            l.click_move();
            let plan: PlanCreated = serde_json::from_str(include_str!(
                "../../../../crates/purge-rpc/fixtures/pipe.plan.create.result.json"
            ))
            .unwrap();
            l.on_plan_created(Ok(plan));
            let mut result: ExecResult = serde_json::from_str(include_str!(
                "../../../../crates/purge-rpc/fixtures/pipe.plan.execute.result.json"
            ))
            .unwrap();
            let held = result.held[0].clone();
            for n in 1..=28 {
                let mut extra = held.clone();
                extra.op.0 += n;
                extra.display_name = format!(r"C:\Program Files\Git\held-file-{n}.exe");
                result.held.push(extra);
            }
            result.counts.held_retry = result.held.len() as u32;
            l.on_executed(Ok(result));
        },
        check: |app| {
            let view = app.view.page_area;
            want(
                label_of_id(app, id("UndoAllButton")) == ltext::UNDO_KEPT,
                "the longest undo label is absent",
            )?;
            let mut rows = Vec::new();
            for name in [
                "OpenHistory",
                "UndoAllButton",
                "RetryHeldButton",
                "DoneButton",
            ] {
                let c = app.ctl(id(name)).ok_or(format!("no {name}"))?;
                let r = c.layout_rect;
                want(
                    r.y >= view.bottom()
                        && r.x >= view.x
                        && r.right() <= view.right()
                        && r.bottom() < app.view.drawn_size.1,
                    format!("{name} at {r:?} overlaps the receipt body {view:?} or an edge"),
                )?;
                want(
                    rows.iter().all(|&other| {
                        crate::ui::within(r, other).h == 0.0 || crate::ui::within(r, other).w == 0.0
                    }),
                    format!("{name} overlaps another action"),
                )?;
                rows.push(r);
            }
            want(
                rows[2].y > rows[0].y,
                "the longest labels should exercise two action rows",
            )?;
            Ok(format!(
                "two action rows clear of the body by {:.1} DIP",
                rows[0].y - view.bottom()
            ))
        },
        settle: 400,
        early: false,
    }
}

pub(super) fn receipt_end_step() -> Step {
    Step {
        name: "layout-receipt-scrolls-clear-of-actions",
        act: |app, _| {
            let v = &mut app.view;
            v.page_scroll
                .jump_to(v.page_content, v.page_content, v.page_area.h);
        },
        check: |app| {
            let v = &app.view;
            want(
                v.page_scroll.target() > 0.0,
                "the receipt fixture did not scroll",
            )?;
            let last = app
                .ctl(id("RestorePointText"))
                .ok_or("no restore point line")?
                .layout_rect;
            let first = app
                .ctl(id("OpenHistory"))
                .ok_or("no View in History action")?
                .layout_rect;
            want(
                last.y >= v.page_area.y
                    && last.bottom() <= v.page_area.bottom()
                    && last.bottom() <= first.y,
                format!(
                    "last receipt line at {last:?} is clipped or covered by the action row at {:.1}",
                    first.y
                ),
            )?;
            Ok("the last receipt line scrolls fully into view above both action rows".into())
        },
        settle: 400,
        early: false,
    }
}
