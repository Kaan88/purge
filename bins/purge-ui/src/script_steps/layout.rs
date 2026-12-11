//! Regressions for oversized Details values and variable-height cards.

use mdshared_ui::gfx::Wrap;
use purge_ui_model::assist::{AssistMode, Preset};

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

fn read_details(app: &mut PurgeApp, cx: &mut Cx<'_, ()>, control: &'static str, key: KeyName) {
    app.note = format!("layout-details:{control}");
    app.focus.focus(id("DLocationText"));
    app.press_key(cx, key, NONE);
}

pub(crate) fn details_frame(app: &PurgeApp, p: &mut Painter) -> Option<Result<String, String>> {
    if app.note == "layout-keep-name" {
        return Some(check_keep_name(app, p));
    }
    if app.note == "layout-receipt-held-wrap" {
        return Some(check_held_path(app, p));
    }
    let name = app.note.strip_prefix("layout-details:")?;
    let control = VALUES.into_iter().find(|&v| name == v)?;
    Some(check_details(app, p, control))
}

/// Draw the same Assistant card in a controlled viewport so the key-state text also wraps at
/// window sizes whose ordinary Settings column is wide enough to fit it in one line.
pub(crate) fn assistant_frame(
    note: &str,
    cx: &mut Cx<'_, ()>,
    p: &mut Painter,
    pal: mdshared_ui::theme::Palette,
    look: crate::ui::Look,
) -> Option<Result<String, String>> {
    let case = note.strip_prefix("layout-assistant:")?;
    let mut bmp = p.bmp.clone();
    let mut probe = Painter::new(&mut bmp, p.gfx, p.scale);
    let mut focus = mdshared_ui::focus::Focus::new();
    let mut ui = crate::ui::Ui {
        p: &mut probe,
        cx,
        pal,
        look,
        hc: false,
        link_ink: None,
        focus: &mut focus,
        ctls: Vec::new(),
        descs: Vec::new(),
        hover: None,
        pressed: None,
        modal: false,
        size: (1080.0, 700.0),
        bars: Vec::new(),
        bar_active: Default::default(),
        page: Page::Settings,
        hit_clip: None,
        measuring_body: false,
    };
    Some(if case == "services" {
        check_assistant_services(&mut ui)
    } else {
        check_assistant_editor(&mut ui, case)
    })
}

fn assistant_fixture() -> crate::model::Model {
    crate::model::Model::new(
        Default::default(),
        crate::model::Programs::new(crate::clock::programs(), |_| false),
        false,
    )
}

fn draw_assistant_card(
    ui: &mut crate::ui::Ui,
    model: &crate::model::Model,
    view: &mut crate::view::View,
    width: f32,
) -> Rect {
    use crate::screens::assist;
    ui.ctls.clear();
    ui.focus.begin_frame();
    let height = assist::settings_height(ui, model, view, width);
    let card = Rect::new(0.0, 0.0, width, height);
    view.page_content = height;
    assist::settings(ui, model, view, card, Rect::new(0.0, 0.0, width, 4000.0));
    ui.focus.end_frame();
    card
}

fn check_assistant_services(ui: &mut crate::ui::Ui) -> Result<String, String> {
    for (mode, counts) in [
        (AssistMode::Off, &[0, 1, 3][..]),
        (AssistMode::OutsideClient, &[0, 1, 3][..]),
        (AssistMode::Local, &[1, 3][..]),
    ] {
        for &count in counts {
            let mut m = assistant_fixture();
            for n in 1..=count {
                let e = m.assist.settings.add_preset(Preset::Ollama);
                m.assist
                    .settings
                    .set_name(e, &format!("{} {n}", "Long saved service name ".repeat(5)));
                m.assist.settings.set_model(e, "fixture-model");
            }
            m.assist.settings.set_mode(mode);
            m.assist.settings.on_consent(true);
            want(
                m.assist.settings.mode() == mode,
                format!("fixture did not enter {mode:?}"),
            )?;
            let card = draw_assistant_card(ui, &m, &mut crate::view::View::new(), 366.0);
            let end = |id| {
                ui.ctls
                    .iter()
                    .find(|c| c.id == id)
                    .map(|c| c.layout_rect.bottom())
            };
            let bottom = if mode != AssistMode::Off {
                end(id("AssistServiceBox")).ok_or("no Add service action")?
            } else if let Some(last) = m.assist.settings.endpoints().last() {
                let line =
                    end(Id("AssistServiceLine", last.id.0)).ok_or("no last saved service")?;
                (line + 8.0).max(end(Id("AssistServiceMenu", last.id.0)).ok_or("no service menu")?)
            } else {
                end(id("AssistSavedTitle")).ok_or("no saved services heading")? + 6.0
            };
            assistant_inset(
                card,
                bottom,
                &format!("{mode:?} with {count} saved services"),
            )?;
        }
    }
    Ok("Off and Outside with 0/1/3 services, active with 1/3, exact card insets".into())
}

fn assistant_inset(card: Rect, bottom: f32, case: &str) -> Result<(), String> {
    let inset = card.bottom() - bottom;
    want(
        (inset - crate::screens::assist::CARD_INSET).abs() < 0.5,
        format!("{case} leaves {inset:.1} DIP of card inset"),
    )
}

fn check_assistant_editor(ui: &mut crate::ui::Ui, case: &str) -> Result<String, String> {
    use crate::link::assist::ServiceEditor;
    use crate::screens::assist::{ADDRESS, NAME};

    let mut m = assistant_fixture();
    let keyless = case == "keyless";
    let legacy = case == "legacy";
    let settings = &mut m.assist.settings;
    let service = settings.add_preset(if keyless {
        Preset::Ollama
    } else {
        Preset::OpenAi
    });
    if !keyless {
        settings.on_key_stored(service);
        if !legacy {
            settings.set_credential_id(service, "profile-0000000000000001/test-slot".into());
        }
    }
    let endpoint = settings
        .endpoint(service)
        .ok_or("no editor fixture")?
        .clone();
    let mut view = crate::view::View::new();
    view.assist.edit(NAME).field.set_text(&endpoint.name);
    view.assist.edit(ADDRESS).field.set_text(&endpoint.address);
    let mut editor = ServiceEditor::new(endpoint, Some(settings.service_identity()));
    if keyless {
        editor.key_cleared();
        want(
            editor.key_notice().is_some(),
            "no drafted key notice to suppress",
        )?;
    }
    m.assist.editor = Some(editor);
    let card = draw_assistant_card(
        ui,
        &m,
        &mut view,
        if case == "wrapped" { 340.0 } else { 690.0 },
    );
    let rect = |name| {
        ui.ctls
            .iter()
            .find(|c| c.id == id(name))
            .map(|c| c.layout_rect)
    };
    if case == "wrapped" {
        want(
            rect("AssistKeyState").is_some_and(|r| r.h > 30.0) && rect("AssistLegacyKey").is_none(),
            "managed key state should wrap on its own",
        )?;
    } else if legacy {
        want(
            rect("AssistLegacyKey").is_some(),
            "legacy guidance was not drawn",
        )?;
    } else {
        want(
            rect("AssistDraftKeyNotice").is_none(),
            "keyless editor drew a key notice",
        )?;
    }
    let save = rect("AssistUse").ok_or("no Save button")?;
    assistant_inset(card, save.bottom(), case)?;
    Ok(format!("{case} Save fits inside the card with its inset"))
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
    let mut visible = 0;
    for (i, line) in lines.iter().enumerate() {
        let y = c.layout_rect.y + pad + line.y;
        if y < view.y - 0.5 || y + line.height > view.bottom() + 0.5 {
            continue;
        }
        visible += 1;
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
    if control == "DKey" {
        want(
            visible == lines.len(),
            "End did not reveal every registry line",
        )?;
    }
    want(
        visible > 0,
        format!("no {control} lines reached by keyboard"),
    )?;
    Ok(format!(
        "{} lines of {control} measured, {visible} painted in the viewport",
        lines.len(),
    ))
}

pub(super) fn steps() -> Vec<Step> {
    vec![
        Step {
            name: "layout-details-blank-location",
            act: |app, cx| {
                plain_programs(app, cx);
                app.model.programs.inspect_row(0);
                if let Some(d) = &mut app.model.programs.view.details {
                    d.location = "   ".into();
                    d.location_tooltip = Some(d.location.clone());
                }
            },
            check: |app| {
                want(
                    app.ctl(id("DLocationText")).is_none()
                        && label_of_id(app, id("DLocation")) == "Not recorded",
                    "blank Location still has a link or lacks its fallback",
                )?;
                Ok("blank location shown as Not recorded".into())
            },
            settle: 700,
            early: false,
        },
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
        details_step("layout-details-filename", |app, cx| {
            read_details(app, cx, VALUES[0], KeyName::Home)
        }),
        details_step("layout-details-quoted-argument", |app, cx| {
            read_details(app, cx, VALUES[3], KeyName::PageDown)
        }),
        details_step("layout-details-guid", |app, cx| {
            read_details(app, cx, VALUES[1], KeyName::End)
        }),
        details_step("layout-details-registry", |app, cx| {
            read_details(app, cx, VALUES[2], KeyName::End)
        }),
        Step {
            name: "layout-details-tall-location",
            act: |app, cx| {
                app.note.clear();
                app.press_key(cx, KeyName::Home, NONE);
                app.focus.focus(id("DLocationText"));
                // Shift+Tab parks on the real previous control so the next Tab enters Location.
                app.press_key(cx, KeyName::Tab, SHIFT);
                if let Some(d) = &mut app.model.programs.view.details {
                    d.location = format!(r"C:\{}", "LongFolder".repeat(300));
                }
            },
            check: |app| {
                let r = app
                    .ctl(id("DLocationText"))
                    .ok_or("Location not drawn")?
                    .layout_rect;
                want(
                    r.h >= 2.0 * app.view.details_area.h,
                    "Location did not span two viewports",
                )?;
                Ok("Location spans two viewports".into())
            },
            settle: 450,
            early: false,
        },
        Step {
            name: "layout-details-tab-reveals-one-edge",
            act: |app, cx| app.press_key(cx, KeyName::Tab, NONE),
            check: |app| {
                let r = app
                    .ctl(id("DLocationText"))
                    .ok_or("Location not drawn")?
                    .layout_rect;
                let view = app.view.details_area;
                want(
                    app.focus.is_focused(id("DLocationText")) && (r.y - view.y - 3.0).abs() <= 1.0,
                    format!("Tab did not settle at Location's leading edge: {r:?} in {view:?}"),
                )?;
                Ok("Tab settled at the leading edge".into())
            },
            settle: 600,
            early: false,
        },
        Step {
            name: "layout-details-page-keys-stay-in-tall-location",
            act: |app, cx| {
                let page = app.view.details_area.h - 24.0;
                let edge = app.view.details_scroll.target();
                app.press_key(cx, KeyName::PageDown, NONE);
                app.press_key(cx, KeyName::PageDown, NONE);
                app.press_key(cx, KeyName::PageUp, NONE);
                app.note = (edge + page).to_string();
            },
            check: |app| {
                let expected: f32 = app.note.parse().map_err(|_| "no expected offset")?;
                let r = app
                    .ctl(id("DLocationText"))
                    .ok_or("Location not drawn")?
                    .layout_rect;
                let view = app.view.details_area;
                let off = app.view.details_scroll.target();
                want(
                    (off - expected).abs() <= 1.0 && r.y < view.y && r.bottom() > view.bottom(),
                    format!(
                        "page keys left offset {off:.1}; expected {expected:.1} within Location"
                    ),
                )?;
                Ok(format!("offset settled at {off:.1} inside Location"))
            },
            settle: 700,
            early: false,
        },
        assistant_step("layout-assistant-saved-services", |app, _| {
            app.note = "layout-assistant:services".into()
        }),
        assistant_step("layout-assistant-legacy-guidance", |app, _| {
            app.note = "layout-assistant:legacy".into()
        }),
        assistant_step("layout-assistant-wrapped-key-state", |app, _| {
            app.note = "layout-assistant:wrapped".into()
        }),
        assistant_step("layout-assistant-keyless-notice", |app, _| {
            app.note = "layout-assistant:keyless".into()
        }),
        intake_folder_step(),
        intake_folder_width_step(),
        keep_item_step(),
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

fn assistant_step(name: &'static str, act: fn(&mut PurgeApp, &mut Cx<'_, ()>)) -> Step {
    Step {
        name,
        act,
        check: |app| {
            app.assistant_layout_check
                .clone()
                .ok_or("Assistant frame not checked")?
        },
        settle: 350,
        early: false,
    }
}

fn intake_folder_step() -> Step {
    Step {
        name: "layout-intake-folder-width",
        act: |app, cx| {
            plain_programs(app, cx);
            drop_files(app, cx, &[crate::app::SAMPLE_LINK]);
        },
        check: |app| has(app, "SheetChange").map(|()| "intake sheet opened".into()),
        settle: 550,
        early: false,
    }
}

fn keep_item_step() -> Step {
    Step {
        name: "layout-keep-item-wraps-anywhere",
        act: |app, cx| {
            app.press_key(cx, KeyName::Escape, NONE);
            app.go(Page::Pipeline);
            app.note = "layout-keep-name".into();
            let candidate =
                serde_json::from_str(r#""c-5a5a000000000002""#).expect("fixture candidate");
            app.view.ask = Some(crate::view::Ask::KeepItem(
                candidate,
                "LongItemName".repeat(23),
            ));
        },
        check: |app| {
            app.details_wrap_check
                .clone()
                .ok_or("Keep item frame not checked")?
        },
        settle: 500,
        early: false,
    }
}

fn check_keep_name(app: &PurgeApp, p: &mut Painter) -> Result<String, String> {
    let c = app.ctl(id("DialogText")).ok_or("no Keep item body")?;
    let r = c.layout_rect;
    let h = p.paragraph_height_wrapped(Face::Ui, 14.0, r.w, &c.label, Wrap::Anywhere);
    want(
        h > 70.0 && (r.h - h).abs() < 0.5,
        format!(
            "Keep item body reserves {:.1} DIP for {h:.1} DIP of wrapped text",
            r.h
        ),
    )?;
    Ok("the full item name wraps above the confirmation actions".into())
}

fn intake_folder_width_step() -> Step {
    Step {
        name: "layout-intake-folder-reserves-drawn-height",
        act: |app, cx| {
            // A Match value that fits the drawn width on one line but would wrap a few DIP
            // narrower: a row measured at any other width than it is drawn leaves a gap.
            let room = app.ctl(Id("SheetFact", 2)).map(|c| c.layout_rect.w);
            let matched = room.and_then(|room| edge_of_wrap(cx, Face::Ui, 12.5, room));
            app.note = if matched.is_some() {
                String::new()
            } else {
                "no Match value fits the drawn width only".into()
            };
            if let Some(crate::view::ProgramsModal::Drop(plan)) = &mut app.view.pmodal {
                plan.folder = Some(format!(r"C:\{}last", "folder ".repeat(7)));
                if let Some(matched) = matched {
                    plan.match_fact = matched;
                }
            }
        },
        check: |app| {
            want(app.note.is_empty(), &app.note)?;
            let rows = (0..4)
                .map(|k| {
                    app.ctl(Id("SheetFact", k))
                        .map(|c| c.layout_rect)
                        .ok_or(format!("no fact row {k}"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            for (k, pair) in rows.windows(2).enumerate() {
                let gap = pair[1].y - pair[0].bottom();
                want(
                    (gap - 5.0).abs() < 0.5,
                    format!(
                        "fact row {k} draws {:.1} DIP but leaves {gap:.1} DIP before the next row",
                        pair[0].h
                    ),
                )?;
            }
            let folder = rows[3];
            let notice = app
                .ctl(id("SheetNotice"))
                .ok_or("no notice after Folder")?
                .layout_rect;
            let gap = notice.y - folder.bottom();
            want(
                folder.h > 30.0 && (gap - 17.0).abs() < 0.5,
                format!(
                    "wrapped Folder consumes {:.1} DIP, with {gap:.1} DIP before the notice",
                    folder.h
                ),
            )?;
            Ok("every fact row and the next one agree on the drawn height".into())
        },
        settle: 500,
        early: false,
    }
}

/// Text that is one line at `width` but wraps 4 DIP narrower, or `None` if none was found.
fn edge_of_wrap(cx: &mut Cx<'_, ()>, face: Face, size: f32, width: f32) -> Option<String> {
    let scale = cx.scale();
    let gfx = cx.gfx()?;
    let mut bmp = mdshared_text::Bitmap::new(1, 1);
    let mut p = mdshared_ui::gfx::Painter::new(&mut bmp, gfx, scale);
    let mut text = String::from("Matched");
    for k in 0..400 {
        text.push(if k % 6 == 5 { ' ' } else { 'i' });
        let one = p.paragraph_height(face, size, width, &text);
        if p.measure(face, size, &text) > width {
            return None;
        }
        if !text.ends_with(' ') && p.paragraph_height(face, size, width - 4.0, &text) > one {
            return Some(text);
        }
    }
    None
}

pub(super) fn receipt_step() -> Step {
    Step {
        name: "layout-receipt-wrapped-actions",
        act: |app, _| {
            app.note = "layout-receipt-held-wrap".into();
            seed_receipt(app, true);
        },
        check: |app| {
            let view = app.view.page_area;
            app.details_wrap_check
                .clone()
                .ok_or("held path not measured")??;
            want(
                label_of_id(app, id("UndoAllButton")) == ltext::REVIEW_REMAINING,
                "the History review label is absent",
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

fn check_held_path(app: &PurgeApp, p: &mut Painter) -> Result<String, String> {
    let held = app.ctl(Id("HeldText", 1)).ok_or("no long held line")?;
    let r = held.layout_rect;
    let h = p.paragraph_height_wrapped(Face::Ui, 13.0, r.w, &held.label, Wrap::Anywhere);
    want(
        h > 60.0 && (r.h - h).abs() < 0.5,
        format!(
            "held path reserves {:.1} DIP for {h:.1} DIP of wrapped text",
            r.h
        ),
    )?;
    Ok("held path wraps within the receipt".into())
}

fn seed_receipt(app: &mut PurgeApp, partial: bool) {
    use purge_rpc::methods::{ExecResult, PlanCreated};

    let l = &mut app.model.flow.leftovers;
    l.load_sample("Layout fixture", 0);
    if let Some(item) = l.items().iter().find(|i| i.selectable() && !i.checked) {
        l.click_row(item.candidate_id);
    }
    l.set_delete_after(partial);
    l.click_move();
    let plan: PlanCreated = serde_json::from_str(include_str!(
        "../../../../crates/purge-rpc/fixtures/pipe.plan.create.result.json"
    ))
    .expect("fixture plan");
    l.on_plan_created(Ok(plan));
    let mut result: ExecResult = serde_json::from_str(include_str!(
        "../../../../crates/purge-rpc/fixtures/pipe.plan.execute.result.json"
    ))
    .expect("fixture result");
    if partial {
        result.held[0].display_name = format!(r"C:\{}", "LongHeldFilename".repeat(22));
        let held = result.held[0].clone();
        for n in 1..=28 {
            let mut extra = held.clone();
            extra.op.0 += n;
            extra.display_name = format!(r"C:\Program Files\Git\held-file-{n}.exe");
            result.held.push(extra);
        }
        result.counts.held_retry = result.held.len() as u32;
    } else {
        result.delete_after = None;
    }
    l.on_executed(Ok(result));
    app.view.page_scroll = Default::default();
}

pub(super) fn receipt_paging_step() -> Step {
    Step {
        name: "layout-receipt-pages-from-keyboard",
        act: |app, cx| {
            app.note.clear();
            app.focus.focus(id("ReceiptBody"));
            app.press_key(cx, KeyName::End, NONE);
            app.press_key(cx, KeyName::Home, NONE);
            app.press_key(cx, KeyName::PageDown, NONE);
        },
        check: |app| {
            let v = &app.view;
            let expected = (v.page_area.h - 24.0).min(v.page_content - v.page_area.h);
            want(
                expected > 0.0 && (v.page_scroll.target() - expected).abs() <= 1.0,
                format!(
                    "Page Down offset is {:.1}, expected {expected:.1}",
                    v.page_scroll.target()
                ),
            )?;
            Ok("End, Home and Page Down advance the receipt body".into())
        },
        settle: 400,
        early: false,
    }
}

pub(super) fn receipt_end_step() -> Step {
    Step {
        name: "layout-receipt-scrolls-clear-of-actions",
        act: |app, cx| {
            app.focus.focus(id("ReceiptBody"));
            app.press_key(cx, KeyName::PageDown, NONE);
            app.press_key(cx, KeyName::End, NONE);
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

pub(super) fn undo_step(name: &'static str) -> Step {
    Step {
        name,
        act: |app, _| {
            use purge_rpc::methods::UndoResult;
            seed_receipt(app, false);
            let l = &mut app.model.flow.leftovers;
            l.set_broker_live(true);
            l.click_undo_all();
            let mut result: UndoResult = serde_json::from_str(include_str!(
                "../../../../crates/purge-rpc/fixtures/pipe.undo.run.result.json"
            ))
            .expect("fixture undo result");
            let conflict = result.conflicts[0].clone();
            for n in 1..30 {
                let mut extra = conflict.clone();
                extra.op.0 += n;
                extra.display_name = format!(r"C:\Program Files\Git\conflict-{n}");
                result.conflicts.push(extra);
            }
            result.alerts[0].original_path = format!(r"C:\{}", "ReconciledFilename".repeat(15));
            l.on_undone(Ok(result));
            l.set_broker_live(false);
        },
        check: |app| {
            has(app, "ReceiptBody")?;
            want(
                app.model.flow.leftovers.undo_conflict_lines().len() == 31,
                "missing undo conflicts or alert",
            )?;
            for button in ["OpenHistory", "DoneButton"] {
                let c = app.ctl(id(button)).ok_or(format!("no {button}"))?;
                let r = c.layout_rect;
                want(
                    r.y >= app.view.page_area.bottom() && r.bottom() < app.view.drawn_size.1,
                    format!("{button} is outside its pinned action row: {r:?}"),
                )?;
                want(
                    app.hit(r.cx(), r.cy()).is_some_and(|hit| hit.id == c.id),
                    format!("{button} does not take a click at its centre"),
                )?;
            }
            Ok("30 conflicts and one reconcile alert above two pinned actions".into())
        },
        settle: 600,
        early: false,
    }
}

pub(super) fn undo_end_step(name: &'static str, queued: bool) -> Step {
    Step {
        name,
        act: |app, cx| {
            app.focus.focus(id("ReceiptBody"));
            app.press_key(cx, KeyName::End, NONE);
        },
        check: if queued {
            |app| {
                has(app, "NextButton")?;
                check_undo_end(app)
            }
        } else {
            |app| {
                want(
                    app.ctl(id("NextButton")).is_none(),
                    "final undo has a queued action",
                )?;
                check_undo_end(app)
            }
        },
        settle: 400,
        early: false,
    }
}

fn check_undo_end(app: &PurgeApp) -> Result<String, String> {
    let view = app.view.page_area;
    let alert = app
        .ctl(Id("ConflictText", 31))
        .ok_or("no reconcile alert")?;
    let r = alert.layout_rect;
    want(
        r.h > 40.0 && r.y >= view.y && r.bottom() <= view.bottom(),
        format!("End left the reconcile alert at {r:?} in {view:?}"),
    )?;
    Ok("End reveals the complete wrapped reconcile alert".into())
}

pub(super) fn undo_history_steps() -> [Step; 2] {
    [
        Step {
            name: "layout-undo-open-history",
            act: |app, cx| {
                app.click(cx, id("OpenHistory"));
            },
            check: |app| {
                want(
                    app.model.page == Page::History,
                    "click did not open History",
                )
                .map(|()| "the pinned action opens History".into())
            },
            settle: 650,
            early: false,
        },
        page_step("layout-back-to-undo-receipt", |app, _| {
            app.go(Page::Pipeline)
        }),
    ]
}
