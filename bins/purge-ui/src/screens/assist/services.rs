//! Assistant services, the service editor, and the shared provider/model picker.

use mdshared_ui::gfx::{Face, Rect, Wrap};
use mdshared_ui::glyph;
use purge_ui_model::assist::{AssistMode, Endpoint, Preset, ProviderKind, text};

use super::{ADDRESS, AssistView, KEY, MODEL, NAME, PICKER, ROW, bar, field, wrapped};
use crate::bars::Pane;
use crate::link::assist::{AssistantUi, Catalogue, Dialog, ServiceEditor, test_ready};
use crate::model::Model;
use crate::ui::{BUTTON_H, Id, Style, Tone, Ui, id, within};
use crate::view::View;

#[derive(Clone, Copy)]
pub enum ProviderChoice {
    Preset(Preset),
    Anthropic,
    Compatible,
    Cli(ProviderKind),
    Outside,
}

use ProviderChoice::*;

pub const PROVIDERS: [(&str, &str, ProviderChoice); 15] = [
    (
        "On this PC",
        "Ollama",
        Preset(purge_ui_model::assist::Preset::Ollama),
    ),
    (
        "On this PC",
        "LM Studio",
        Preset(purge_ui_model::assist::Preset::LmStudio),
    ),
    ("Online API", "Anthropic", Anthropic),
    (
        "Online API",
        "OpenAI",
        Preset(purge_ui_model::assist::Preset::OpenAi),
    ),
    (
        "Online API",
        "OpenRouter",
        Preset(purge_ui_model::assist::Preset::OpenRouter),
    ),
    (
        "Online API",
        "Groq",
        Preset(purge_ui_model::assist::Preset::Groq),
    ),
    (
        "Online API",
        "Together AI",
        Preset(purge_ui_model::assist::Preset::Together),
    ),
    (
        "Online API",
        "Mistral AI",
        Preset(purge_ui_model::assist::Preset::Mistral),
    ),
    (
        "Online API",
        "DeepSeek",
        Preset(purge_ui_model::assist::Preset::DeepSeek),
    ),
    (
        "Online API",
        "xAI",
        Preset(purge_ui_model::assist::Preset::Xai),
    ),
    (
        "Online API",
        "Google Gemini",
        Preset(purge_ui_model::assist::Preset::Gemini),
    ),
    ("Online API", "Custom compatible endpoint", Compatible),
    (
        "Installed command line (online)",
        "Claude",
        Cli(ProviderKind::ClaudeCli),
    ),
    (
        "Installed command line (online)",
        "Codex",
        Cli(ProviderKind::CodexCli),
    ),
    ("Connect an outside client", "MCP scan bridge", Outside),
];

fn service_state(e: &Endpoint) -> &'static str {
    e.address_problem().or_else(|| e.model_problem()).unwrap_or(
        if e.kind == ProviderKind::Anthropic && !e.has_key {
            "API key required"
        } else {
            "Ready"
        },
    )
}

fn service_line(e: &Endpoint) -> String {
    let model = if e.model.is_empty() {
        text::DEFAULT_MODEL
    } else {
        &e.model
    };
    format!(
        "{} · {model} · {} · {}",
        e.address,
        e.reach().chip(),
        service_state(e)
    )
}

fn stored_draft_values(a: &AssistantUi, editor: &ServiceEditor) -> Option<String> {
    if !editor.conflicted {
        return None;
    }
    let stored = editor.stored_endpoint(&a.settings)?;
    Some(format!(
        "Saved service: {} · {}",
        stored.name,
        service_line(stored)
    ))
}

fn active(a: &AssistantUi) -> Option<&Endpoint> {
    matches!(a.settings.mode(), AssistMode::Local | AssistMode::Online)
        .then(|| a.settings.active())
        .flatten()
}

fn status(a: &AssistantUi, cli: bool) -> &str {
    match &a.catalogue {
        Catalogue::Idle => "Load models or enter an ID.",
        Catalogue::Loading => "Loading the model catalogue…",
        Catalogue::Loaded(models) if models.is_empty() => {
            "The service returned no models. Enter a model ID or refresh."
        }
        Catalogue::Loaded(_) if cli => {
            "Choose a suggested model or type any model ID. Sign-in and model access are untested."
        }
        Catalogue::Loaded(_) => "Catalogue loaded. Choose a model or enter its ID.",
        Catalogue::Failed(message) => message,
    }
}

fn endpoint_hint(v: &View, e: &Endpoint, stored: bool) -> String {
    let address = v.assist.text(ADDRESS);
    if e.kind.is_cli() {
        return "Uses your existing sign-in. Approved requests go to the CLI's online service."
            .into();
    }
    let reach = if purge_ui_model::assist::settings::is_local_address(address) {
        "On this PC"
    } else {
        "Online"
    };
    let mut endpoint = e.clone();
    endpoint.address = address.trim().to_owned();
    let effect = if stored && endpoint.consent_key() != e.consent_key() && e.has_key {
        " Saving this address removes the old destination’s saved key. Enter a new key if required."
    } else {
        ""
    };
    format!(
        "{reach} · Model discovery uses the draft address and sends no scan or question.{effect}"
    )
}

const PRIVACY: &str = "You review each assistant request before sending.";

fn paragraph(ui: &mut Ui, control: Id, x: f32, y: f32, w: f32, value: &str) -> f32 {
    wrapped(
        ui,
        control,
        Rect::new(x, y, w, 0.0),
        value,
        12.0,
        ui.pal.muted,
    )
}

fn text_h(ui: &mut Ui, w: f32, text: &str) -> f32 {
    ui.p.paragraph_height_wrapped(Face::Ui, 12.0, w, text, Wrap::Anywhere) + 8.0
}

#[expect(
    clippy::too_many_arguments,
    reason = "a positioned button with the same drawing inputs as Ui::button"
)]
fn action(
    ui: &mut Ui,
    control: Id,
    x: f32,
    y: f32,
    label: &str,
    style: Style,
    icon: &'static str,
    enabled: bool,
) -> f32 {
    let w = ui.button_w(label, Some(icon));
    ui.button(
        control,
        Rect::new(x, y, w, BUTTON_H),
        label,
        style,
        Some(icon),
        enabled,
    );
    w + 8.0
}

pub fn settings_height(ui: &mut Ui, m: &Model, v: &View, width: f32) -> f32 {
    let a = &m.assist;
    let w = width - 36.0;
    let message = a.message.as_ref().map_or(0.0, |msg| text_h(ui, w, msg));
    if let Some(problem) = a.settings_unavailable {
        return 36.0
            + text_h(ui, w, problem)
            + if problem == text::SETTINGS_DIRECTORY_UNAVAILABLE {
                ROW
            } else {
                0.0
            };
    }
    if a.settings_unreadable {
        return 70.0 + text_h(ui, w, text::SETTINGS_UNREADABLE) + message;
    }
    if let Some(editor) = &a.editor {
        let saved_endpoint = editor.stored_endpoint(&a.settings);
        let e = saved_endpoint.unwrap_or(&editor.original);
        let notice = editor
            .conflict_notice()
            .map_or(0.0, |msg| text_h(ui, w, msg));
        let stored = stored_draft_values(a, editor).map_or(0.0, |msg| text_h(ui, w, &msg));
        let key = editor.key_notice().map_or(0.0, |msg| text_h(ui, w, msg));
        let removal = editor
            .key_removal_notice(&a.settings)
            .map_or(0.0, |msg| text_h(ui, w, msg));
        let title =
            ui.p.paragraph_height_wrapped(Face::Ui, 16.0, w, "Edit service", Wrap::Anywhere) + 8.0;
        return 13.0
            + title
            + 61.0 * 3.0
            + BUTTON_H
            + 13.0
            + ROW
            + if e.kind.is_cli() && matches!(a.catalogue, Catalogue::Idle) {
                0.0
            } else {
                text_h(ui, w, status(a, e.kind.is_cli()))
            }
            + if e.kind.takes_key() { 61.0 + ROW } else { 0.0 }
            + text_h(ui, w, &endpoint_hint(v, e, saved_endpoint.is_some()))
            + notice
            + stored
            + key
            + removal
            + message;
    }
    let details = active(a).map_or(0.0, |e| text_h(ui, w, &service_line(e)));
    let saved: f32 = a
        .settings
        .endpoints()
        .iter()
        .map(|e| 48.0 + text_h(ui, w - 135.0, &e.name) + text_h(ui, w - 135.0, &service_line(e)))
        .sum();
    157.0
        + details
        + saved
        + message
        + if a.settings.mode() == AssistMode::OutsideClient {
            90.0
        } else {
            0.0
        }
        + if active(a).is_some() { 42.0 } else { 0.0 }
}

pub fn settings(ui: &mut Ui, m: &Model, v: &mut View, card: Rect, viewport: Rect) {
    let a = &m.assist;
    let x = card.x + 18.0;
    let w = card.w - 36.0;
    let mut y = card.y + 13.0;
    let first = ui.ctls.len();
    ui.card(card);
    if let Some(problem) = a.settings_unavailable {
        y += paragraph(ui, id("CardAssistant"), x, y, w, problem);
        if problem == text::SETTINGS_DIRECTORY_UNAVAILABLE {
            action(
                ui,
                id("AssistRetryFolder"),
                x,
                y + 8.0,
                "Try again",
                Style::Standard,
                glyph::RELOAD,
                !a.saving,
            );
        }
    } else if a.settings_unreadable {
        y += paragraph(ui, id("CardAssistant"), x, y, w, text::SETTINGS_UNREADABLE);
        if let Some(message) = &a.message {
            y += paragraph(ui, id("AssistTestText"), x, y, w, message);
        }
        action(
            ui,
            id("AssistResetSettings"),
            x,
            y + 8.0,
            text::RESET_SETTINGS,
            Style::Standard,
            glyph::RELOAD,
            !a.saving,
        );
    } else if a.editor.is_some() {
        editor(ui, m, v, x, y, w, viewport);
    } else {
        let e = active(a);
        let outside = a.settings.mode() == AssistMode::OutsideClient;
        let heading = if outside {
            "Outside client"
        } else if e.is_some() {
            "Active service"
        } else {
            "Assistant off"
        };
        y += wrapped(
            ui,
            id("CardAssistant"),
            Rect::new(x, y, w, 0.0),
            heading,
            16.0,
            ui.pal.text,
        );
        if let Some(e) = e {
            y += paragraph(
                ui,
                id("AssistActiveService"),
                x,
                y,
                w,
                &format!("{} · {}", e.name, service_line(e)),
            );
        } else {
            y += paragraph(
                ui,
                id("AssistCardDetail"),
                x,
                y,
                w,
                "Get a second opinion when you review a leftover scan.",
            );
        }
        y += paragraph(ui, id("AssistPrivacyNote"), x, y, w, PRIVACY);
        let running = e.is_some() || outside;
        let ax = x + if running {
            action(
                ui,
                id("AssistModeOff"),
                x,
                y,
                "Turn off",
                Style::Standard,
                glyph::CLOSE,
                true,
            )
        } else {
            action(
                ui,
                id("AssistServiceBox"),
                x,
                y,
                "Set up assistant",
                Style::Accent,
                glyph::SPARK,
                true,
            )
        };
        let has_scan =
            m.flow.leftovers.phase() == purge_ui_model::leftovers::LeftoversPhase::Review;
        action(
            ui,
            id("AssistReturn"),
            ax,
            y,
            if has_scan {
                "Return to review"
            } else {
                "Go to Programs"
            },
            Style::Subtle,
            glyph::BACK,
            true,
        );
        y += ROW;
        if outside {
            y += paragraph(
                ui,
                id("McpStatusText"),
                x,
                y,
                w,
                if a.mcp_unavailable {
                    text::MCP_UNAVAILABLE
                } else if a.mcp_connected {
                    text::CLIENT_CONNECTED
                } else {
                    text::NO_CLIENT
                },
            );
            y += paragraph(
                ui,
                id("AssistOutsideHelp"),
                x,
                y,
                w,
                "Paste the configuration into your client's MCP servers settings and reconnect. You approve each scan revision. The client controls onward sharing.",
            );
            action(
                ui,
                id("CopyMcpConfigButton"),
                x,
                y,
                text::COPY_MCP_CONFIG,
                Style::Standard,
                glyph::COPY,
                true,
            );
            y += ROW;
        }
        if let Some(e) = e {
            let (control, label) = if a.testing {
                ("AssistTestStop", text::STOP_BUTTON)
            } else if e.kind.is_cli() {
                ("AssistTestButton", "Check executable")
            } else {
                ("AssistTestButton", "Check catalogue access…")
            };
            action(
                ui,
                id(control),
                x,
                y,
                label,
                Style::Subtle,
                glyph::RELOAD,
                a.testing || test_ready(&a.settings).is_some(),
            );
            y += ROW;
        }
        if let Some(message) = &a.message {
            y += paragraph(ui, id("AssistTestText"), x, y, w, message);
        }
        y += wrapped(
            ui,
            id("AssistSavedTitle"),
            Rect::new(x, y + 2.0, w, 0.0),
            "Saved services",
            14.0,
            ui.pal.text,
        );
        for e in a.settings.endpoints() {
            y += 8.0;
            ui.divider(x, y, w);
            y += 8.0;
            let tw = w - 135.0;
            let name = paragraph(ui, Id("AssistServiceName", e.id.0), x, y, tw, &e.name);
            let detail = paragraph(
                ui,
                Id("AssistServiceLine", e.id.0),
                x,
                y + name,
                tw,
                &service_line(e),
            );
            let row = Id("AssistServiceRow", e.id.0);
            let bounds = Rect::new(x, y, w, (name + detail).max(BUTTON_H));
            ui.reg(row, bounds, crate::ui::Role::Text, &e.name, true);
            ui.ring(row, bounds, 4.0);
            if active(a).is_some_and(|current| current.id == e.id) {
                ui.chip(x + w - 120.0, y + 16.0, "In use", Tone::Outline);
            } else {
                action(
                    ui,
                    Id("AssistUseSaved", e.id.0),
                    x + w - 120.0,
                    y,
                    "Use",
                    Style::Standard,
                    glyph::CHECK,
                    service_state(e) == "Ready",
                );
            }
            ui.icon_button(
                Id("AssistServiceMenu", e.id.0),
                Rect::new(x + w - 32.0, y, 32.0, 32.0),
                glyph::MORE,
                &format!("Actions for {}", e.name),
                Style::Subtle,
            );
            y += (name + detail).max(BUTTON_H);
        }
        if running {
            action(
                ui,
                id("AssistServiceBox"),
                x,
                y + 8.0,
                "Add service…",
                Style::Standard,
                glyph::PLUS,
                true,
            );
        }
    }
    super::super::reveal_ringed(
        ui,
        first,
        viewport,
        v.page_scroll.target(),
        &mut v.page_scroll,
        v.page_content,
    );
    for c in &mut ui.ctls[first..] {
        c.rect = within(c.rect, viewport);
    }
}

fn editor(ui: &mut Ui, m: &Model, v: &mut View, x: f32, mut y: f32, w: f32, viewport: Rect) {
    let a = &m.assist;
    let editor = a.editor.as_ref().expect("editor");
    let stored = editor.stored_endpoint(&a.settings);
    let e = stored.unwrap_or(&editor.original);
    let is_cli = e.kind.is_cli();
    y += wrapped(
        ui,
        id("CardAssistant"),
        Rect::new(x, y, w, 0.0),
        "Edit service",
        16.0,
        ui.pal.text,
    );
    if let Some(notice) = editor.conflict_notice() {
        y += paragraph(ui, id("AssistDraftNotice"), x, y, w, notice);
    }
    if let Some(values) = stored_draft_values(a, editor) {
        y += paragraph(ui, id("AssistStoredService"), x, y, w, &values);
    }
    let field_row = |ui: &mut Ui, v: &mut View, control, label, y, width| {
        paragraph(
            ui,
            Id("AssistFieldLabel", control_index(control)),
            x,
            y,
            width,
            label,
        );
        field(
            ui,
            v.assist.edit(control),
            Rect::new(x, y + 21.0, width, BUTTON_H),
            viewport,
            label,
            v.blink,
        );
        y + 61.0
    };
    y = field_row(ui, v, NAME, "Service name", y, w);
    y = field_row(
        ui,
        v,
        ADDRESS,
        if is_cli { "Program" } else { "Address" },
        y,
        w,
    );
    if is_cli {
        let bx = x + action(
            ui,
            id("AssistFindCli"),
            x,
            y,
            "Find installed executable",
            Style::Standard,
            glyph::SEARCH,
            true,
        );
        let bx = bx
            + action(
                ui,
                id("AssistBrowseCli"),
                bx,
                y,
                "Browse…",
                Style::Subtle,
                glyph::FOLDER,
                true,
            );
        action(
            ui,
            id("AssistCheckCli"),
            bx,
            y,
            "Load models",
            Style::Standard,
            glyph::RELOAD,
            !matches!(a.catalogue, Catalogue::Loading),
        );
        y += ROW;
    }
    y += paragraph(
        ui,
        id("AssistEndpointHint"),
        x,
        y,
        w,
        &endpoint_hint(v, e, stored.is_some()),
    );
    if e.kind.takes_key() {
        let label = if e.kind == ProviderKind::Anthropic {
            "API key (required)"
        } else {
            "API key (optional)"
        };
        y = field_row(ui, v, KEY, label, y, w);
        if let Some(notice) = editor.key_notice() {
            y += paragraph(ui, id("AssistDraftKeyNotice"), x, y, w, notice);
        }
        if let Some(notice) = editor.key_removal_notice(&a.settings) {
            y += paragraph(ui, id("AssistDraftRemovalNotice"), x, y, w, notice);
        }
        let removed = editor.removes_key();
        let mut draft_endpoint = e.clone();
        draft_endpoint.address = v.assist.text(ADDRESS).trim().to_owned();
        let saved =
            stored.is_some() && e.has_key && e.consent_key() == draft_endpoint.consent_key();
        let legacy = !a.sample && saved && e.credential_id.is_none();
        let state = if removed && legacy {
            "This profile will forget the key on save."
        } else if removed {
            "Key will be removed on save."
        } else if saved {
            text::KEY_SAVED
        } else if stored.is_some() && !e.has_key && e.credential_id.is_some() {
            text::KEY_REENTER_PROFILE
        } else {
            text::KEY_NONE
        };
        let mut state_w = w;
        if saved {
            let label = if removed {
                "Keep saved key"
            } else if legacy {
                text::KEY_FORGET_PROFILE
            } else {
                "Remove saved key"
            };
            let button_w = ui.button_w(label, Some(glyph::KEY));
            state_w -= button_w + 12.0;
            action(
                ui,
                id("AssistKeyRemove"),
                x + w - button_w,
                y,
                label,
                Style::Subtle,
                glyph::KEY,
                true,
            );
        }
        y += ROW.max(paragraph(ui, id("AssistKeyState"), x, y + 6.0, state_w, state) + 12.0);
        if legacy {
            y += paragraph(
                ui,
                id("AssistLegacyKey"),
                x,
                y,
                w,
                text::KEY_LEGACY_GUIDANCE,
            ) + 8.0;
        }
    }
    let load = match a.catalogue {
        Catalogue::Idle => "Load models",
        Catalogue::Loading => "Loading…",
        Catalogue::Loaded(_) => "Refresh models",
        Catalogue::Failed(_) => "Retry model discovery",
    };
    let load_w = ui.button_w(load, Some(glyph::RELOAD));
    let model_label = if is_cli {
        "Model override (optional)"
    } else {
        "Model ID"
    };
    paragraph(
        ui,
        Id("AssistFieldLabel", control_index(MODEL)),
        x,
        y,
        w,
        model_label,
    );
    let model_field = Rect::new(
        x,
        y + 21.0,
        if is_cli { w } else { w - load_w - 8.0 },
        BUTTON_H,
    );
    let models = match &a.catalogue {
        Catalogue::Loaded(models) => models.as_slice(),
        _ => &[],
    };
    let combo = &mut v.assist.model_combo;
    if combo.suggestions() != models {
        let heading = if is_cli {
            "Suggested models"
        } else {
            "Discovered models"
        };
        combo.set_suggestions_with_groups([(
            heading,
            models.iter().map(|model| (model.as_str(), "")),
        )]);
    }
    combo.set_high_contrast(ui.hc);
    let focused = ui.focus.is_focused(MODEL) && ui.cx.focused();
    ui.reg(
        MODEL,
        model_field,
        crate::ui::Role::Edit(combo.text().to_owned()),
        model_label,
        !a.saving,
    );
    v.assist.model_area = within(model_field, viewport);
    combo.set_field(model_field);
    let hovered_arrow = ui.hot(MODEL);
    mdshared_ui::combo::draw_combo_blinking(
        ui.p,
        &ui.pal,
        ui.cx.anim(),
        MODEL,
        v.blink,
        model_field,
        combo,
        mdshared_ui::combo::Look {
            focused,
            disabled: a.saving,
            hovered_arrow,
            high_contrast: ui.hc,
        },
    );
    if ui.focus.is_focused(MODEL) && !a.saving {
        // Toolkit workaround until combo drawing returns its caret rectangle.
        // Measure it with the same field and layout under an empty clip.
        let hit = combo.input_area(model_field, ui.p.scale).text();
        let clip = ui.clip(Rect::default());
        let caret = combo.field_mut().draw_with_caret(
            ui.p,
            hit.area,
            hit.face,
            hit.size,
            &mdshared_ui::textfield::FieldColors {
                text: ui.pal.text,
                placeholder: ui.pal.muted,
                selection: ui.pal.selection,
                caret: ui.pal.text,
            },
            "Model ID",
            focused,
            false,
        );
        ui.p.restore(clip);
        let caret = within(caret, viewport);
        v.assist.model_ime_caret = (caret.w > 0.0 && caret.h > 0.0).then_some(caret);
    }
    y += 61.0;
    if !is_cli {
        action(
            ui,
            id("AssistLoadModels"),
            x + w - load_w,
            y - 40.0,
            load,
            Style::Standard,
            glyph::RELOAD,
            !matches!(a.catalogue, Catalogue::Loading),
        );
        y += paragraph(ui, id("AssistCatalogueState"), x, y, w, status(a, false));
        y += ROW;
    } else if !matches!(a.catalogue, Catalogue::Idle) {
        y += paragraph(ui, id("AssistCatalogueState"), x, y, w, status(a, true));
    }
    if let Some(message) = &a.message {
        y += paragraph(ui, id("AssistTestText"), x, y, w, message);
    }
    let name = v.assist.text(NAME).trim();
    let label = if let Some(action) = editor.conflict_action() {
        action.into()
    } else if e.kind == ProviderKind::Anthropic
        && editor.removes_key()
        && v.assist.text(KEY).trim().is_empty()
    {
        "Save changes".into()
    } else {
        format!(
            "Save and use {}",
            if name.is_empty() { "service" } else { name }
        )
    };
    let cancel_label = if editor.conflicted {
        "Discard"
    } else {
        "Cancel"
    };
    let cancel = ui.button_w(cancel_label, Some(glyph::CLOSE));
    action(
        ui,
        id("AssistEditorCancel"),
        x,
        y,
        cancel_label,
        Style::Subtle,
        glyph::CLOSE,
        !a.saving,
    );
    let width = w - cancel - 8.0;
    let show = if editor.conflicted || ui.button_w(&label, Some(glyph::SAVE)) <= width {
        &label
    } else {
        "Save and use"
    };
    action(
        ui,
        id("AssistUse"),
        x + cancel + 8.0,
        y,
        show,
        Style::Accent,
        glyph::SAVE,
        !a.saving,
    );
    ui.say_whole(&label);
}

fn control_index(control: Id) -> u32 {
    match control {
        NAME => 0,
        ADDRESS => 1,
        KEY => 2,
        _ => 3,
    }
}

pub fn picker_matches(query: &str, label: &str) -> bool {
    let label = label.to_lowercase();
    query
        .to_lowercase()
        .split_whitespace()
        .all(|word| label.contains(word))
}

pub fn picker_choice(a: &AssistantUi, query: &str) -> Option<Id> {
    match a.dialog {
        Some(Dialog::ProviderPicker) => PROVIDERS
            .iter()
            .position(|(group, label, _)| picker_matches(query, &format!("{group} {label}")))
            .map(|i| Id("AssistProvider", i as u32)),
        _ => None,
    }
}

pub fn picker(ui: &mut Ui, v: &mut AssistView, body: Rect) {
    let hint = "Search providers";
    field(
        ui,
        v.edit(PICKER),
        Rect::new(body.x, body.y, body.w, BUTTON_H),
        body,
        hint,
        None,
    );
    let query = v.text(PICKER);
    let matches = |name: &str| picker_matches(query, name);
    let mut rows = Vec::new();
    let mut heading = "";
    for (i, (group, label, _)) in PROVIDERS.iter().enumerate() {
        if matches(&format!("{group} {label}")) {
            if heading != *group {
                heading = group;
                rows.push((None, *group));
            }
            rows.push((Some(Id("AssistProvider", i as u32)), *label));
        }
    }
    let view = Rect::new(
        body.x,
        body.y + BUTTON_H + 12.0,
        body.w,
        body.h - BUTTON_H - 12.0,
    );
    let total: f32 = rows
        .iter()
        .map(|(control, _)| if control.is_some() { ROW } else { 26.0 })
        .sum();
    let off = v.modal.offset(ui.cx.anim(), "assist-picker", total, view.h);
    v.modal_area = view;
    v.modal_height = total;
    let mut y = view.y - off;
    let first = ui.ctls.len();
    let clip = ui.clip(view);
    if rows.is_empty() {
        paragraph(
            ui,
            id("AssistPickerEmpty"),
            view.x,
            y,
            view.w,
            "No matching providers.",
        );
    }
    for (i, (control, label)) in rows.into_iter().enumerate() {
        let w = view.w - 16.0;
        if let Some(control) = control {
            let shown = ui.p.elide(Face::Ui, 13.0, label, w - 22.0);
            ui.button(
                control,
                Rect::new(view.x, y, w, BUTTON_H),
                &shown,
                Style::Standard,
                None,
                true,
            );
            ui.say_whole(label);
            y += ROW;
        } else {
            paragraph(
                ui,
                Id("AssistProviderGroup", i as u32),
                view.x,
                y + 4.0,
                w,
                label,
            );
            y += 26.0;
        }
    }
    ui.p.restore(clip);
    super::super::reveal_ringed(ui, first, view, off, &mut v.modal, total);
    for c in &mut ui.ctls[first..] {
        c.rect = within(c.rect, view);
    }
    bar(ui, Pane::AssistModal, view, total, off);
}
