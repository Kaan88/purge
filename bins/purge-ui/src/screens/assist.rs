//! The Assistant card, the Leftovers pane and its private request/outbox dialogs.

use mdshared_ui::gfx::{Face, Rect, Wrap};
use mdshared_ui::scroll::{SmoothScroll, draw_scrollbar, scrollbar};
use mdshared_ui::seltext::{LongText, SelectableText};
use mdshared_ui::textfield::{FieldArea, FieldColors, FieldHit, FieldInput, TextField};
use purge_ui_model::assist::{AssistMode, Card, PaneState, Preset, text};

use crate::link::assist::{AssistantUi, Dialog, test_ready};
use crate::model::Model;
use crate::ui::{BUTTON_H, Id, Key, Role, Style, Tone, Ui, id};
use crate::view::{EDIT_LABELS, View};

const ROW: f32 = 42.0;

fn within(a: Rect, b: Rect) -> Option<Rect> {
    let hit = crate::ui::within(a, b);
    (hit.w > 0.0 && hit.h > 0.0).then_some(hit)
}
pub const PROMPT: Id = id("AssistPromptField");
pub const ADDRESS: Id = id("AssistAddressField");
pub const MODEL: Id = id("AssistModelBox");
pub const KEY: Id = id("AssistKeyField");
pub const NAME: Id = id("AssistServiceNameField");
pub const PRIMARY: Id = id("DialogPrimaryButton");
pub const CLOSE: Id = id("DialogCloseButton");
pub const BODY: Id = id("AssistPreviewText");

pub struct Edit {
    pub id: Id,
    pub timer: &'static str,
    pub field: TextField,
    pub input: FieldInput,
    pub area: Option<FieldArea>,
}

pub struct AssistView {
    pub edits: [Edit; 5],
    pub cards: SmoothScroll,
    pub cards_area: Rect,
    pub cards_height: f32,
    pub modal: SmoothScroll,
    pub modal_area: Rect,
    pub modal_height: f32,
    pub reveal_settings: bool,
    pub settings_offset: f32,
    body: SelectableText,
    body_source: String,
    long: LongText,
}

impl Default for AssistView {
    fn default() -> Self {
        let edits = [
            (PROMPT, "assist-prompt"),
            (ADDRESS, "assist-address"),
            (MODEL, "assist-model"),
            (KEY, "assist-key"),
            (NAME, "assist-name"),
        ]
        .map(|(id, timer)| {
            let mut field = TextField::new();
            field.set_secret(id == KEY);
            Edit {
                id,
                timer,
                field,
                input: FieldInput::new().labels(EDIT_LABELS).timer_name(timer),
                area: None,
            }
        });
        Self {
            edits,
            cards: SmoothScroll::new(),
            cards_area: Rect::default(),
            cards_height: 0.0,
            modal: SmoothScroll::new(),
            modal_area: Rect::default(),
            modal_height: 0.0,
            reveal_settings: false,
            settings_offset: 0.0,
            body: SelectableText::new().with_wrap(Wrap::Anywhere),
            body_source: String::new(),
            long: LongText::new(),
        }
    }
}

impl AssistView {
    pub fn edit(&mut self, id: Id) -> &mut Edit {
        &mut self.edits[match id {
            ADDRESS => 1,
            MODEL => 2,
            KEY => 3,
            NAME => 4,
            _ => 0,
        }]
    }

    pub fn cancel(&mut self) -> bool {
        let mut ended = false;
        for edit in &mut self.edits {
            ended |= edit.input.is_dragging() | edit.input.cancel();
        }
        ended
    }

    pub fn reset_modal(&mut self) {
        self.modal = SmoothScroll::new();
        self.modal_area = Rect::default();
        self.modal_height = 0.0;
        self.body.set_text("");
        self.body_source.clear();
    }
}

fn field(
    ui: &mut Ui,
    edit: &mut Edit,
    r: Rect,
    viewport: Rect,
    label: &str,
    blink: Option<std::time::Duration>,
) {
    let Some(hit) = within(r, viewport) else {
        return;
    };
    let pal = ui.pal;
    let focused = ui.focus.is_focused(edit.id) && ui.cx.focused();
    // The key is never exported through UIA, including while it is being edited.
    ui.reg(
        edit.id,
        hit,
        Role::Edit(if edit.field.is_secret() {
            String::new()
        } else {
            edit.field.text().to_owned()
        }),
        label,
        true,
    );
    ui.p.frame(
        r,
        5.0,
        pal.field,
        if focused { pal.accent } else { pal.popup_line },
    );
    let area = Rect::new(r.x + 10.0, r.y + 1.0, r.w - 20.0, r.h - 2.0);
    edit.area = Some(FieldArea::new(
        hit,
        FieldHit {
            area,
            face: Face::Ui,
            size: 13.0,
            scale: ui.p.scale,
        },
    ));
    edit.field.draw_blinking(
        ui.p,
        ui.cx.anim(),
        (edit.id, "caret"),
        blink,
        area,
        Face::Ui,
        13.0,
        &FieldColors {
            text: pal.text,
            placeholder: pal.muted,
            selection: pal.selection,
            caret: pal.text,
        },
        label,
        focused,
    );
    ui.ring(edit.id, r, 5.0);
}

fn button(ui: &mut Ui, id: Id, x: f32, y: f32, label: &str, selected: bool, enabled: bool) -> f32 {
    let w = ui.button_w(label, None);
    ui.button(
        id,
        Rect::new(x, y, w, BUTTON_H),
        label,
        if selected {
            Style::Accent
        } else {
            Style::Standard
        },
        None,
        enabled,
    );
    w + 6.0
}

fn line(ui: &mut Ui, id: Id, r: Rect, message: &str) {
    let shown = ui.p.elide(Face::Ui, 13.0, message, r.w);
    ui.text(id, Face::Ui, 13.0, r.x, r.cy(), &shown, ui.pal.text, r.w);
    ui.say_whole(message);
}

pub const MODES: [(Id, AssistMode, &str); 3] = [
    (id("AssistModeOff"), AssistMode::Off, text::MODE_OFF),
    (id("AssistModeLocal"), AssistMode::Local, text::MODE_LOCAL),
    (
        id("AssistModeOnline"),
        AssistMode::Online,
        text::MODE_ONLINE,
    ),
];

pub const EXTRA_SERVICES: [&str; 4] = ["Anthropic", "Claude CLI", "Codex CLI", "Custom endpoint"];

pub fn settings_height(a: &AssistantUi) -> f32 {
    let endpoint = a.editing.and_then(|id| a.settings.endpoint(id));
    let editor = endpoint.map_or(0, |e| 5 + usize::from(e.kind.takes_key()) * 2);
    let services = if a.service_menu {
        a.settings.endpoints().len() + Preset::ALL.len() + EXTRA_SERVICES.len()
    } else {
        0
    };
    85.0 + ROW * (4 + editor + services + a.models.len()) as f32
}

pub fn settings(ui: &mut Ui, m: &Model, v: &mut View, card: Rect, viewport: Rect) {
    let a = &m.assist;
    let x = card.x + 18.0;
    let w = card.w - 36.0;
    let mut y = card.y + 12.0;
    ui.card(card);
    line(
        ui,
        id("CardAssistant"),
        Rect::new(x, y, w, 24.0),
        text::CARD_TITLE,
    );
    y += 25.0;
    line(
        ui,
        id("AssistCardDetail"),
        Rect::new(x, y, w, 24.0),
        text::CARD_DETAIL,
    );
    y += 30.0;
    let visible = |y| within(Rect::new(x, y, w, ROW), viewport).is_some();
    if visible(y) {
        let mut bx = x;
        for (control, mode, label) in MODES {
            bx += button(ui, control, bx, y, label, a.settings.mode() == mode, true);
        }
    }
    y += ROW;
    let endpoint = a.editing.and_then(|id| a.settings.endpoint(id));
    if visible(y) {
        let label = endpoint.map_or(text::ADD_ENDPOINT, |e| e.name.as_str());
        ui.button(
            id("AssistServiceBox"),
            Rect::new(x, y, w.min(380.0), BUTTON_H),
            label,
            Style::Standard,
            None,
            true,
        );
    }
    y += ROW;
    if a.service_menu {
        for e in a.settings.endpoints() {
            if visible(y) {
                ui.button(
                    Id("AssistSavedService", e.id.0),
                    Rect::new(x, y, w.min(380.0), BUTTON_H),
                    &e.name,
                    Style::Standard,
                    None,
                    a.editing != Some(e.id),
                );
            }
            y += ROW;
        }
        for (i, label) in Preset::ALL
            .iter()
            .map(|p| p.name())
            .chain(EXTRA_SERVICES)
            .enumerate()
        {
            if visible(y) {
                button(
                    ui,
                    Id("AssistAddService", i as u32 + 1),
                    x,
                    y,
                    label,
                    false,
                    true,
                );
            }
            y += ROW;
        }
    }
    if let Some(e) = endpoint {
        for (control, label) in [
            (NAME, "Service name"),
            (
                ADDRESS,
                if e.kind.is_cli() {
                    text::CLI_PATH_LABEL
                } else {
                    text::ADDRESS_LABEL
                },
            ),
            (MODEL, text::MODEL_LABEL),
        ] {
            let width = if control == ADDRESS && e.kind.is_cli() {
                w - 100.0
            } else {
                w
            };
            field(
                ui,
                v.assist.edit(control),
                Rect::new(x, y, width, BUTTON_H),
                viewport,
                label,
                v.blink,
            );
            if control == ADDRESS && e.kind.is_cli() && visible(y) {
                button(
                    ui,
                    id("AssistFindCli"),
                    x + width + 8.0,
                    y,
                    text::FIND_CLI,
                    false,
                    true,
                );
            }
            y += ROW;
        }
        if visible(y) {
            let bx = x + button(ui, id("AssistApply"), x, y, "Save service", false, true);
            let bx = bx + button(ui, id("AssistUse"), bx, y, "Use this service", false, true);
            button(
                ui,
                id("AssistRemoveService"),
                bx,
                y,
                text::REMOVE_ENDPOINT,
                false,
                true,
            );
        }
        y += ROW;
        if visible(y) {
            let status = if a.settings.active().is_some_and(|active| active.id == e.id)
                && a.settings.mode() != AssistMode::Off
            {
                "In use"
            } else {
                "Saved service"
            };
            line(
                ui,
                id("AssistServiceState"),
                Rect::new(x, y, w, 27.0),
                e.address_problem().unwrap_or(status),
            );
        }
        y += ROW;
        if e.kind.takes_key() {
            let kw = w - 160.0;
            field(
                ui,
                v.assist.edit(KEY),
                Rect::new(x, y, kw, BUTTON_H),
                viewport,
                text::KEY_LABEL,
                v.blink,
            );
            if visible(y) {
                let bx = x + kw + 8.0;
                let bx = bx
                    + button(
                        ui,
                        id("AssistKeySave"),
                        bx,
                        y,
                        text::KEY_SAVE,
                        false,
                        e.address_problem().is_none(),
                    );
                button(
                    ui,
                    id("AssistKeyRemove"),
                    bx,
                    y,
                    text::KEY_REMOVE,
                    false,
                    e.has_key,
                );
            }
            y += ROW;
            if visible(y) {
                line(
                    ui,
                    id("AssistKeyState"),
                    Rect::new(x, y, w, 24.0),
                    if e.has_key {
                        text::KEY_SAVED
                    } else {
                        text::KEY_NONE
                    },
                );
            }
            y += ROW;
        }
    }
    if visible(y) {
        let control = if a.testing {
            id("AssistTestStop")
        } else {
            id("AssistTestButton")
        };
        let label = if a.testing {
            text::STOP_BUTTON
        } else {
            text::TEST_BUTTON
        };
        let bx = x + button(
            ui,
            control,
            x,
            y,
            label,
            false,
            a.testing || test_ready(&a.settings).is_some(),
        );
        button(
            ui,
            id("OpenOutboxButton"),
            bx,
            y,
            text::OPEN_OUTBOX,
            false,
            true,
        );
    }
    y += ROW;
    if visible(y) {
        let status = a
            .message
            .as_deref()
            .or(a.settings.test_text())
            .unwrap_or(if a.testing {
                "Waiting for the service…"
            } else {
                "Review each request before sending."
            });
        line(
            ui,
            id("AssistTestText"),
            Rect::new(x, y, w - 60.0, 28.0),
            status,
        );
        ui.switch_enabled(
            id("AssistPreviewSwitch"),
            x + w - 42.0,
            y + 14.0,
            true,
            false,
            text::PREVIEW_SWITCH,
        );
    }
    y += ROW;
    for (i, model) in a.models.iter().enumerate() {
        if visible(y) {
            ui.button(
                Id("AssistModelOption", i as u32 + 1),
                Rect::new(x, y, w.min(420.0), BUTTON_H),
                model,
                Style::Standard,
                None,
                true,
            );
        }
        y += ROW;
    }
}

pub fn ask_item(ui: &mut Ui, m: &Model, x: f32, y: f32) {
    if let Some(candidate) = m.flow.leftovers.selected() {
        let control = id("DAskButton");
        let enabled = !m.assist.testing
            && !m.assist.refreshing
            && !matches!(
                m.assist.pane.state(&m.assist.settings),
                PaneState::Waiting | PaneState::Preview
            );
        button(ui, control, x, y, text::ASK_ITEM_BUTTON, false, enabled);
        ui.key(control, Key::Candidate(*candidate));
    }
}

pub fn pane(ui: &mut Ui, m: &Model, v: &mut View, r: Rect, details_hidden: bool) {
    let a = &m.assist;
    let state = a.pane.state(&a.settings);
    let (head, chip) = purge_ui_model::assist::AssistPane::head(&a.settings);
    let clip = ui.clip(r);
    ui.card(r);
    ui.reg(id("AssistantPane"), r, Role::Text, head, false);
    let x = r.x + 14.0;
    let w = r.w - 28.0;
    let mut y = r.y + 12.0;
    line(ui, id("AssistHeadText"), Rect::new(x, y, w, 22.0), head);
    y += 24.0;
    if let Some(chip) = chip {
        let cw = ui.chip(x, y + 10.0, chip, Tone::Outline);
        ui.reg(
            id("AssistPrivacyChip"),
            Rect::new(x, y, cw, 20.0),
            Role::Text,
            chip,
            false,
        );
        let model = a.settings.active().map_or("", |e| e.model.as_str());
        line(
            ui,
            id("AssistModelText"),
            Rect::new(x + cw + 8.0, y, (w - cw - 8.0).max(1.0), 20.0),
            if model.is_empty() {
                "Default model"
            } else {
                model
            },
        );
    }
    y += 29.0;
    let ready = !a.testing
        && matches!(
            state,
            PaneState::Idle | PaneState::Done | PaneState::Failed(_)
        )
        && !a.pane.broker_busy()
        && !a.refreshing;
    let stop = matches!(state, PaneState::Waiting) && !a.pane.broker_busy();
    if state == PaneState::NotSetUp {
        button(
            ui,
            id("AssistOpenSettings"),
            x,
            y,
            text::OPEN_SETTINGS,
            false,
            true,
        );
    } else if stop {
        button(
            ui,
            id("AssistStopButton"),
            x,
            y,
            text::STOP_BUTTON,
            false,
            true,
        );
    } else {
        button(
            ui,
            id("AssistReviewButton"),
            x,
            y,
            text::REVIEW_BUTTON,
            false,
            ready,
        );
        button(
            ui,
            id("AssistLookButton"),
            x,
            y + ROW,
            text::LOOK_BUTTON,
            false,
            ready,
        );
    }
    y += 2.0 * ROW;
    if details_hidden && m.flow.leftovers.selected().is_some() {
        ask_item(ui, m, x, y);
        y += ROW;
    }
    let add_height = |ui: &mut Ui, text: &str| {
        ui.p.paragraph_height_wrapped(Face::Ui, 13.0, w - 24.0, text, Wrap::Anywhere)
    };
    let status = if a.refreshing {
        text::WAITING_ENGINE.to_owned()
    } else {
        a.pane.state_text(&a.settings)
    };
    let status_h =
        ui.p.paragraph(Face::Ui, 13.0, x, y, w, &status, ui.pal.text);
    ui.reg(
        id("AssistStateText"),
        Rect::new(x, y, w, status_h),
        Role::Text,
        &status,
        false,
    );
    y += status_h + 7.0;
    let foot = r.bottom() - 79.0;
    let cards = Rect::new(x, y, w, (foot - y - 6.0).max(0.0));
    let mut rendered = Vec::new();
    for (i, card) in a.pane.cards().iter().enumerate() {
        let text = match (card, a.probe_lines.get(&i)) {
            (Card::Suggestion { place, .. }, Some(line)) => format!("{place}\n{line}"),
            _ => card.text(),
        };
        let mut links = Vec::new();
        if let Card::Opinion {
            windows,
            app,
            other_app,
            unsure,
            ..
        } = card
        {
            links.extend(
                windows
                    .iter()
                    .chain(app)
                    .chain(other_app)
                    .chain(unsure)
                    .copied(),
            );
        }
        let tick = matches!(card, Card::Warning { id, .. } if card.can_tick_again() && m.flow.leftovers.assist_can_retick(id));
        let h = add_height(ui, &text) + 18.0 + (links.len() + usize::from(tick)) as f32 * BUTTON_H;
        rendered.push((text, links, tick, h));
    }
    let total = rendered.iter().map(|r| r.3 + 6.0).sum();
    v.assist.cards_area = cards;
    v.assist.cards_height = total;
    let off = v
        .assist
        .cards
        .offset(ui.cx.anim(), "assist-cards", total, cards.h);
    let old = ui.clip(cards);
    let mut cy = cards.y - off;
    let mut link_id = 0;
    for (i, (text, links, tick, h)) in rendered.into_iter().enumerate().rev() {
        let card = Rect::new(x, cy, w - 8.0, h);
        if within(card, cards).is_some() {
            ui.card(card);
            let tx = x + 8.0;
            let th = ui.p.paragraph_wrapped(
                Face::Ui,
                13.0,
                tx,
                cy + 8.0,
                w - 24.0,
                &text,
                ui.pal.text,
                Wrap::Anywhere,
            );
            ui.reg(
                Id("AssistCard", i as u32 + 1),
                card,
                Role::Text,
                &text,
                false,
            );
            let mut by = cy + th + 10.0;
            if tick && within(Rect::new(tx, by, w - 24.0, BUTTON_H), cards).is_some() {
                button(
                    ui,
                    Id("AssistRetick", i as u32 + 1),
                    tx,
                    by,
                    text::TICK_AGAIN,
                    false,
                    true,
                );
            }
            by += usize::from(tick) as f32 * BUTTON_H;
            for (j, candidate) in links.iter().enumerate() {
                if let Some(item) = m.flow.leftovers.item(candidate)
                    && within(Rect::new(tx, by, w - 24.0, BUTTON_H), cards).is_some()
                {
                    let control = Id("AssistOpinionItem", link_id + j as u32 + 1);
                    ui.button(
                        control,
                        Rect::new(tx, by, w - 24.0, BUTTON_H),
                        &item.display_name,
                        Style::Subtle,
                        None,
                        true,
                    );
                    ui.key(control, Key::Candidate(*candidate));
                }
                by += BUTTON_H;
            }
        }
        link_id += links.len() as u32;
        cy += h + 6.0;
    }
    ui.p.restore(old);
    bar(ui, cards, total, off);
    let aw = ui.button_w(text::ASK_BUTTON, None);
    field(
        ui,
        v.assist.edit(PROMPT),
        Rect::new(x, foot, w - aw - 7.0, BUTTON_H),
        r,
        text::PROMPT_PLACEHOLDER,
        v.blink,
    );
    button(
        ui,
        id("AssistSendButton"),
        x + w - aw,
        foot,
        text::ASK_BUTTON,
        true,
        ready && !v.assist.edit(PROMPT).field.text().trim().is_empty(),
    );
    button(
        ui,
        id("AssistOutboxLink"),
        x,
        foot + 38.0,
        text::OUTBOX_LINK,
        false,
        true,
    );
    ui.p.restore(clip);
}

fn bar(ui: &mut Ui, area: Rect, total: f32, off: f32) {
    if let Some((track, thumb)) = scrollbar(area, total, area.h, off) {
        draw_scrollbar(ui.p, &ui.pal, track, thumb, true);
    }
}

pub fn dialog_title(a: &AssistantUi) -> String {
    match &a.dialog {
        Some(Dialog::Consent(service)) => text::consent_title(service),
        Some(Dialog::Preview { service, .. }) => text::preview_title(service),
        Some(Dialog::Test { service, .. }) => format!("Request a model list from {service}?"),
        Some(Dialog::ClearOutbox) => "Clear the assistant outbox?".into(),
        Some(Dialog::Outbox) => "Assistant outbox".into(),
        None => String::new(),
    }
}

pub fn dialog(ui: &mut Ui, a: &AssistantUi, v: &mut AssistView) {
    let Some(dialog) = &a.dialog else {
        return;
    };
    let pal = ui.pal;
    let cw = (ui.size.0 - 130.0).clamp(320.0, 760.0);
    let large = matches!(dialog, Dialog::Preview { .. } | Dialog::Outbox);
    let h = if large {
        (ui.size.1 - 100.0).clamp(260.0, 595.0)
    } else {
        290.0
    };
    let o = super::open_dialog(ui, "assist-dialog", cw, h);
    let x = o.card.x + 24.0;
    let y = o.card.y + 20.0;
    line(
        ui,
        id("DialogTitle"),
        Rect::new(x, y, cw, 28.0),
        &dialog_title(a),
    );
    let mut body = Rect::new(x, y + 43.0, cw, (o.footer.y - y - 58.0).max(1.0));
    let mut buttons = Vec::new();
    let mut close = "Close";
    v.modal_area = Rect::default();
    match dialog {
        Dialog::Consent(_) => {
            let body_text =
                [text::CONSENT_SENT, text::CONSENT_NEVER, text::CONSENT_TERMS].join("\n\n");
            let h =
                ui.p.paragraph(Face::Ui, 13.0, body.x, body.y, body.w, &body_text, pal.text);
            ui.reg(
                id("DialogText"),
                Rect::new(body.x, body.y, body.w, h),
                Role::Text,
                &body_text,
                false,
            );
            buttons.push((PRIMARY, text::CONSENT_ALLOW, Style::Accent, None, true));
            close = text::CONSENT_NOT_NOW;
        }
        Dialog::Preview { body: exact, .. } => {
            line(
                ui,
                id("AssistPreviewSize"),
                Rect::new(body.x, body.y, body.w, 22.0),
                &text::preview_size(exact.len()),
            );
            body.y += 26.0;
            body.h -= 26.0;
            exact_text(ui, v, body, exact);
            buttons.push((id("AssistCopyBody"), "Copy text", Style::Subtle, None, true));
            buttons.push((PRIMARY, text::PREVIEW_SEND, Style::Accent, None, true));
            close = text::PREVIEW_DONT_SEND;
        }
        Dialog::Test { .. } => {
            let line_text = "Purge will ask for the service's model list. The request body is empty (0 bytes). No leftover list or question is included.";
            let h =
                ui.p.paragraph(Face::Ui, 13.0, body.x, body.y, body.w, line_text, pal.text);
            ui.reg(
                id("AssistTestPreview"),
                Rect::new(body.x, body.y, body.w, h),
                Role::Text,
                line_text,
                false,
            );
            buttons.push((PRIMARY, text::PREVIEW_SEND, Style::Accent, None, true));
            close = text::PREVIEW_DONT_SEND;
        }
        Dialog::Outbox => {
            if let Some(entry) = a.entry.and_then(|i| a.entries.get(i)) {
                let label = format!(
                    "{} · {} · {} · {} bytes",
                    entry.time,
                    entry.service,
                    entry.model,
                    entry.body.len()
                );
                line(
                    ui,
                    id("OutboxEntryText"),
                    Rect::new(body.x, body.y, body.w, 22.0),
                    &label,
                );
                body.y += 26.0;
                body.h -= 26.0;
                exact_text(ui, v, body, &entry.body);
                buttons.push((
                    id("OutboxBack"),
                    "Back to requests",
                    Style::Standard,
                    None,
                    true,
                ));
                buttons.push((id("AssistCopyBody"), "Copy text", Style::Subtle, None, true));
            } else {
                ui.reg(
                    id("OutboxList"),
                    body,
                    Role::Text,
                    "Assistant requests, newest first",
                    false,
                );
                if a.entries.is_empty() {
                    line(
                        ui,
                        id("OutboxEmpty"),
                        Rect::new(body.x, body.y, body.w, 24.0),
                        a.message
                            .as_deref()
                            .unwrap_or("There are no requests in the outbox."),
                    );
                } else {
                    v.modal_area = body;
                    v.modal_height = ROW * a.entries.len() as f32;
                    let off = v
                        .modal
                        .offset(ui.cx.anim(), "assist-modal", v.modal_height, body.h);
                    let old = ui.clip(body);
                    for (i, entry) in a.entries.iter().enumerate() {
                        let row = Rect::new(
                            body.x,
                            body.y + i as f32 * ROW - off,
                            body.w - 13.0,
                            BUTTON_H,
                        );
                        if let Some(hit) = within(row, body) {
                            ui.button(
                                Id("OutboxEntry", i as u32 + 1),
                                hit,
                                &format!(
                                    "{} · {} · {} · {} bytes",
                                    entry.time,
                                    entry.service,
                                    entry.model,
                                    entry.body.len()
                                ),
                                Style::Standard,
                                None,
                                true,
                            );
                        }
                    }
                    ui.p.restore(old);
                    bar(ui, body, v.modal_height, off);
                }
                buttons.push((
                    id("ClearOutboxButton"),
                    "Clear outbox",
                    Style::Standard,
                    None,
                    !a.entries.is_empty(),
                ));
            }
        }
        Dialog::ClearOutbox => {
            line(
                ui,
                id("DialogText"),
                Rect::new(body.x, body.y, body.w, 24.0),
                "This removes Purge's local copies of the requests.",
            );
            buttons.push((PRIMARY, "Clear outbox", Style::Accent, None, true));
            close = text::CONSENT_NOT_NOW;
        }
    }
    buttons.insert(0, (CLOSE, close, Style::Standard, None, true));
    ui.buttons_right(
        o.card.right() - 24.0,
        o.footer.cy() - BUTTON_H / 2.0,
        &buttons,
    );
    super::close_dialog(ui, o);
}

fn exact_text(ui: &mut Ui, v: &mut AssistView, area: Rect, exact: &str) {
    if v.body_source != exact {
        // HTTP JSON is usually one long line. Give LongText bounded paragraphs to shape;
        // only the layout sees these wrapping breaks. UIA, copy and Send use the original.
        let mut display = String::with_capacity(exact.len());
        let mut line = 0;
        for c in exact.chars() {
            if line >= 4096 && c != '\n' {
                display.push('\n');
                line = 0;
            }
            display.push(c);
            line = if c == '\n' { 0 } else { line + c.len_utf8() };
        }
        v.body.set_text(&display);
        v.body_source.clear();
        v.body_source.push_str(exact);
    }
    v.modal_area = area;
    let offset = v
        .modal
        .offset(ui.cx.anim(), "assist-modal", v.modal_height, area.h);
    let frame = v.long.frame(
        ui.p,
        &ui.pal,
        area.w - 20.0,
        Face::Mono,
        12.0,
        &v.body,
        f64::from(offset),
        f64::from(area.h),
    );
    v.modal_height = frame.height as f32;
    let old = ui.clip(area);
    ui.p.fill(area, ui.pal.field);
    v.long.draw(
        ui.p,
        &ui.pal,
        Rect::new(
            area.x + 6.0,
            area.y - frame.top as f32,
            area.w - 20.0,
            v.modal_height,
        ),
        Face::Mono,
        12.0,
        &v.body,
        false,
    );
    ui.p.restore(old);
    ui.reg(BODY, area, Role::Text, exact, true);
    bar(ui, area, v.modal_height, frame.top as f32);
}
