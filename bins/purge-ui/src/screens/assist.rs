//! The Assistant card, the Leftovers pane and its private request/outbox dialogs.

mod services;

pub use services::{
    CARD_INSET, PROVIDERS, ProviderChoice, picker_choice, picker_matches, settings, settings_height,
};

use mdshared_ui::gfx::{Face, Rect, Wrap};
use mdshared_ui::glyph;
use mdshared_ui::scroll::SmoothScroll;
use mdshared_ui::seltext::{LongText, SelectableText};
use mdshared_ui::textarea::{Area, AreaColors, InputArea, TabKey, TextArea};
use mdshared_ui::textfield::{FieldArea, FieldColors, FieldHit, FieldInput, TextField};
use purge_ui_model::assist::{Card, MAX_QUESTION_CHARS, PaneState, Reach, text};

use crate::bars::Pane;
use crate::link::assist::{AssistantUi, Dialog};
use crate::model::Model;
use crate::ui::{BUTTON_H, Id, Key, Role, Style, Tone, Ui, id};
use crate::view::{EDIT_LABELS, View};

const ROW: f32 = 42.0;
const PROMPT_H: f32 = 50.0;
const MODAL_SCROLL: &str = "assist-modal";

fn within(a: Rect, b: Rect) -> Option<Rect> {
    let hit = crate::ui::within(a, b);
    (hit.w > 0.0 && hit.h > 0.0).then_some(hit)
}
pub const PROMPT: Id = id("AssistPromptField");
pub const ADDRESS: Id = id("AssistAddressField");
pub const MODEL: Id = id("AssistModelBox");
pub const KEY: Id = id("AssistKeyField");
pub const NAME: Id = id("AssistServiceNameField");
pub const PICKER: Id = id("AssistPickerQuery");
pub const ITEM_PROMPT: Id = id("AssistItemQuestion");
pub const MODEL_TIMER: &str = "assist-model-combo";
pub const PRIMARY: Id = id("DialogPrimaryButton");
pub const CLOSE: Id = id("DialogCloseButton");
pub const BODY: Id = id("AssistPreviewText");
pub type ExeReply = Result<Option<std::path::PathBuf>, &'static str>;

pub struct Edit {
    pub id: Id,
    pub timer: &'static str,
    pub field: TextField,
    pub input: FieldInput,
    pub area: Option<FieldArea>,
    pub key_area: Option<FieldArea>,
    pub ime_caret: Option<Rect>,
}

pub struct PromptEdit {
    pub id: Id,
    pub field: TextArea,
    pub area: Option<InputArea>,
    pub ime_caret: Option<Rect>,
}

#[derive(Clone, Copy, PartialEq)]
pub struct BodyArea {
    pub control: Id,
    pub text: Rect,
    pub hit: Rect,
    pub face: Face,
    pub size: f32,
    pub offset: f32,
}

impl BodyArea {
    fn in_client(mut self, p: &mdshared_ui::gfx::Painter<'_>) -> Self {
        self.text = super::client_rect(p, self.text);
        self.hit = super::client_rect(p, self.hit);
        self
    }
}

#[cfg(test)]
#[test]
fn body_input_uses_the_painted_origin() {
    use mdshared_text::Bitmap;
    use mdshared_ui::gfx::{Gfx, Painter};

    let mut bitmap = Bitmap::new(1, 1);
    let mut gfx = Gfx::new();
    let mut painter = Painter::new(&mut bitmap, &mut gfx, 1.5);
    painter.offset(4.0, 18.0);
    let body = BodyArea {
        control: id("AssistAnswerBody"),
        text: Rect::new(40.0, 30.0, 300.0, 160.0),
        hit: Rect::new(36.0, 50.0, 304.0, 140.0),
        face: Face::Ui,
        size: 13.0,
        offset: 75.0,
    }
    .in_client(&painter);
    assert_eq!(body.text, Rect::new(44.0, 48.0, 300.0, 160.0));
    assert_eq!(body.hit, Rect::new(40.0, 68.0, 304.0, 140.0));
    assert_eq!(body.offset, 75.0);
}

pub struct AssistView {
    pub edits: [Edit; 4],
    pub prompts: [PromptEdit; 2],
    pub cards: SmoothScroll,
    pub cards_area: Rect,
    pub cards_height: f32,
    pub modal: SmoothScroll,
    pub modal_area: Rect,
    pub modal_height: f32,
    pub reveal_settings: bool,
    pub show_exact: bool,
    pub copy_warning: Option<&'static str>,
    pub service_browse: Option<std::sync::mpsc::Receiver<ExeReply>>,
    pub model_combo: mdshared_ui::combo::ComboBox,
    pub model_input: FieldInput,
    pub model_area: Rect,
    pub model_ime_caret: Option<Rect>,
    pub body: SelectableText,
    pub long: LongText,
    pub body_area: Option<BodyArea>,
    pub painted_service_history: Option<purge_ui_model::assist::settings::ServiceSettingsIdentity>,
    pub body_drag: bool,
    pub body_edge: mdshared_ui::dnd::AutoScroll,
}

impl Default for AssistView {
    fn default() -> Self {
        let edits = [
            (ADDRESS, "assist-address"),
            (KEY, "assist-key"),
            (NAME, "assist-name"),
            (PICKER, "assist-picker"),
        ]
        .map(|(id, timer)| {
            let mut field = TextField::new();
            if id == KEY {
                // TK-26 wipes the field's released storage. Enable it before entering a key.
                field.set_secret(true);
            }
            if id != KEY {
                field.set_undo(true);
            }
            Edit {
                id,
                timer,
                field,
                input: FieldInput::new()
                    .undo_rows(id != KEY)
                    .labels(EDIT_LABELS)
                    .timer_name(timer),
                area: None,
                key_area: None,
                ime_caret: None,
            }
        });
        let model_combo = mdshared_ui::combo::ComboBox::new(Vec::<String>::new())
            .with_placeholder("Model ID")
            .with_undo();
        Self {
            edits,
            prompts: [(PROMPT, "assist-prompt"), (ITEM_PROMPT, "assist-item")].map(
                |(id, timer)| PromptEdit {
                    id,
                    field: TextArea::new()
                        .wrap(true)
                        .tab_key(TabKey::MoveFocus)
                        .labels(EDIT_LABELS)
                        .timer_name(timer),
                    area: None,
                    ime_caret: None,
                },
            ),
            cards: SmoothScroll::new(),
            cards_area: Rect::default(),
            cards_height: 0.0,
            modal: SmoothScroll::new(),
            modal_area: Rect::default(),
            modal_height: 0.0,
            reveal_settings: false,
            show_exact: false,
            copy_warning: None,
            service_browse: None,
            model_combo,
            model_input: FieldInput::new()
                .undo_rows(true)
                .labels(EDIT_LABELS)
                .timer_name(MODEL_TIMER),
            model_area: Rect::default(),
            model_ime_caret: None,
            body: SelectableText::new().with_windowed_wrap(),
            long: LongText::new(),
            body_area: None,
            painted_service_history: None,
            body_drag: false,
            body_edge: Default::default(),
        }
    }
}

impl AssistView {
    fn edit_index(id: Id) -> usize {
        match id {
            ADDRESS => 0,
            KEY => 1,
            NAME => 2,
            PICKER => 3,
            _ => unreachable!("not an assistant service field"),
        }
    }

    pub fn edit(&mut self, id: Id) -> &mut Edit {
        &mut self.edits[Self::edit_index(id)]
    }

    pub fn prompt(&mut self, id: Id) -> &mut PromptEdit {
        &mut self.prompts[usize::from(id == ITEM_PROMPT)]
    }

    pub fn text(&self, id: Id) -> &str {
        match id {
            MODEL => self.model_combo.text(),
            PROMPT | ITEM_PROMPT => self.prompts[usize::from(id == ITEM_PROMPT)].field.text(),
            _ => self.edits[Self::edit_index(id)].field.text(),
        }
    }

    pub fn cancel(&mut self) -> bool {
        let mut ended = self.model_combo.focus_lost() | self.model_input.cancel();
        for edit in &mut self.edits {
            ended |= edit.input.is_dragging() | edit.input.cancel();
        }
        for prompt in &mut self.prompts {
            ended |= prompt.field.is_dragging() | prompt.field.cancel();
        }
        ended
    }

    pub fn clipboard_result(&mut self, copied: bool) {
        self.copy_warning = if copied {
            None
        } else if self.copy_warning == Some("Purge could not copy the text.") {
            Some("Still could not copy.")
        } else {
            Some("Purge could not copy the text.")
        };
    }

    pub fn reset_modal(&mut self) {
        self.release_body();
        self.body_area = None;
        self.copy_warning = None;
        self.modal = SmoothScroll::new();
        self.modal_area = Rect::default();
        self.modal_height = 0.0;
        self.body.set_text("");
        self.show_exact = false;
    }

    pub fn release_body(&mut self) -> bool {
        self.body.release();
        self.body_edge.stop();
        std::mem::take(&mut self.body_drag)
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
    let pal = ui.pal;
    let focused = ui.focus.is_focused(edit.id) && ui.cx.focused();
    // The key is never exported through UIA, including while it is being edited.
    ui.reg(
        edit.id,
        r,
        Role::Edit(if edit.field.is_secret() {
            String::new()
        } else {
            edit.field.text().to_owned()
        }),
        label,
        true,
    );
    let area = Rect::new(r.x + 10.0, r.y + 1.0, r.w - 20.0, r.h - 2.0);
    let text = FieldHit {
        area,
        face: Face::Ui,
        size: 13.0,
        scale: ui.p.scale,
    };
    edit.key_area = Some(FieldArea::new(r, text));
    let Some(hit) = within(r, viewport) else {
        return;
    };
    ui.p.frame(
        r,
        5.0,
        pal.field,
        if focused { pal.accent } else { pal.popup_line },
    );
    edit.area = Some(FieldArea::new(hit, text));
    let active = focused && ui.cx.focused();
    let caret_on = edit
        .field
        .blink_caret(ui.cx.anim(), (edit.id, "caret"), blink, active);
    let caret = edit.field.draw_highlighted(
        ui.p,
        area,
        Face::Ui,
        13.0,
        &FieldColors {
            text: pal.text,
            placeholder: pal.muted,
            selection: pal.selection,
            caret: pal.text,
        },
        mdshared_ui::tokens::highlight_pair(&pal, ui.hc),
        label,
        focused,
        caret_on,
    );
    edit.ime_caret = within(caret, hit).map(|r| super::client_rect(ui.p, r));
    ui.ring(edit.id, r, 5.0);
}

fn prompt_field(
    ui: &mut Ui,
    edit: &mut PromptEdit,
    r: Rect,
    viewport: Rect,
    label: &str,
    blink: Option<std::time::Duration>,
) {
    if ui.measuring_body {
        return;
    }
    let pal = ui.pal;
    let focused = ui.focus.is_focused(edit.id);
    if !focused {
        edit.field.set_preedit(None);
    }
    let layout = Area::new(
        Rect::new(r.x + 1.0, r.y + 1.0, r.w - 2.0, r.h - 2.0),
        Face::Ui,
        13.0,
        ui.p.scale,
    );
    let input = layout.with_hit_clip(viewport);
    edit.area = Some(input);
    edit.ime_caret = None;
    ui.reg(
        edit.id,
        r,
        Role::Edit(edit.field.text().to_owned()),
        label,
        true,
    );
    if within(r, viewport).is_none() {
        return;
    }
    let active = focused && ui.cx.focused();
    let old = ui.clip(viewport);
    ui.p.frame(
        r,
        5.0,
        pal.field,
        if active { pal.accent } else { pal.popup_line },
    );
    edit.field.set_placeholder(label);
    let caret_on = edit
        .field
        .blink_caret(ui.cx.anim(), (edit.id, "caret"), blink, active);
    let highlight = mdshared_ui::tokens::highlight_pair(&pal, ui.hc);
    let caret = edit.field.draw_highlighted(
        ui.p,
        layout,
        &AreaColors::from_palette(&pal),
        highlight,
        active,
        caret_on,
    );
    if focused {
        edit.ime_caret = caret.and_then(|caret| input.visible_caret(caret));
    }
    let hot = ui.hot(edit.id);
    edit.field.draw_bars(ui.p, &pal, layout, hot);
    ui.ring(edit.id, r, 5.0);
    ui.p.restore(old);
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

fn wrapped(
    ui: &mut Ui,
    control: Id,
    r: Rect,
    value: &str,
    size: f32,
    ink: mdshared_ui::gfx::Rgb,
) -> f32 {
    let h =
        ui.p.paragraph_wrapped(Face::Ui, size, r.x, r.y, r.w, value, ink, Wrap::Anywhere);
    ui.reg(
        control,
        Rect::new(r.x, r.y, r.w, h),
        Role::Text,
        value,
        false,
    );
    h + 8.0
}

fn busy(a: &AssistantUi) -> bool {
    a.testing
        || a.refreshing
        || a.pane.broker_busy()
        || matches!(
            a.pane.state(&a.settings),
            PaneState::Waiting | PaneState::Preview
        )
}

fn question_capacity(used: usize) -> String {
    if let Some(left) = MAX_QUESTION_CHARS.checked_sub(used) {
        format!("{left} characters left")
    } else {
        format!("Shorten by {} characters", used - MAX_QUESTION_CHARS)
    }
}

pub fn matching_scan(m: &Model, program: &purge_model::ProgramId) -> bool {
    let l = &m.flow.leftovers;
    l.program_id() == Some(program)
        && l.scan().is_some()
        && l.phase() == purge_ui_model::leftovers::LeftoversPhase::Review
}

pub fn open_program_scan(m: &Model) -> Option<&str> {
    let l = &m.flow.leftovers;
    let id = l.program_id()?;
    (matching_scan(m, id)
        && m.assist
            .ready()
            .is_some_and(|r| r.reach != Reach::OutsideClient))
    .then(|| l.program_name())
}

pub fn program_question(ui: &mut Ui, m: &Model, v: &mut View, r: Rect, viewport: Rect) -> f32 {
    let used = v.assist.text(PROMPT).chars().count();
    prompt_field(
        ui,
        v.assist.prompt(PROMPT),
        Rect::new(r.x, r.y, r.w, PROMPT_H),
        viewport,
        "Question",
        v.blink,
    );
    let y = r.y + PROMPT_H + 6.0;
    let height = wrapped(
        ui,
        id("AssistProgramCapacity"),
        Rect::new(r.x, y, r.w, 0.0),
        &question_capacity(used),
        12.0,
        ui.pal.muted,
    );
    let label = "Review request";
    let bw = ui.button_w(label, Some(glyph::SEND));
    ui.button(
        id("AssistSendButton"),
        Rect::new(r.x, y + height, bw, BUTTON_H),
        label,
        Style::Standard,
        Some(glyph::SEND),
        used <= MAX_QUESTION_CHARS && !busy(&m.assist) && !v.assist.text(PROMPT).trim().is_empty(),
    );
    y + height + ROW - r.y
}

pub fn ask_item(ui: &mut Ui, m: &Model, v: &mut View, area: Rect, viewport: Rect) -> f32 {
    let a = &m.assist;
    let Some(candidate) = m.flow.leftovers.selected() else {
        return 0.0;
    };
    if a.ready().is_none_or(|r| r.reach == Reach::OutsideClient) {
        return 0.0;
    }
    let Rect { x, mut y, w, .. } = area;
    let item = m
        .flow
        .leftovers
        .item(candidate)
        .map_or("this item", |item| &item.display_name);
    let name = format!("Ask about {item}");
    y += wrapped(ui, id("AssistItemHeading"), area, &name, 14.0, ui.pal.text);
    if a.item_question.as_ref() != Some(candidate) {
        let control = id("DAskButton");
        let width = ui.button_w("Write a question", Some(glyph::SPARK));
        ui.button(
            control,
            Rect::new(x, y, width, BUTTON_H),
            "Write a question",
            Style::Standard,
            Some(glyph::SPARK),
            !busy(a),
        );
        ui.key(control, Key::Candidate(*candidate));
        return y + ROW - area.y;
    }
    if a.pane.view().is_none() {
        let state = a.pane.state(&a.settings);
        let message = if let PaneState::Failed(reason) = state {
            reason.text()
        } else {
            "Checking which items can be shared…".into()
        };
        y += wrapped(
            ui,
            id("AssistItemScope"),
            Rect::new(x, y, w, 0.0),
            &message,
            12.0,
            ui.pal.muted,
        );
        if matches!(a.pane.state(&a.settings), PaneState::Failed(_)) {
            let control = id("DAskButton");
            button(ui, control, x, y, "Retry", false, !busy(a));
            ui.key(control, Key::Candidate(*candidate));
            y += ROW;
        }
        return y - area.y;
    }
    if a.pane.view_id(candidate).is_none() {
        y += wrapped(
            ui,
            id("AssistItemScope"),
            Rect::new(x, y, w, 0.0),
            "This item is outside the shared scan.",
            12.0,
            ui.pal.muted,
        );
        button(
            ui,
            id("AssistAskScan"),
            x,
            y,
            "Ask about this scan",
            false,
            !busy(a),
        );
        return y + ROW - area.y;
    }
    y += wrapped(
        ui,
        id("AssistItemScope"),
        Rect::new(x, y, w, 0.0),
        "About this item · shares this scan",
        12.0,
        ui.pal.muted,
    );
    prompt_field(
        ui,
        v.assist.prompt(ITEM_PROMPT),
        Rect::new(x, y, w, PROMPT_H),
        viewport,
        "Question (optional)",
        v.blink,
    );
    y += PROMPT_H + 4.0;
    let used = v.assist.text(ITEM_PROMPT).chars().count();
    let cap = MAX_QUESTION_CHARS;
    y += wrapped(
        ui,
        id("AssistItemCapacity"),
        Rect::new(x, y, w, 0.0),
        &format!(
            "{} · leave blank for an explanation",
            question_capacity(used)
        ),
        12.0,
        ui.pal.muted,
    );
    button(
        ui,
        id("AssistItemReview"),
        x,
        y,
        "Review request",
        false,
        used <= cap && !busy(a),
    );
    y + ROW - area.y
}

pub fn tabs(ui: &mut Ui, r: Rect, evidence: bool) {
    for (i, (control, label, selected)) in [
        (id("AssistEvidenceTab"), "Evidence", evidence),
        (id("AssistResultsTab"), "Assistant", !evidence),
    ]
    .into_iter()
    .enumerate()
    {
        let w = r.w / 2.0;
        ui.button(
            control,
            Rect::new(r.x + i as f32 * w, r.y, w - 4.0, BUTTON_H),
            label,
            if selected {
                Style::Accent
            } else {
                Style::Standard
            },
            None,
            true,
        );
        if let Some(c) = ui.ctls.last_mut() {
            c.role = Role::Tab(selected);
        }
    }
}

pub fn pane(ui: &mut Ui, m: &Model, v: &mut View, r: Rect) {
    let a = &m.assist;
    let state = a.pane.state(&a.settings);
    let (_, chip) = purge_ui_model::assist::AssistPane::head(&a.settings);
    let head = format!("Assistant for {}", m.flow.leftovers.program_name());
    let outside = a.ready().is_some_and(|r| r.reach == Reach::OutsideClient);
    let clip = ui.clip(r);
    ui.card(r);
    ui.reg(id("AssistantPane"), r, Role::Text, &head, false);
    let x = r.x + 14.0;
    let w = r.w - 28.0;
    let mut y = r.y + 12.0;
    y += wrapped(
        ui,
        id("AssistHeadText"),
        Rect::new(x, y, w, 0.0),
        &head,
        15.0,
        ui.pal.text,
    );
    if let Some(chip) = chip {
        let cw = ui.chip(x, y + 10.0, chip, Tone::Outline);
        ui.reg(
            id("AssistPrivacyChip"),
            Rect::new(x, y, cw, 20.0),
            Role::Text,
            chip,
            false,
        );
        if !outside && let Some(e) = a.settings.active() {
            let model = if e.model.is_empty() {
                text::DEFAULT_MODEL
            } else {
                &e.model
            };
            y += wrapped(
                ui,
                id("AssistModelText"),
                Rect::new(x + cw + 8.0, y + 2.0, (w - cw - 8.0).max(1.0), 0.0),
                &format!("{} · {model}", e.name),
                12.0,
                ui.pal.muted,
            )
            .max(24.0);
        } else {
            y += 24.0;
        }
    }
    let mut bx = x;
    for (control, label) in [
        (id("AssistOpenSettings"), "Settings"),
        (id("AssistOutboxLink"), "Request history"),
    ] {
        let width = ui.small_button_w(label, None);
        ui.button(
            control,
            Rect::new(bx, y, width, 26.0),
            label,
            Style::Subtle,
            None,
            true,
        );
        bx += width + 8.0;
    }
    y += 31.0;
    let ready = !a.testing
        && matches!(
            state,
            PaneState::Idle | PaneState::Done | PaneState::Failed(_)
        )
        && !a.pane.broker_busy()
        && !a.refreshing;
    let stop = a.can_stop_probe || (matches!(state, PaneState::Waiting) && !a.pane.broker_busy());
    if outside {
        button(
            ui,
            id("CopyMcpConfigButton"),
            x,
            y,
            text::COPY_MCP_CONFIG,
            false,
            true,
        );
        y += ROW;
    } else if stop {
        button(
            ui,
            id("AssistStopButton"),
            x,
            y,
            if a.can_stop_probe {
                "Stop checks"
            } else {
                text::STOP_BUTTON
            },
            false,
            true,
        );
        y += ROW;
    } else if state != PaneState::NotSetUp {
        let review = "Review uncertain items";
        let look = "Suggest places to check";
        let rw = ui.small_button_w(review, None);
        let lw = ui.small_button_w(look, None);
        ui.button(
            id("AssistReviewButton"),
            Rect::new(x, y, rw, 26.0),
            review,
            Style::Standard,
            None,
            ready,
        );
        let bx = if rw + 6.0 + lw <= w {
            x + rw + 6.0
        } else {
            y += 31.0;
            x
        };
        ui.button(
            id("AssistLookButton"),
            Rect::new(bx, y, lw, 26.0),
            look,
            Style::Standard,
            None,
            ready,
        );
        y += 33.0;
    }
    let status = if outside {
        let connection = if a.mcp_unavailable {
            text::MCP_UNAVAILABLE
        } else if a.mcp_connected {
            text::CLIENT_CONNECTED
        } else {
            text::NO_CLIENT
        };
        let permission = a
            .mcp_last_share
            .as_deref()
            .unwrap_or("Waiting for scan permission");
        let message = a.message.as_deref().filter(|m| {
            [
                text::MCP_COPIED,
                text::MCP_COPY_FAILED,
                text::MCP_EXE_MISSING,
            ]
            .contains(m)
        });
        format!(
            "{connection}\nPaste the configuration into your client’s MCP settings and reconnect. You approve each scan revision. The client controls onward sharing.\n{permission}{}",
            message.map_or_else(String::new, |line| format!("\n{line}"))
        )
    } else if a.results.is_empty() {
        a.pane.state_text(&a.settings)
    } else {
        String::new()
    };
    // Availability is a pane-wide status and stays above the scrollable requests.
    let pane_status = if state == PaneState::NotSetUp {
        Some(text::NOT_SET_UP)
    } else if a.refreshing || a.pane.broker_busy() {
        Some(text::WAITING_ENGINE)
    } else {
        None
    };
    let status = if let Some(message) = pane_status.filter(|_| !outside) {
        y += result_text(ui, id("AssistStateText"), x, y, w, message, Role::Live) + 7.0;
        ""
    } else {
        &status
    };
    let foot = r.bottom() - if outside { 14.0 } else { PROMPT_H + 45.0 };
    let cards = Rect::new(x, y, w, (foot - y - 6.0).max(0.0));
    request_results(ui, m, &mut v.assist, cards, status);
    if outside {
        ui.p.restore(clip);
        return;
    }
    let used = v.assist.text(PROMPT).chars().count();
    let room = format!("This scan · {}", question_capacity(used));
    wrapped(
        ui,
        id("AssistQuestionScope"),
        Rect::new(x, foot, w, 0.0),
        &room,
        12.0,
        ui.pal.muted,
    );
    let foot = foot + 23.0;
    let aw = ui.button_w("Review request", None);
    prompt_field(
        ui,
        v.assist.prompt(PROMPT),
        Rect::new(x, foot, w - aw - 7.0, PROMPT_H),
        r,
        text::PROMPT_PLACEHOLDER,
        v.blink,
    );
    button(
        ui,
        id("AssistSendButton"),
        x + w - aw,
        foot,
        "Review request",
        false,
        ready && used <= MAX_QUESTION_CHARS && !v.assist.text(PROMPT).trim().is_empty(),
    );
    ui.p.restore(clip);
}

struct ResultPart {
    index: usize,
    label: String,
    height: f32,
    links: Vec<purge_rpc::methods::CandidateRef>,
    tick: bool,
    answer: bool,
}

fn result_part(ui: &mut Ui, m: &Model, index: usize, width: f32) -> ResultPart {
    let a = &m.assist;
    let card = &a.pane.cards()[index];
    let links = match card {
        Card::Opinion {
            windows,
            app,
            other_app,
            unsure,
            ..
        } => windows
            .iter()
            .chain(app)
            .chain(other_app)
            .chain(unsure)
            .copied()
            .collect(),
        Card::Warning { id, .. } => vec![*id],
        Card::Suggestion { .. } => a.suggested_items.get(&index).copied().into_iter().collect(),
        _ => Vec::new(),
    };
    let label = match card {
        Card::Suggestion { place, .. } if a.probe_lines.contains_key(&index) => {
            text::suggestion(place, &a.probe_lines[&index])
        }
        Card::Answer { lines, truncated } => {
            let answer = lines.join("\n");
            let excerpt: String = answer.chars().take(180).collect();
            let more = if excerpt.len() < answer.len() {
                "…"
            } else {
                ""
            };
            let limit = if *truncated { text::ANSWER_LIMIT } else { "" };
            format!("{}\n{excerpt}{more}\n{limit}", text::ANSWER_LABEL)
                .trim_end()
                .to_owned()
        }
        _ => card.text(),
    };
    let tick = matches!(card, Card::Warning { id, .. } if card.can_tick_again()
        && m.flow.leftovers.assist_can_retick(id));
    let answer = matches!(card, Card::Answer { .. });
    let height = result_text_height(ui, width, &label)
        + (links.len() + usize::from(tick) + usize::from(answer)) as f32 * (BUTTON_H + 4.0)
        + 8.0;
    ResultPart {
        index,
        label,
        height,
        links,
        tick,
        answer,
    }
}

fn result_text_height(ui: &mut Ui, width: f32, label: &str) -> f32 {
    ui.p.paragraph_height_wrapped(Face::Ui, 13.0, width, label, Wrap::Anywhere)
}

fn request_stage(result: &crate::link::assist::RequestResult, cards: &[Card]) -> String {
    use crate::link::assist::RequestStage;
    use purge_ui_model::assist::SuggestionVerdict;
    match &result.stage {
        RequestStage::Preparing => "Preparing request".into(),
        RequestStage::Waiting => format!("Waiting for {}", result.service),
        RequestStage::Stopped if result.attempt.get().is_some() => {
            "Stopped · the service may have received the request. Purge applied no changes.".into()
        }
        RequestStage::Stopped => "Stopped · no results were applied.".into(),
        RequestStage::Failed(reason) => reason.text(),
        RequestStage::Answered => {
            let cards = &cards[result.cards.clone()];
            if cards.iter().any(|card| {
                matches!(
                    card,
                    Card::Suggestion {
                        verdict: SuggestionVerdict::Checking,
                        ..
                    } | Card::Opinion { settled: false, .. }
                )
            }) {
                return "Response received · Purge is checking suggested places and opinions"
                    .into();
            }
            let unticked = cards
                .iter()
                .filter(|card| {
                    matches!(
                        card,
                        Card::Warning {
                            state: purge_ui_model::assist::WarningState::Unticked,
                            ..
                        }
                    )
                })
                .count();
            let added = cards
                .iter()
                .filter(|card| {
                    matches!(
                        card,
                        Card::Suggestion {
                            verdict: SuggestionVerdict::Added,
                            ..
                        }
                    )
                })
                .count();
            let refused = cards
                .iter()
                .filter(|card| {
                    matches!(
                        card,
                        Card::Suggestion {
                            verdict: SuggestionVerdict::Refused,
                            ..
                        }
                    )
                })
                .count();
            let mut effects = Vec::new();
            if unticked > 0 {
                effects.push(format!("{unticked} unticked"));
            }
            if added > 0 {
                effects.push(format!("{added} added unchecked"));
            }
            if refused > 0 {
                effects.push(format!("{refused} refused"));
            }
            if cards.iter().any(|card| {
                matches!(
                    card,
                    Card::Suggestion {
                        verdict: SuggestionVerdict::Stopped,
                        ..
                    }
                )
            }) {
                effects.push("Checks stopped".into());
            }
            if effects.is_empty() {
                if cards.iter().any(|card| matches!(card, Card::Answer { .. })) {
                    return "Answer only · selection unchanged".into();
                }
                return "Response available · selection unchanged".into();
            }
            format!("Response available · {}", effects.join(" · "))
        }
    }
}

fn request_results(ui: &mut Ui, m: &Model, v: &mut AssistView, area: Rect, status: &str) {
    use crate::link::assist::RequestStage;
    let a = &m.assist;
    let width = (area.w - 28.0).max(1.0);
    let cards = a.pane.cards();
    let status_height = if status.is_empty() {
        0.0
    } else {
        result_text_height(ui, width, status) + 10.0
    };
    let mut total = status_height;
    let groups: Vec<_> = a
        .results
        .iter()
        .enumerate()
        .rev()
        .map(|(index, result)| {
            let title = if let Some(question) = &result.question {
                format!("{}\n{}", result.task, question)
            } else {
                result.task.clone()
            };
            let mut route = vec![
                result.service.as_str(),
                result.model.as_str(),
                result.time.as_str(),
            ];
            route.retain(|part| !part.is_empty());
            let mut route = route.join(" · ");
            if !result.destination.is_empty() && !a.sample {
                route.push('\n');
                route.push_str(&result.destination);
            }
            let stage = request_stage(result, cards);
            let parts: Vec<_> = result
                .cards
                .clone()
                .map(|i| result_part(ui, m, i, width))
                .collect();
            let retry = result.retry.is_some()
                && matches!(
                    result.stage,
                    RequestStage::Failed(_) | RequestStage::Stopped
                )
                && a.ready().is_some_and(|r| r.reach != Reach::OutsideClient)
                && !a.refreshing
                && !a.testing
                && !a.pane.broker_busy()
                && !matches!(
                    a.pane.state(&a.settings),
                    PaneState::Waiting | PaneState::Preview
                );
            let history = result.attempt.get().is_some();
            let settings = matches!(result.stage, RequestStage::Failed(_));
            let height = [&title, &route, &stage]
                .into_iter()
                .map(|line| result_text_height(ui, width, line) + 5.0)
                .sum::<f32>()
                + parts.iter().map(|part| part.height).sum::<f32>()
                + (usize::from(retry) + usize::from(history) + usize::from(settings)) as f32
                    * (BUTTON_H + 4.0)
                + 16.0;
            total += height + 6.0;
            (
                index, title, route, stage, parts, retry, history, settings, height,
            )
        })
        .collect();
    let orphaned: Vec<_> = (0..cards.len())
        .rev()
        .filter(|i| !a.results.iter().any(|group| group.cards.contains(i)))
        .map(|i| result_part(ui, m, i, width))
        .collect();
    total += orphaned.iter().map(|part| part.height).sum::<f32>();
    v.cards_area = area;
    v.cards_height = total;
    let off = v.cards.offset(ui.cx.anim(), "assist-cards", total, area.h);
    let old = ui.clip(area);
    let viewport = id("AssistCardsViewport");
    let list = format!("Assistant requests for {}", m.flow.leftovers.program_name());
    ui.reg(
        viewport,
        area,
        Role::Text,
        &list,
        total > area.h && area.h > 0.0,
    );
    ui.ring(viewport, area, 4.0);
    let first = ui.ctls.len();
    let mut y = area.y - off;
    if !status.is_empty() {
        result_text(
            ui,
            id("AssistStateText"),
            area.x,
            y,
            width,
            status,
            Role::Live,
        );
        y += status_height;
    }
    let x = area.x + 10.0;
    for part in orphaned {
        paint_result_part(ui, m, x, y, width, &part);
        y += part.height;
    }
    for (index, title, route, stage, parts, retry, history, settings, height) in groups {
        let row = Rect::new(area.x, y, area.w - 8.0, height);
        ui.card(row);
        let n = index as u32 + 1;
        let mut cy = y + 8.0;
        cy += result_text(
            ui,
            Id("AssistRequestTitle", n),
            x,
            cy,
            width,
            &title,
            Role::Text,
        ) + 5.0;
        cy += result_text(
            ui,
            Id("AssistRequestRoute", n),
            x,
            cy,
            width,
            &route,
            Role::Text,
        ) + 5.0;
        cy += result_text(
            ui,
            Id("AssistRequestStage", n),
            x,
            cy,
            width,
            &stage,
            if index + 1 == a.results.len() {
                Role::Live
            } else {
                Role::Text
            },
        ) + 5.0;
        for part in &parts {
            paint_result_part(ui, m, x, cy, width, part);
            cy += part.height;
        }
        for (show, control, label) in [
            (
                retry,
                Id("AssistRetry", n),
                if a.results[index].question.is_some() {
                    "Edit and retry"
                } else {
                    "Review again…"
                },
            ),
            (
                settings,
                Id("AssistFailureSettings", n),
                "Open assistant settings",
            ),
            (
                history,
                Id("AssistResultHistory", n),
                "View request history entry",
            ),
        ] {
            if show {
                button(ui, control, x, cy, label, false, true);
                cy += BUTTON_H + 4.0;
            }
        }
        y += height + 6.0;
    }
    ui.p.restore(old);
    super::reveal_ringed(ui, first, area, off, &mut v.cards, total);
    for c in &mut ui.ctls[first..] {
        c.rect = crate::ui::within(c.rect, area);
    }
    bar(ui, Pane::AssistCards, area, total, off);
}

fn result_text(ui: &mut Ui, control: Id, x: f32, y: f32, w: f32, text: &str, role: Role) -> f32 {
    let h =
        ui.p.paragraph_wrapped(Face::Ui, 13.0, x, y, w, text, ui.pal.text, Wrap::Anywhere);
    ui.reg(control, Rect::new(x, y, w, h), role, text, false);
    h
}

fn paint_result_part(ui: &mut Ui, m: &Model, x: f32, y: f32, w: f32, part: &ResultPart) {
    let n = part.index as u32 + 1;
    let mut by = y + result_text(ui, Id("AssistCard", n), x, y, w, &part.label, Role::Text);
    if part.tick {
        button(
            ui,
            Id("AssistRetick", n),
            x,
            by,
            text::TICK_AGAIN,
            false,
            true,
        );
        by += BUTTON_H + 4.0;
    }
    for (i, candidate) in part.links.iter().enumerate() {
        if let Some(item) = m.flow.leftovers.item(candidate) {
            let control = Id("AssistOpinionItem", n * 1024 + i as u32);
            let label = format!("View evidence · {}", item.display_name);
            let shown = ui.p.elide(Face::Ui, 14.0, &label, w - 12.0);
            ui.link(control, x, by, &shown);
            ui.say_whole(&label);
            ui.key(control, Key::Candidate(*candidate));
        }
        by += BUTTON_H + 4.0;
    }
    if part.answer {
        button(
            ui,
            Id("AssistReadAnswer", n),
            x,
            by,
            "Read full answer…",
            false,
            true,
        );
    }
}

/// The assistant's cards' or dialog's scrollbar, drawn wide (TK-4: its thumb drags and its
/// track pages).
fn bar(ui: &mut Ui, pane: Pane, area: Rect, total: f32, off: f32) {
    ui.scrollbar(pane, "assist-bar", area, total, area.h, off, true);
}

pub fn dialog_title(a: &AssistantUi) -> String {
    match &a.dialog {
        Some(Dialog::Consent(destination)) => text::consent_title(&destination.name),
        Some(Dialog::OutsideConsent(_)) => text::consent_title("the outside client"),
        Some(Dialog::ShareScan { app, .. }) => text::client_consent_title(app),
        Some(Dialog::Preview { destination, .. }) => text::preview_title(&destination.name),
        Some(Dialog::LoadModels { destination, .. }) => {
            format!("Load models from {}?", destination.name)
        }
        Some(Dialog::RemoveService { endpoint, .. }) => format!("Remove {}?", endpoint.name),
        Some(Dialog::ProviderPicker) => "Choose a provider".into(),
        Some(Dialog::Test { destination, .. }) if destination.cli_model.is_some() => {
            format!("Check {} on this PC?", destination.name)
        }
        Some(Dialog::Test { destination, .. }) => text::test_title(&destination.name),
        Some(Dialog::ClearOutbox) => text::CLEAR_OUTBOX_TITLE.into(),
        Some(Dialog::ResetSettings(..)) => text::RESET_SETTINGS_TITLE.into(),
        Some(Dialog::Shutdown(_)) => text::SHUTDOWN_TITLE.into(),
        Some(Dialog::Outbox) => text::OUTBOX_TITLE.into(),
        Some(Dialog::Answer { .. }) => "Full assistant answer".into(),
        None => String::new(),
    }
}

pub fn dialog(ui: &mut Ui, a: &AssistantUi, v: &mut AssistView) {
    v.body_area = None;
    let Some(dialog) = &a.dialog else {
        return;
    };
    let cw = (ui.size.0 - 130.0).clamp(320.0, 760.0);
    let max_h = match dialog {
        Dialog::Preview { .. }
        | Dialog::Outbox
        | Dialog::ProviderPicker
        | Dialog::Answer { .. } => 595.0,
        Dialog::Consent(_) | Dialog::OutsideConsent(_) => 480.0,
        Dialog::ShareScan { .. } => 595.0,
        Dialog::Test { .. } | Dialog::LoadModels { .. } => 370.0,
        Dialog::ClearOutbox
        | Dialog::RemoveService { .. }
        | Dialog::ResetSettings(..)
        | Dialog::Shutdown(_) => 340.0,
    };
    let h = (ui.size.1 - 100.0).clamp(260.0, max_h);
    let destination = dialog.destination();
    let armed = dialog.opened().is_none_or(|dialog| {
        let now = ui.cx.now();
        let opened = dialog.drawn(now);
        let armed = dialog.armed(now);
        if !armed {
            ui.cx.anim().wake_at(opened + super::ARM_DELAY);
        }
        armed
    });
    let address = destination.map(|d| text::destination(&d.address, d.cli_model.is_some()));
    let model = destination
        .and_then(|d| d.cli_model.as_deref())
        .map(text::cli_model);
    let mut header = Vec::new();
    if let Some(address) = &address
        && !matches!(dialog, Dialog::Preview { .. })
    {
        header.push((id("AssistDestination"), address.as_str()));
    }
    if let Some(model) = &model
        && !matches!(
            dialog,
            Dialog::Preview { .. } | Dialog::LoadModels { .. } | Dialog::Test { .. }
        )
    {
        header.push((id("AssistDestinationModel"), model.as_str()));
    }
    let o = super::open_dialog(ui, "assist-dialog", cw, h);
    let x = o.card.x + 24.0;
    let y = o.card.y + 20.0;
    let heading = wrapped(
        ui,
        id("DialogTitle"),
        Rect::new(x, y, cw, 0.0),
        &dialog_title(a),
        16.0,
        ui.pal.text,
    );
    let mut body_y = y + heading + 12.0;
    let offers_copy = matches!(
        dialog,
        Dialog::Preview { .. } | Dialog::ShareScan { .. } | Dialog::Answer { .. }
    ) || matches!(dialog, Dialog::Outbox) && a.entry.is_some();
    if offers_copy && let Some(message) = v.copy_warning {
        let h = ui.p.paragraph_wrapped(
            Face::Ui,
            13.0,
            x,
            body_y,
            cw,
            message,
            ui.pal.text,
            Wrap::Anywhere,
        );
        ui.reg(
            id("AssistCopyFailed"),
            Rect::new(x, body_y, cw, h),
            Role::Live,
            message,
            false,
        );
        body_y += h + 16.0;
    }
    let body = Rect::new(x, body_y, cw, (o.footer.y - body_y - 15.0).max(1.0));
    let mut buttons = Vec::new();
    let mut close = text::CLOSE;
    let send_label;
    v.modal_area = Rect::default();
    match dialog {
        Dialog::Consent(_) | Dialog::OutsideConsent(_) => {
            let (sent, terms) = if matches!(dialog, Dialog::Consent(_)) {
                (text::CONSENT_SENT, text::CONSENT_TERMS)
            } else {
                (text::MCP_SENT, text::MCP_TERMS)
            };
            let body_text = [sent, text::CONSENT_REDACTION, terms].join("\n\n");
            header.push((id("DialogText"), &body_text));
            dialog_text(ui, v, body, &header, None);
            buttons.push((PRIMARY, text::CONSENT_ALLOW, Style::Accent, None, armed));
            close = text::CONSENT_NOT_NOW;
        }
        Dialog::ShareScan { body: exact, .. } => {
            let size = text::preview_size(exact.len());
            header.push((id("DialogText"), text::MCP_SENT));
            header.push((id("AssistFields"), text::CONSENT_REDACTION));
            header.push((id("AssistRetention"), text::MCP_TERMS));
            header.push((id("AssistPreviewSize"), &size));
            dialog_text(
                ui,
                v,
                body,
                &header,
                v.show_exact.then_some((BODY, &exact[..])),
            );
            buttons.push((
                id("AssistViewBody"),
                if v.show_exact {
                    "Hide exact request"
                } else {
                    "View exact request"
                },
                Style::Subtle,
                None,
                true,
            ));
            buttons.push((
                id("AssistCopyBody"),
                "Copy exact request",
                Style::Subtle,
                Some(glyph::COPY),
                true,
            ));
            buttons.push((
                PRIMARY,
                "Share this scan",
                Style::Accent,
                Some(glyph::SEND),
                armed,
            ));
            close = text::CONSENT_NOT_NOW;
        }
        Dialog::Preview {
            body: exact,
            destination,
            summary,
        } => {
            let size = text::preview_size(exact.len());
            let route = format!(
                "{} · {} · {}",
                address.as_deref().unwrap_or_default(),
                summary.model,
                summary.reach.chip()
            );
            header.push((id("AssistPreviewTask"), &summary.task));
            if let Some(question) = &summary.question {
                header.push((id("AssistPreviewQuestion"), question));
            }
            header.push((id("AssistDestination"), &route));
            header.push((id("AssistIncluded"), &summary.included));
            header.push((id("AssistFields"), "Program metadata, shortened locations, confidence bands, evidence and blockers may include other app names. File contents and registry value data are excluded. Your question may contain personal information."));
            header.push((id("AssistRetention"), "Purge records this request locally before sending. Request history keeps up to 20 MiB."));
            header.push((id("AssistPreviewSize"), &size));
            dialog_text(
                ui,
                v,
                body,
                &header,
                v.show_exact.then_some((BODY, &exact[..])),
            );
            buttons.push((
                id("AssistViewBody"),
                if v.show_exact {
                    "Hide exact request"
                } else {
                    "View exact request"
                },
                Style::Subtle,
                None,
                true,
            ));
            buttons.push((
                id("AssistCopyBody"),
                "Copy exact request",
                Style::Subtle,
                Some(glyph::COPY),
                true,
            ));
            let label = format!("Send to {}", destination.name);
            send_label = if ui.button_w(&label, Some(glyph::SEND)) <= cw - 360.0 {
                label
            } else {
                "Send request".into()
            };
            buttons.push((
                PRIMARY,
                &send_label,
                Style::Accent,
                Some(glyph::SEND),
                armed,
            ));
            close = "Back to edit";
        }
        Dialog::ProviderPicker => services::picker(ui, v, body),
        Dialog::LoadModels {
            destination,
            request,
        } => {
            use purge_ui_model::assist::ProviderKind;
            let detail = match request.endpoint.kind {
                ProviderKind::CodexCli => text::CODEX_CHECK_PREVIEW,
                ProviderKind::ClaudeCli => text::CLAUDE_CHECK_PREVIEW,
                _ => {
                    header.push((
                        id("AssistCatalogueKey"),
                        if destination.has_key {
                            text::CATALOGUE_KEY
                        } else {
                            text::CATALOGUE_NO_KEY
                        },
                    ));
                    text::TEST_PREVIEW
                }
            };
            header.push((id("AssistTestPreview"), detail));
            dialog_text(ui, v, body, &header, None);
            buttons.push((
                PRIMARY,
                "Load models",
                Style::Accent,
                Some(glyph::RELOAD),
                armed,
            ));
            close = "Cancel";
        }
        Dialog::RemoveService { endpoint, active } => {
            let detail = format!(
                "Purge will remove the saved configuration for {}. {} {}",
                endpoint.address,
                if endpoint.has_key {
                    "Its API credential will be removed from Windows Credential Manager."
                } else {
                    "This service has no saved API key."
                },
                if *active {
                    "This turns the assistant off."
                } else {
                    ""
                },
            );
            dialog_text(ui, v, body, &[(id("DialogText"), &detail)], None);
            buttons.push((
                PRIMARY,
                "Remove service",
                Style::Standard,
                Some(glyph::DELETE),
                true,
            ));
            close = "Cancel";
        }
        Dialog::Test {
            destination, ready, ..
        } => {
            let detail = if destination.cli_model.is_some() {
                if ready
                    .endpoint
                    .as_ref()
                    .is_some_and(|e| e.kind == purge_ui_model::assist::ProviderKind::CodexCli)
                {
                    text::CODEX_CHECK_PREVIEW
                } else {
                    text::CLAUDE_CHECK_PREVIEW
                }
            } else {
                header.push((
                    id("AssistCatalogueKey"),
                    if destination.has_key {
                        text::CATALOGUE_KEY
                    } else {
                        text::CATALOGUE_NO_KEY
                    },
                ));
                text::TEST_PREVIEW
            };
            header.push((id("AssistTestPreview"), detail));
            dialog_text(ui, v, body, &header, None);
            buttons.push((PRIMARY, text::PREVIEW_SEND, Style::Accent, None, armed));
            close = text::PREVIEW_DONT_SEND;
        }
        Dialog::Answer { index, .. } => {
            if let Some(Card::Answer { lines, .. }) = a.pane.cards().get(*index) {
                let answer = lines.join("\n");
                header.push((id("AssistAnswerLabel"), text::ANSWER_LABEL));
                let request = a.results.iter().find(|r| r.cards.contains(index));
                let source = request.map(|r| format!("{} · {}", r.service, r.model));
                if let Some(source) = &source {
                    header.push((id("AssistAnswerService"), source));
                }
                if let Some(question) = request.and_then(|r| r.question.as_deref()) {
                    header.push((id("AssistAnswerQuestion"), question));
                }
                dialog_text(
                    ui,
                    v,
                    body,
                    &header,
                    Some((id("AssistFullAnswer"), &answer)),
                );
                buttons.push((
                    id("AssistCopyAnswer"),
                    "Copy answer",
                    Style::Standard,
                    None,
                    true,
                ));
            }
        }
        Dialog::Outbox => {
            if let Some(entry) = a.entry.and_then(|i| a.entries.get(i)) {
                let label = request_line(entry);
                let utc = format!("UTC · {}", entry.time);
                dialog_text(
                    ui,
                    v,
                    body,
                    &[(id("OutboxEntryText"), &label), (id("OutboxUtc"), &utc)],
                    Some((BODY, &entry.body)),
                );
                buttons.push((
                    id("OutboxBack"),
                    text::BACK_TO_REQUESTS,
                    Style::Standard,
                    None,
                    true,
                ));
                buttons.push((
                    id("AssistCopyBody"),
                    text::COPY_TEXT,
                    Style::Subtle,
                    None,
                    true,
                ));
            } else {
                ui.reg(id("OutboxList"), body, Role::Text, text::OUTBOX_LIST, false);
                if a.entries.is_empty() {
                    line(
                        ui,
                        id("OutboxEmpty"),
                        Rect::new(body.x, body.y, body.w, 24.0),
                        if a.history_loading {
                            "Loading request history…"
                        } else {
                            a.history_message.unwrap_or(text::OUTBOX_EMPTY)
                        },
                    );
                } else {
                    v.modal_area = body;
                    let labels: Vec<_> = a
                        .entries
                        .iter()
                        .map(|entry| {
                            let label = request_line(entry);
                            let h = ui.p.paragraph_height_wrapped(
                                Face::Ui,
                                13.0,
                                body.w - 39.0,
                                &label,
                                Wrap::Anywhere,
                            );
                            (label, h + 16.0)
                        })
                        .collect();
                    v.modal_height = labels.iter().map(|(_, h)| h + 6.0).sum();
                    let off = v
                        .modal
                        .offset(ui.cx.anim(), MODAL_SCROLL, v.modal_height, body.h);
                    let old = ui.clip(body);
                    let first = ui.ctls.len();
                    let mut y = body.y - off;
                    for (i, (label, h)) in labels.iter().enumerate() {
                        let row = Rect::new(body.x, y, body.w - 14.0, *h);
                        let control = Id("OutboxEntry", i as u32 + 1);
                        ui.reg(control, row, Role::Button, label, true);
                        if within(row, body).is_some() {
                            let fill = if ui.hot(control) {
                                ui.pal.hover
                            } else {
                                ui.card_fill()
                            };
                            ui.p.frame(row, 4.0, fill, ui.pal.popup_line);
                            ui.p.paragraph_wrapped(
                                Face::Ui,
                                13.0,
                                row.x + 10.0,
                                row.y + 8.0,
                                row.w - 25.0,
                                label,
                                ui.pal.text,
                                Wrap::Anywhere,
                            );
                            ui.ring(control, row, 4.0);
                        }
                        y += h + 6.0;
                    }
                    ui.p.restore(old);
                    super::reveal_ringed(ui, first, body, off, &mut v.modal, v.modal_height);
                    for ctl in &mut ui.ctls[first..] {
                        ctl.rect = crate::ui::within(ctl.rect, body);
                    }
                    bar(ui, Pane::AssistModal, body, v.modal_height, off);
                }
                buttons.push((
                    id("ClearOutboxButton"),
                    text::CLEAR_OUTBOX,
                    Style::Standard,
                    None,
                    a.outbox.is_some() && !a.history_loading,
                ));
            }
        }
        Dialog::ClearOutbox => {
            dialog_text(
                ui,
                v,
                body,
                &[(id("DialogText"), text::CLEAR_OUTBOX_DETAIL)],
                None,
            );
            buttons.push((PRIMARY, text::CLEAR_OUTBOX, Style::Accent, None, true));
            close = text::CONSENT_NOT_NOW;
        }
        Dialog::ResetSettings(..) => {
            dialog_text(
                ui,
                v,
                body,
                &[(id("DialogText"), text::RESET_SETTINGS_DETAIL)],
                None,
            );
            buttons.push((PRIMARY, text::RESET_SETTINGS, Style::Accent, None, armed));
            close = text::CONSENT_NOT_NOW;
        }
        Dialog::Shutdown(_) => {
            let detail = match (a.saving, a.history_clear.is_some()) {
                (true, true) => text::STILL_SAVING_AND_CLEARING,
                (true, false) => text::STILL_SAVING_SETTINGS,
                (false, true) => text::STILL_CLEARING_HISTORY,
                (false, false) => text::SHUTDOWN_CHANGES_FINISHED,
            };
            dialog_text(ui, v, body, &[(id("DialogText"), detail)], None);
            let label = if a.saving || a.history_clear.is_some() {
                text::CLOSE_ANYWAY
            } else {
                text::CLOSE
            };
            buttons.push((PRIMARY, label, Style::Accent, None, armed));
            close = text::KEEP_OPEN;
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

fn request_line(entry: &purge_assist::OutboxEntry) -> String {
    let task = match entry.kind.as_str() {
        "review" => "Review uncertain items",
        "look" => "Suggest places to check",
        "explain" => "Explain an item",
        "ask" => "Question",
        "models" => "Model discovery",
        "bridge.view" => "Share a scan with an outside client",
        _ => "Assistant request",
    };
    let local = crate::clock::outbox_time(&entry.time).unwrap_or_else(|| entry.time.clone());
    let model = if entry.model.is_empty() {
        ""
    } else {
        &entry.model
    };
    let model = if model.is_empty() {
        String::new()
    } else {
        format!(" · {model}")
    };
    use purge_assist::Delivery;
    let outcome = match entry.outcome {
        Some(Delivery::Answered) => "Answered",
        Some(Delivery::Offline) => "Offline · delivery unconfirmed",
        Some(Delivery::TimedOut) => "Timed out · possible delivery",
        Some(Delivery::NotSent) => "Stopped before sending",
        Some(Delivery::Sent) => "Sent · service refused or response failed",
        Some(Delivery::Cancelled) => "Stopped · possible delivery",
        Some(Delivery::Failed) => "Failed · delivery unknown",
        Some(Delivery::Shared) => "Handed to outside client",
        Some(Delivery::Processed) => "Processed by Purge",
        None if entry.attempt.is_some() => "Attempt recorded · outcome unavailable",
        None => "Outcome unavailable",
    };
    format!(
        "{task} · {outcome}\n{local} · {}{model} · {} bytes",
        entry.service,
        entry.body.len()
    )
}

fn dialog_text(
    ui: &mut Ui,
    v: &mut AssistView,
    area: Rect,
    header: &[(Id, &str)],
    detail: Option<(Id, &str)>,
) {
    let width = area.w - 20.0;
    let heights: Vec<_> = header
        .iter()
        .map(|(_, text)| {
            ui.p.paragraph_height_wrapped(Face::Ui, 13.0, width, text, Wrap::Anywhere) + 8.0
        })
        .collect();
    let head: f32 = heights.iter().sum();
    let (control, content) = detail.unwrap_or((BODY, ""));
    if v.body.text() != content {
        v.release_body();
        v.body.set_text(content);
    }
    let (face, size) = if control == BODY {
        (Face::Mono, 12.0)
    } else {
        (Face::Ui, 13.0)
    };
    v.modal_area = super::client_rect(ui.p, area);
    let offset = v.modal.offset_f64(
        ui.cx.anim(),
        MODAL_SCROLL,
        f64::from(v.modal_height.max(head)),
        f64::from(area.h),
    );
    let head_offset = f64::from(head);
    let asked_top = (offset - head_offset).max(0.0);
    let frame = v.long.frame(
        ui.p,
        &ui.pal,
        width,
        face,
        size,
        &v.body,
        asked_top,
        f64::from(area.h),
    );
    v.modal_height = head + frame.height as f32;
    let offset = if offset < head_offset {
        offset
    } else {
        v.modal
            .shift_by(ui.cx.anim(), MODAL_SCROLL, frame.top - asked_top);
        head_offset + frame.top
    } as f32;
    let old = ui.clip(area);
    let mut y = area.y - offset;
    for ((control, message), height) in header.iter().zip(heights) {
        let block = Rect::new(area.x, y, width, height);
        if let Some(hit) = within(block, area) {
            ui.p.paragraph_wrapped(
                Face::Ui,
                13.0,
                block.x,
                block.y,
                block.w,
                message,
                ui.pal.text,
                Wrap::Anywhere,
            );
            ui.reg(*control, hit, Role::Text, message, false);
        }
        y += height;
    }
    if detail.is_some() {
        let rect = Rect::new(area.x, y, area.w - 12.0, frame.height as f32);
        let hit = crate::ui::within(rect, area);
        let text = Rect::new(rect.x + 4.0, y, width, rect.h);
        let body_area = BodyArea {
            control,
            text,
            hit,
            face,
            size,
            offset,
        }
        .in_client(ui.p);
        v.body_area = Some(body_area);
        let first = ui.ctls.len();
        ui.reg(control, body_area.hit, Role::Text, content, true);
        // Tab reveals the start of the body when it is entirely below the viewport.
        if hit.h <= 0.0 {
            ui.ctls[first].layout_rect =
                super::client_rect(ui.p, Rect::new(rect.x, y, rect.w, size + 4.0));
            ui.scroll_targets(
                first,
                crate::ui::ScrollTarget {
                    pane: Pane::AssistModal,
                    view: v.modal_area,
                    offset,
                    content: v.modal_height,
                },
            );
        } else {
            if control == BODY {
                ui.p.fill(hit, ui.pal.field);
            }
            v.long.draw(
                ui.p,
                &ui.pal,
                text,
                face,
                size,
                &v.body,
                ui.focus.is_focused(control),
            );
            ui.ring(control, hit.inset(1.0), 4.0);
        }
    }
    ui.p.restore(old);
    bar(ui, Pane::AssistModal, area, v.modal_height, offset);
}
