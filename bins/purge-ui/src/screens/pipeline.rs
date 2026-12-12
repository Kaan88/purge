//! The Uninstall page (DESIGN_1_0 "An uninstall, end to end" and plan step 4; mockup rev 4
//! `uninstall()`), drawn from `purge-ui-model`'s [`UninstallPageView`]: nothing running (the idle
//! card), the run (its header with the queue's actions, the stepper, the command, the live log,
//! the queue and the safety net), and from the scan on the leftovers review, the holder choice,
//! the security prompt's wait and the receipt (`screens::leftovers`). The page changes in place
//! between its stages (DECISIONS 2026-12-04: no slide).

use mdshared_ui::controls::display::{
    STATUS_BADGE_H, StatusBadge, StatusTone, draw_status_badge, status_badge_width,
};
use mdshared_ui::gfx::{Face, Rect, Rgb, Wrap};
use mdshared_ui::glyph;
use mdshared_ui::infobar::{InfoBar, InfoFill, Severity};
use mdshared_ui::stepper::{self, State, Step, Words};
use purge_ui_model::leftovers::LeftoversPhase;
use purge_ui_model::pipeline::page::{Bar, BarClose, UninstallPageView};
use purge_ui_model::pipeline::queue::{QueueRow, QueueState};
use purge_ui_model::pipeline::safety::{self, SafetyState};
use purge_ui_model::pipeline::stages::{self, ReviewStage, Stage, StageGlyph, StageState};
use purge_ui_model::pipeline::{LogEntry, NoticeKind, StepState, UninstallStep, strings};

use crate::model::Model;
use crate::ui::{BUTTON_H, Id, Key, Role, Style, Tone, Ui, id};
use crate::view::View;
use mdshared_ui::propgrid::Tone as LeadTone;

/// What the idle page says an uninstall does (DESIGN_1_0, "Where everything lives", Uninstall).
pub const IDLE_TEXT: &str = "Purge records the program, runs its own uninstaller, checks that it is gone, then scans for what it left.";
/// How many buttons a bar may have: its buttons' ids are `BarButton_{bar * BAR_BUTTONS + k + 1}`.
pub const BAR_BUTTONS: u32 = 8;

/// The gap between the page's cards (mockup `.split` gap 14).
const GAP: f32 = 14.0;
/// The run's right column (mockup `grid-template-columns: minmax(0,1fr) 300px`).
const SIDE_W: f32 = 300.0;
/// A card's padding (mockup `.card` 14 / 16).
const PAD_Y: f32 = 14.0;
const PAD_X: f32 = 16.0;
/// The log's time column and its gap (mockup `.log li` 64 | 1fr, gap 10).
const LOG_TIME_W: f32 = 64.0;
const LOG_GAP: f32 = 10.0;
/// A log line's height (mono 12/18).
const LOG_LINE: f32 = 18.0;

fn severity(kind: NoticeKind) -> Severity {
    match kind {
        NoticeKind::Info => Severity::Info,
        NoticeKind::Warning => Severity::Warning,
        NoticeKind::Error => Severity::Error,
    }
}

/// The page's bars from `y`, each one Text `InfoBarHost[_n]` named "Title Message", with its
/// buttons and close button. Returns the y under them.
fn bars(ui: &mut Ui, bars: &[Bar], x: f32, mut y: f32, w: f32) -> f32 {
    for (k, b) in bars.iter().enumerate() {
        let mut bar = InfoBar::new(severity(b.kind), &b.title, &b.message)
            .info_fill(InfoFill::Fixed)
            .closable(b.close != BarClose::No);
        let mut ids = Vec::new();
        let mut actions = Vec::new();
        for (j, button) in b.buttons.iter().enumerate() {
            if button.enabled {
                bar = bar.action(ids.len() as u32, button.label);
                ids.push(Id("BarButton", k as u32 * BAR_BUTTONS + j as u32 + 1));
                actions.push(button.action);
            }
        }
        let close = (b.close != BarClose::No).then_some(Id("BarClose", k as u32 + 1));
        y = ui.infobar_with(Id("InfoBarHost", k as u32), x, y, w, &bar, close, &ids) + 8.0;
        // Review SF3: a click acts on the bar it showed, never on its place among the bars;
        // review N6: and on the button by what it does, never by its place in the bar.
        for (cid, action) in ids.iter().zip(actions) {
            ui.key(*cid, Key::bar_button(&b.title, &b.message, action));
        }
        if let Some(cid) = close {
            ui.key(cid, Key::bar(&b.title, &b.message));
        }
    }
    y
}

// ---- where the page is -------------------------------------------------------------------------

/// The flow's stages after the run's steps: 1 to `steps` for the step reached, then the review,
/// its result, and the end when the scan went nowhere.
fn at_review(steps: usize) -> usize {
    steps + 1
}

fn at_result(steps: usize) -> usize {
    steps + 2
}

fn at_end(steps: usize) -> usize {
    steps + 3
}

/// The step the run is at: the active one, else the last one reached.
fn current(v: &UninstallPageView) -> usize {
    v.steps
        .iter()
        .position(|s| s.state == StepState::Active)
        .or_else(|| v.steps.iter().rposition(|s| s.state != StepState::Pending))
        .unwrap_or(0)
}

fn leftovers_stage(phase: LeftoversPhase, steps: usize) -> usize {
    match phase {
        LeftoversPhase::Scanning | LeftoversPhase::Review | LeftoversPhase::Waiting => {
            at_review(steps)
        }
        LeftoversPhase::Result | LeftoversPhase::Undone | LeftoversPhase::Interrupted => {
            at_result(steps)
        }
        LeftoversPhase::Empty => at_end(steps),
    }
}

/// Where the flow is: 0 with nothing started, then as [`at_review`] says.
fn stage_with(m: &Model, pv: &UninstallPageView) -> usize {
    let page = &m.flow.page;
    let n = pv.steps.len();
    if m.flow.showing_external() {
        return leftovers_stage(m.flow.leftovers.phase(), n);
    }
    if page.target().is_none() {
        return 0;
    }
    if !page.ready() || page.is_busy() {
        return 1 + current(pv);
    }
    leftovers_stage(m.flow.leftovers.phase(), n)
}

#[cfg(test)]
pub(crate) fn stage(m: &Model) -> usize {
    let pv = m.flow.page.view(m.flow_env());
    stage_with(m, &pv)
}

/// The last stage of the stepper: the leftovers review.
fn review_stage(m: &Model) -> ReviewStage {
    if !m.flow.page.ready() || m.flow.page.is_busy() {
        return ReviewStage::NotYet;
    }
    let l = &m.flow.leftovers;
    match l.phase() {
        LeftoversPhase::Scanning | LeftoversPhase::Review | LeftoversPhase::Waiting => {
            ReviewStage::Reviewing
        }
        LeftoversPhase::Result | LeftoversPhase::Undone => ReviewStage::Done,
        LeftoversPhase::Interrupted => ReviewStage::Interrupted,
        LeftoversPhase::Empty if l.review_skipped() => ReviewStage::Skipped,
        LeftoversPhase::Empty => ReviewStage::NotYet,
    }
}

// ---- the page ----------------------------------------------------------------------------------

pub fn draw(ui: &mut Ui, m: &Model, v: &mut View, content: Rect) {
    let lk = ui.look;
    let pv = m.flow.page.view(m.flow_env());
    let left = content.x + lk.margin;
    let right = content.right() - lk.margin;
    let w = right - left;
    let st = stage_with(m, &pv);
    stamp(m, v, &pv, ui.cx.now());
    let y = content.y + super::HEAD_CY;

    // Nothing started: the header, any bar, and the idle card (DESIGN_1_0, "Where everything
    // lives", Uninstall; mockup scene Empty): no stepper.
    if st == 0 {
        ui.heading(left, y, m.page.title(), id("SubtitleText"), &pv.subtitle, w);
        ui.say_whole(&pv.subtitle);
        let y = bars(ui, &m.flow_bars(), left, content.y + super::BODY_TOP, w);
        let y = y + (0.06 * ui.size.1).round();
        idle_card(ui, left, right, y, IDLE_TEXT);
        return;
    }
    let n = pv.steps.len();
    let phase = m.flow.leftovers.phase();
    let external = m.flow.showing_external();
    // From the review on, the page is the leftovers review and what follows it (mockup `review`,
    // the holder choice, the security prompt, the receipt); while the scan is read the run's
    // page stays, with the stepper. An external scan from the removed-program check has no
    // uninstall run or stepper, so it uses the leftovers header and body in Scanning too.
    if external || (st == at_review(n) && phase != LeftoversPhase::Scanning) || st >= at_result(n) {
        let mut top = super::leftovers::header(ui, m, v, &pv, left, right, y);
        // A batch goes on from here: while another program waits, its Next card ("Uninstall
        // next", Skip) stands above the review, the receipt and the skipped card.
        if phase != LeftoversPhase::Scanning
            && let Some(h) = next_card(ui, &pv, m.flow.page.queue_paused(), left, top, w)
        {
            top += h + 12.0;
        }
        let area = Rect::new(content.x, top, content.w, content.bottom() - top);
        super::leftovers::body(ui, m, v, area);
        return;
    }
    let top = run_header(ui, m, &pv, left, right, y);
    let mut y = stepper_card(ui, m, v, &pv, left, top, w) + GAP;
    if st == at_review(n) {
        // The scan is read: its progress under the stepper.
        let area = Rect::new(content.x, y, content.w, content.bottom() - y);
        super::leftovers::body(ui, m, v, area);
        return;
    }
    y = bars(ui, &m.flow_bars(), left, y, w);
    if let Some(h) = next_card(ui, &pv, false, left, y, w) {
        y += h + 12.0;
    }
    run_view(
        ui,
        m,
        v,
        &pv,
        Rect::new(left, y, w, content.bottom() - 12.0 - y),
    );
}

/// The page's times, stamped when the model changes: the app calls it as each broker message
/// is taken in (`PurgeApp::pump`), whatever page is on screen, so a log line's time, the
/// uninstall's time, the scan's length and the restore point's time are when the event came,
/// not when the page was next drawn (the model has no clock). The draw calls it too, as a no-op
/// once stamped.
pub fn stamp_now(m: &Model, v: &mut View) {
    let pv = m.flow.page.view(m.flow_env());
    stamp(m, v, &pv, std::time::Instant::now());
}

fn stamp(m: &Model, v: &mut View, pv: &UninstallPageView, now: std::time::Instant) {
    let s = &mut v.run;
    let c = m.flow.page.controller();
    let log = c.log();
    if s.program != pv.program_name || log.len() < s.log.len() {
        let feed_view = s.feed.view();
        *s = crate::view::RunStamps::new();
        s.feed.set_view(feed_view);
        s.program = pv.program_name.clone();
    }
    let (now_s, now_m) = crate::clock::time_of_day();
    while s.log.len() < log.len() {
        s.log.push(now_s.clone());
    }
    let state = |step| {
        pv.steps
            .iter()
            .find(|r| r.step == step)
            .map(|r| r.state)
            .unwrap_or(StepState::Pending)
    };
    // The elapsed time counts from the uninstaller's start, not from the security prompt. It
    // keeps running unseen while the post-exit ARP wait shows its own countdown, so a run that
    // becomes active again after leaving that wait continues its elapsed time (the stepper and
    // the accessibility descriptions read `run_since` only while no ARP wait shows).
    let started = state(UninstallStep::Run) == StepState::Active && !pv.awaiting_prompt;
    match (started, s.run_since) {
        (true, None) => s.run_since = Some(now),
        (true, Some(_)) => {}
        (false, Some(_)) => s.run_since = None,
        (false, None) => {}
    }
    let waiting_arp = state(UninstallStep::Run) == StepState::Active && pv.arp_wait_secs.is_some();
    match (waiting_arp, s.wait_since) {
        (true, None) => s.wait_since = Some(now),
        (true, Some(_)) => {}
        (false, Some(_)) => s.wait_since = None,
        (false, None) => {}
    }
    if s.gone_at.is_none() && state(UninstallStep::CheckGone) == StepState::Done {
        s.gone_at = Some(now_m.clone());
    }
    match (state(UninstallStep::FindLeftovers), s.scan_since) {
        (StepState::Active, None) => s.scan_since = Some(now),
        (StepState::Done, Some(t)) if s.scan_took.is_none() => {
            s.scan_took = Some(now.duration_since(t).as_secs_f32());
        }
        _ => {}
    }
    let l = &m.flow.leftovers;
    if s.restore_at.is_none()
        && !m.flow.showing_external()
        && l.scan()
            .is_none_or(|scan| scan.mode != purge_model::ScanMode::External)
        && l.phase() == LeftoversPhase::Result
        && l.program_name() == s.program
        && matches!(
            l.restore_outcome(),
            Some(purge_model::exec::session::RestorePointOutcome::Created { .. })
        )
    {
        s.restore_at = Some(now_m);
    }
}

/// The program's tile, its initial on its colour (the toolkit's avatar is TK-19's seam on
/// Programs; here the model's initial and colour).
fn program_tile(ui: &mut Ui, r: Rect, initial: &str, tile: usize) {
    let pal = ui.pal;
    let initial = if initial.is_empty() { "?" } else { initial };
    if ui.hc {
        ui.p.frame(r, r.w * 0.23, pal.page, pal.text);
        ui.p.text_center(Face::Semibold, r.w * 0.45, r, initial, pal.text);
    } else {
        let colours = purge_ui_model::programs::row::TILE_COLORS;
        let colour: Rgb = colours[tile % colours.len()];
        ui.p.rbox(r, r.w * 0.23, colour);
        ui.p.text_center(Face::Semibold, r.w * 0.45, r, initial, [255, 255, 255]);
    }
}

/// A page header with the program's tile (mockup `head(title, sub, actions, app)`): the 40 DIP
/// tile, the title (`title_id`) and the subtitle on its baseline, the actions at the right (they
/// go to a row of their own before they would clip). Returns the y under it.
#[allow(clippy::too_many_arguments)] // a place, the words and the actions
pub fn tile_header(
    ui: &mut Ui,
    tile: (&str, usize),
    title_id: Id,
    title: &str,
    subtitle: &str,
    left: f32,
    right: f32,
    cy: f32,
    actions: &[(Id, &str, Style, Option<&str>, bool)],
) -> f32 {
    let pal = ui.pal;
    let h1 = ui.look.h1;
    let tile_rect = Rect::new(left, cy - 20.0, 40.0, 40.0);
    program_tile(ui, tile_rect, tile.0, tile.1);
    let x = left + 40.0 + 12.0;
    let mut widths = 0.0;
    for a in actions {
        widths += ui.button_w(a.1, a.3) + 8.0;
    }
    let tw = ui.p.measure(Face::Semibold, h1, title);
    let sw = ui.p.measure(Face::Ui, 13.0, subtitle);
    // The actions wrap under the header before the title and subtitle would be cut.
    let mut wrap = !actions.is_empty() && x + tw + 14.0 + sw.min(260.0) + 16.0 + widths > right;
    let edge = |wrap: bool| {
        if wrap || actions.is_empty() {
            right
        } else {
            right - widths - 8.0
        }
    };
    let title_w = |wrap: bool| tw.min(edge(wrap) - x);
    // A subtitle that does not fit on the title's baseline goes to a line of its own under the
    // title (left of any wrapped actions) rather than being cut short (compact width, a long
    // program name).
    let mut below = !subtitle.is_empty() && x + title_w(wrap) + 14.0 + sw > edge(wrap);
    if below && !actions.is_empty() {
        wrap = true;
        below = x + title_w(wrap) + 14.0 + sw > edge(wrap);
    }
    let edge = edge(wrap);
    let shown = ui.p.elide(Face::Semibold, h1, title, edge - x);
    let drawn =
        ui.p.text(Face::Semibold, h1, x, cy, &shown, pal.text, edge - x);
    ui.reg(
        title_id,
        Rect::new(x, cy - h1 * 0.7, drawn.max(1.0), h1 * 1.4),
        Role::Text,
        title,
        false,
    );
    let row_cy = cy + 26.0 + BUTTON_H / 2.0;
    if !subtitle.is_empty() {
        let (sx, sy, room) = if below {
            let room = if wrap {
                right - widths - 8.0 - 12.0 - x
            } else {
                right - x
            };
            (x, row_cy, room.max(0.0))
        } else {
            (
                x + drawn + 14.0,
                cy + h1 * 0.2,
                (edge - x - drawn - 14.0).max(0.0),
            )
        };
        let s = ui.p.elide(Face::Ui, 13.0, subtitle, room);
        ui.text(
            id("SubtitleText"),
            Face::Ui,
            13.0,
            sx,
            sy,
            &s,
            pal.muted,
            room,
        );
        ui.say_whole(subtitle);
    }
    if wrap {
        ui.buttons_right(right, cy + 26.0, actions);
        cy + 26.0 + BUTTON_H
    } else if below {
        row_cy + 10.0
    } else {
        if !actions.is_empty() {
            ui.buttons_right(right, cy - BUTTON_H / 2.0, actions);
        }
        cy + 20.0
    }
}

/// The run's header (mockup `running`): "Uninstalling Mozilla Firefox", "2 of 3 in the queue ·
/// one admin prompt this run", and the queue's actions while programs wait after this one.
fn run_header(
    ui: &mut Ui,
    m: &Model,
    pv: &UninstallPageView,
    left: f32,
    right: f32,
    cy: f32,
) -> f32 {
    let page = &m.flow.page;
    let c = page.controller();
    let name = if pv.program_name.is_empty() {
        "the program"
    } else {
        pv.program_name.as_str()
    };
    let title = if page.is_forcing() {
        format!("Force removing {name}")
    } else {
        format!("Uninstalling {name}")
    };
    let q = page.queue();
    let position = q.is_batch().then(|| (q.position(), q.count()));
    let elevated = c.launch_state() == Some(purge_ui_model::pipeline::LaunchState::Started);
    let subtitle = strings::run_subtitle(position, page.queue_cancelled(), elevated);
    let waiting = !q.rest().is_empty();
    let pause = if page.queue_paused() {
        (strings::RESUME_QUEUE, glyph::PLAY)
    } else {
        (strings::PAUSE_QUEUE, glyph::PAUSE)
    };
    let mut actions = Vec::new();
    if waiting {
        actions.push((
            id("PauseQueueButton"),
            pause.0,
            Style::Standard,
            Some(pause.1),
            true,
        ));
        actions.push((
            id("CancelRemainingButton"),
            strings::CANCEL_REMAINING,
            Style::Subtle,
            None,
            true,
        ));
    }
    let bottom = tile_header(
        ui,
        (&pv.initial, pv.tile),
        id("ProgramNameText"),
        &title,
        &subtitle,
        left,
        right,
        cy,
        &actions,
    );
    // The program's name alone, as before (the rig reads it).
    if let Some(ctl) = ui
        .ctls
        .iter_mut()
        .rev()
        .find(|c| c.id == id("ProgramNameText"))
    {
        ctl.label = pv.program_name.clone();
    }
    bottom.max(cy + 20.0) + 10.0
}

fn state_of(s: StageState) -> State {
    match s {
        StageState::Done => State::Done,
        StageState::Busy => State::Busy,
        StageState::Current => State::Current,
        StageState::Pending => State::Pending,
        StageState::Warning => State::Warning,
        StageState::Failed => State::Failed,
        StageState::Skipped => State::Skipped,
    }
}

fn glyph_of(g: StageGlyph) -> &'static str {
    match g {
        StageGlyph::Save => glyph::SAVE,
        StageGlyph::Box => glyph::BOX,
        StageGlyph::Play => glyph::PLAY,
        StageGlyph::View => glyph::VIEW,
        StageGlyph::Search => glyph::SEARCH,
        StageGlyph::Shield => glyph::SHIELD,
    }
}

/// The stages and what each one's line says: the model's detail, the uninstaller's elapsed time
/// while it runs, or the state's word ("Pending"; TOOLKIT_ANSWERS TK-20 Q2's words, the
/// toolkit's English ones).
fn stage_lines(m: &Model, v: &View, pv: &UninstallPageView) -> (Vec<Stage>, Vec<String>) {
    let page = &m.flow.page;
    let c = page.controller();
    let list = stages::stages(
        pv,
        page.is_forcing(),
        c.quiet_available(),
        c.signer().is_some_and(|s| !s.is_empty()),
        review_stage(m),
    );
    let w = Words::ENGLISH;
    let lines = list
        .iter()
        .map(|s| {
            if s.state == StageState::Busy && s.kind == stages::StageKind::Step(UninstallStep::Run)
            {
                if let Some(grace_secs) = pv.arp_wait_secs {
                    if pv.stopping_wait {
                        return strings::STOPPING_WAIT.to_owned();
                    }
                    let elapsed = v
                        .run
                        .wait_since
                        .map_or(0, |since| since.elapsed().as_secs());
                    let left = grace_secs.saturating_sub(elapsed);
                    return format!(
                        "Waiting for Windows \u{b7} {:02}:{:02} left",
                        left / 60,
                        left % 60
                    );
                }
                if let Some(since) = v.run.run_since {
                    let secs = since.elapsed().as_secs();
                    return format!("{:02}:{:02} elapsed", secs / 60, secs % 60);
                }
            }
            // Recorded: how many entries it read (mockup "412 entries read").
            if s.kind == stages::StageKind::Step(UninstallStep::Record)
                && s.state == StageState::Done
                && let Some(n) = c.recorded_entries()
            {
                return format!("{n} entries read");
            }
            s.detail
                .clone()
                .unwrap_or_else(|| w.sub_line(state_of(s.state)))
        })
        .collect();
    (list, lines)
}

/// The stepper in its card (TK-20; mockup `.stepper`): six steps, or a forced removal's. A list
/// (`StepperHost`) whose items `Step_1`... read "Uninstaller running, in progress" with the line
/// under the label as the description; a finished step's name also carries its line (the rig
/// reads an exit code there, DECISIONS step 4). The status line is announced once per change of
/// step (`StepperStatus`, `a11y::live_text`). Returns the y under the card.
fn stepper_card(
    ui: &mut Ui,
    m: &Model,
    v: &mut View,
    pv: &UninstallPageView,
    left: f32,
    top: f32,
    w: f32,
) -> f32 {
    let pal = ui.pal;
    let (list, lines) = stage_lines(m, v, pv);
    let steps: Vec<Step> = list
        .iter()
        .zip(&lines)
        .map(|(s, line)| {
            Step::new(s.label, state_of(s.state))
                .detail(line)
                .glyph(glyph_of(s.glyph))
        })
        .collect();
    let widths = stepper::label_widths(ui.p, &steps);
    let area = Rect::new(left + 8.0, top, w - 16.0, 0.0);
    let layout = stepper::layout(area, &widths);
    let card = Rect::new(left, top, w, layout.height() + 10.0);
    ui.card(card);
    stepper::draw_animated(
        ui.p,
        &pal,
        ui.cx.anim(),
        "uninstall-stepper",
        &layout,
        &steps,
        stepper::Look::new(ui.hc),
    );
    // The busy ring turns by itself; the elapsed time and wait countdown need a frame each second.
    if v.run.run_since.is_some() || v.run.wait_since.is_some() {
        let next = ui.cx.now() + std::time::Duration::from_millis(1000);
        ui.cx.anim().wake_at(next);
    }
    let words = Words::ENGLISH;
    ui.reg(
        id("StepperHost"),
        card,
        Role::List,
        "Uninstall steps",
        false,
    );
    for (k, (s, step)) in list.iter().zip(&steps).enumerate() {
        let r = layout.column(k).unwrap_or(card);
        let mut name = stepper::item_label(step, &words);
        let finished = matches!(
            s.state,
            StageState::Done | StageState::Warning | StageState::Failed | StageState::Skipped
        );
        if finished && let Some(d) = &s.detail {
            name = format!("{name}. {d}");
        }
        ui.reg(
            Id("Step", k as u32 + 1),
            r,
            Role::Entry("StepperHost"),
            &name,
            false,
        );
        // The ticking elapsed/countdown time stays out of the tree (it would change the
        // description, and rebuild the tree, every second).
        let ticking_run = s.state == StageState::Busy
            && s.kind == stages::StageKind::Step(UninstallStep::Run)
            && v.run.run_since.is_some();
        let ticking_wait = s.state == StageState::Busy
            && s.kind == stages::StageKind::Step(UninstallStep::Run)
            && pv.arp_wait_secs.is_some();
        if ticking_wait {
            ui.describe(s.detail.as_deref().unwrap_or(stages::RUN_DETAIL_WAITING));
        } else if ticking_run {
            ui.describe(&words.sub_line(state_of(s.state)));
        } else {
            ui.describe(&lines[k]);
        }
    }
    if let Some(status) = stepper::status_text(&steps, &words) {
        ui.reg(
            id("StepperStatus"),
            Rect::new(card.x, card.y, 1.0, 1.0),
            Role::Live,
            &status,
            false,
        );
    }
    card.bottom()
}

// ---- the run -----------------------------------------------------------------------------------

/// The run's body (mockup `running`): at the left the running notice, the command card and the
/// log; at the right the queue and the safety net. One column when the page is too narrow for
/// both (mockup container query `max-width: 640px`).
fn run_view(ui: &mut Ui, m: &Model, v: &mut View, pv: &UninstallPageView, r: Rect) {
    let two = r.w >= 640.0;
    let side_w = if two { SIDE_W } else { r.w };
    let main_w = if two { r.w - SIDE_W - GAP } else { r.w };
    let mut y = r.y;
    if let Some(h) = arp_wait_notice(ui, v, pv, r.x, y, main_w) {
        y += h + GAP;
    }
    if let Some(h) = running_notice(ui, pv, r.x, y, main_w) {
        y += h + GAP;
    }
    y += command_card(ui, m, pv, Rect::new(r.x, y, main_w, 0.0)) + GAP;
    let side_x = if two { r.right() - side_w } else { r.x };
    let side_y = if two { r.y } else { y };
    let rows = m.flow.page.queue_rows();
    let mut sy = side_y;
    if !rows.is_empty() {
        sy += queue_card(ui, &rows, Rect::new(side_x, sy, side_w, 0.0)) + GAP;
    }
    sy += safety_card(ui, m, v, Rect::new(side_x, sy, side_w, 0.0)) + GAP;
    let log_top = if two { y } else { sy };
    let log_h = (r.bottom() - log_top).max(150.0);
    log_card(ui, m, v, pv, Rect::new(r.x, log_top, main_w, log_h));
}

/// Post-exit ARP grace wait banner: shown once the uninstaller process tree has finished while
/// Windows still lists the program, with a live countdown and "Stop waiting" to check what is left
/// early (ArpStayed path; never cancels or kills the uninstaller).
fn arp_wait_notice(
    ui: &mut Ui,
    v: &View,
    pv: &UninstallPageView,
    x: f32,
    y: f32,
    w: f32,
) -> Option<f32> {
    let grace_secs = pv.arp_wait_secs?;
    let pal = ui.pal;
    let c =
        mdshared_ui::infobar::severity_colors_with(Severity::Info, &pal, ui.hc, InfoFill::Fixed);
    let bw = ui.small_button_w(strings::ACTION_STOP_WAITING, None);
    let tw = (w - 12.0 - 26.0 - 12.0 - bw - 12.0).max(80.0);
    let (drawn_text, a11y_text) = if pv.stopping_wait {
        (
            strings::WAIT_ARP_STOPPING.to_owned(),
            strings::WAIT_ARP_STOPPING.to_owned(),
        )
    } else {
        let elapsed = v
            .run
            .wait_since
            .map_or(0, |since| since.elapsed().as_secs());
        let left = grace_secs.saturating_sub(elapsed);
        let tail = pv.stop_wait_note.unwrap_or(strings::WAIT_ARP_HINT);
        (
            format!(
                "{} ({:02}:{:02} left). {tail}",
                strings::WAIT_ARP_BANNER,
                left / 60,
                left % 60
            ),
            format!("{}. {tail}", strings::WAIT_ARP_BANNER),
        )
    };
    let th =
        ui.p.paragraph_height(Face::Ui, 13.0, tw, &drawn_text)
            .max(18.0);
    let r = Rect::new(x, y, w, (th + 18.0).max(44.0));
    crate::paint::frame(ui.p, r, 5.0, c.fill, c.line);
    let ink = if ui.hc { pal.text } else { c.ink };
    ui.p.icon(glyph::CLOCK, 16.0, r.x + 20.0, r.y + 18.0, ink);
    let tx = r.x + 12.0 + 26.0;
    ui.p.paragraph(Face::Ui, 13.0, tx, r.y + 9.0, tw, &drawn_text, pal.text);
    ui.reg(
        id("ArpWaitText"),
        Rect::new(tx, r.y + 9.0, tw, th),
        Role::Text,
        &a11y_text,
        false,
    );
    ui.button(
        id("StopWaitingButton"),
        Rect::new(r.right() - 12.0 - bw, r.cy() - 13.0, bw, 26.0),
        strings::ACTION_STOP_WAITING,
        Style::Standard,
        None,
        !pv.stopping_wait,
    );
    Some(r.h)
}

/// "Firefox is still open…" as the mockup's warn notice (`.notice.warn`, the window glyph), with
/// Check again. Returns its height, when there is one.
fn running_notice(ui: &mut Ui, pv: &UninstallPageView, x: f32, y: f32, w: f32) -> Option<f32> {
    let pal = ui.pal;
    let running = pv.running.as_ref()?;
    let c =
        mdshared_ui::infobar::severity_colors_with(Severity::Warning, &pal, ui.hc, InfoFill::Fixed);
    let bw = ui.small_button_w(strings::confirm::CHECK_AGAIN, None);
    let tw = w - 12.0 - 26.0 - 12.0 - bw - 12.0;
    let th =
        ui.p.paragraph_height(Face::Ui, 13.0, tw, &running.text)
            .max(18.0);
    let r = Rect::new(x, y, w, (th + 18.0).max(44.0));
    crate::paint::frame(ui.p, r, 5.0, c.fill, c.line);
    let ink = if ui.hc { pal.text } else { c.ink };
    ui.p.icon(glyph::WINDOW, 16.0, r.x + 20.0, r.y + 18.0, ink);
    let tx = r.x + 12.0 + 26.0;
    ui.p.paragraph(Face::Ui, 13.0, tx, r.y + 9.0, tw, &running.text, pal.text);
    ui.reg(
        id("RunningText"),
        Rect::new(tx, r.y + 9.0, tw, th),
        Role::Text,
        &running.text,
        false,
    );
    ui.button(
        id("RecheckButton"),
        Rect::new(r.right() - 12.0 - bw, r.cy() - 13.0, bw, 26.0),
        strings::confirm::CHECK_AGAIN,
        Style::Standard,
        None,
        running.retry_enabled,
    );
    if let Some(tip) = running.retry_tooltip {
        ui.describe(tip);
    }
    Some(r.h)
}

/// "Command Purge is running" (mockup): the signer chip, the exact command once in a well
/// (`CommandText`), the moving bar while the uninstaller runs, and the run's route and its own
/// line under it. Returns its height.
fn command_card(ui: &mut Ui, m: &Model, pv: &UninstallPageView, r: Rect) -> f32 {
    let pal = ui.pal;
    let c = m.flow.page.controller();
    let run_row = pv.steps.iter().find(|s| s.step == UninstallStep::Run);
    let run = run_row.map_or(StepState::Pending, |s| s.state);
    // While the security prompt is up nothing runs: no "is running", no moving bar.
    // Once the uninstaller exits and enters the post-exit ARP wait, it has already run.
    let waiting_arp = run == StepState::Active && pv.arp_wait_secs.is_some();
    let running = run == StepState::Active && !pv.awaiting_prompt && !waiting_arp;
    let x = r.x + PAD_X;
    let w = r.w - 2.0 * PAD_X;
    let title = match run {
        StepState::Active if running => "Command Purge is running",
        StepState::Active if waiting_arp => "Command Purge ran",
        StepState::Active | StepState::Pending => "Command Purge will run",
        _ => "Command Purge ran",
    };
    // The line under the bar: the route at the left, the Run step's own line at the right, both
    // whole. When they do not fit side by side the step's line goes under the route, wrapped
    // (it names the security prompt's code and what to do).
    let mode = match (&pv.command, c.quiet()) {
        (None, _) => "",
        (Some(_), true) => " \u{b7} quiet uninstall",
        (Some(_), false) => " \u{b7} interactive uninstall",
    };
    let route = if mode.is_empty() {
        pv.route_detail.clone()
    } else {
        format!("{}{mode}", pv.route_detail.trim_end_matches('.'))
    };
    let detail = run_row.and_then(|s| s.detail.clone()).unwrap_or_default();
    let route_w = ui.p.measure(Face::Ui, 12.0, &route);
    let detail_w = ui.p.measure(Face::Ui, 12.0, &detail);
    let side_by_side = detail.is_empty() || route_w + 16.0 + detail_w <= w;
    let under_h = if side_by_side {
        0.0
    } else {
        4.0 + ui.p.paragraph_height(Face::Ui, 12.0, w, &detail)
    };
    // The height first: the title row, the well, the bar, the line under it.
    let well_w = w - 24.0;
    let one = ui.p.paragraph_height(Face::Mono, 12.0, well_w, "C");
    let command_h = match &pv.command {
        Some(cmd) => {
            ui.p.paragraph_height_wrapped(Face::Mono, 12.0, well_w, cmd, Wrap::Anywhere)
                .max(one)
        }
        None => {
            ui.p.paragraph_height(Face::Ui, 13.0, well_w, &pv.route_detail)
        }
    };
    let well_h = command_h + 16.0;
    let h = PAD_Y + 22.0 + 10.0 + well_h + 10.0 + 3.0 + 10.0 + 18.0 + under_h + PAD_Y;
    let card = Rect::new(r.x, r.y, r.w, h);
    ui.card(card);
    let mut y = card.y + PAD_Y;
    ui.text(
        id("CommandTitle"),
        Face::Semibold,
        14.0,
        x,
        y + 11.0,
        title,
        pal.text,
        w * 0.55,
    );
    // The signer, at the right of the title (mockup: "Signed by Mozilla Corporation").
    let signed = c.signer().is_some_and(|s| !s.is_empty());
    let (tone, g) = if signed {
        (StatusTone::Success, glyph::SHIELD)
    } else {
        (StatusTone::Neutral, glyph::INFO)
    };
    // A long signer is cut short inside its chip (its whole name is the node's) rather than
    // running past the card (compact width).
    let room = (w - ui.p.measure(Face::Semibold, 14.0, title).min(w * 0.55) - 12.0).max(60.0);
    let badge = StatusBadge::new(&pv.signer, tone).glyph(g);
    let cw = status_badge_width(ui.p, badge).min(room);
    let signer_rect = Rect::new(
        x + w - cw,
        y + (22.0 - STATUS_BADGE_H) / 2.0,
        cw,
        STATUS_BADGE_H,
    );
    draw_status_badge(ui.p, &pal, signer_rect, badge, ui.hc);
    ui.reg(id("SignerText"), signer_rect, Role::Text, &pv.signer, false);
    y += 22.0 + 10.0;
    let well = Rect::new(x, y, w, well_h);
    ui.well(well);
    match &pv.command {
        Some(cmd) => {
            ui.p.paragraph_wrapped(
                Face::Mono,
                12.0,
                well.x + 12.0,
                well.y + 8.0,
                well_w,
                cmd,
                pal.text,
                Wrap::Anywhere,
            );
            ui.reg(
                id("CommandText"),
                Rect::new(well.x + 12.0, well.y + 8.0, well_w, command_h),
                Role::Text,
                cmd,
                false,
            );
        }
        None => {
            // Before the record step there is no command yet: the route line says why.
            ui.p.paragraph(
                Face::Ui,
                13.0,
                well.x + 12.0,
                well.y + 8.0,
                well_w,
                &pv.route_detail,
                pal.muted,
            );
        }
    }
    y += well_h + 10.0;
    // The mockup's `.prog`: 3 high, the accent moving over the track while the uninstaller runs.
    let bar = Rect::new(x, y, w, 3.0);
    if running || waiting_arp {
        ui.progress(id("StepProgress"), bar, None, title);
    } else {
        ui.p.rbox(bar, 1.5, pal.hover);
    }
    y += 3.0 + 10.0;
    // The route at the left (`RouteDetailText`), the Run step's own line (`RunStateText`) at the
    // right, or under it when the two do not fit on one line.
    let dw = if side_by_side { detail_w } else { 0.0 };
    let rw = if side_by_side && !detail.is_empty() {
        (w - dw - 16.0).max(40.0)
    } else {
        w
    };
    let shown = ui.p.elide(Face::Ui, 12.0, &route, rw);
    ui.text(
        id("RouteDetailText"),
        Face::Ui,
        12.0,
        x,
        y + 9.0,
        &shown,
        pal.muted,
        rw,
    );
    ui.say_whole(&route);
    ui.reg(
        id("RouteText"),
        Rect::new(x, y, 1.0, 18.0),
        Role::Text,
        pv.route_text,
        false,
    );
    if !detail.is_empty() && side_by_side {
        ui.text(
            id("RunStateText"),
            Face::Ui,
            12.0,
            x + w - dw,
            y + 9.0,
            &detail,
            pal.muted,
            dw + 2.0,
        );
    } else if !detail.is_empty() {
        let dy = y + 18.0 + 4.0;
        let dh = ui.p.paragraph(Face::Ui, 12.0, x, dy, w, &detail, pal.muted);
        ui.reg(
            id("RunStateText"),
            Rect::new(x, dy, w, dh),
            Role::Text,
            &detail,
            false,
        );
    }
    h
}

/// "What it is doing" (mockup): the run's log, time-ordered, in a mono well with the time in
/// the accent; it follows its end while the user is there (`feed`). Under it the watch's own
/// summary (`TraceStatusText`), or where the lines come from.
fn log_card(ui: &mut Ui, m: &Model, v: &mut View, pv: &UninstallPageView, r: Rect) {
    let pal = ui.pal;
    ui.card(r);
    let x = r.x + PAD_X;
    let w = r.w - 2.0 * PAD_X;
    let mut y = r.y + PAD_Y;
    ui.text(
        id("RunLogTitle"),
        Face::Semibold,
        14.0,
        x,
        y + 11.0,
        "What it is doing",
        pal.text,
        w * 0.6,
    );
    if m.flow.page.is_busy() {
        let cw = ui.chip_w("live");
        ui.chip(x + w - cw, y + 11.0, "live", Tone::Accent);
    }
    y += 22.0 + 10.0;
    let foot_h = 18.0;
    let well = Rect::new(x, y, w, (r.bottom() - PAD_Y - foot_h - 8.0 - y).max(40.0));
    ui.well(well);
    let c = m.flow.page.controller();
    let log: &[LogEntry] = c.log();
    let inner = Rect::new(well.x + 12.0, well.y + 8.0, well.w - 24.0, well.h - 16.0);
    let text_w = (inner.w - LOG_TIME_W - LOG_GAP).max(40.0);
    // The feed: one item per line, its height measured at this width.
    let s = &mut v.run;
    s.feed.set_view(inner.h);
    if (s.feed_w - text_w).abs() > 0.5 {
        s.feed.clear();
        s.feed_w = text_w;
    }
    while s.feed.len() < log.len() {
        let e = &log[s.feed.len()];
        let h =
            ui.p.paragraph_height_wrapped(Face::Mono, 12.0, text_w, &e.text, Wrap::Anywhere)
                .max(LOG_LINE);
        s.feed.push(h);
    }
    s.log_area = inner;
    let old = ui.clip(inner);
    // The keyboard reaches the log (arrows, Page Up and Down, Home and End scroll it: `log_key`
    // in app.rs), and every line is in the tree, in view or not, so the whole log can be read.
    ui.reg(
        id("RunLog"),
        inner,
        Role::List,
        "What it is doing",
        !log.is_empty(),
    );
    if log.is_empty() {
        ui.p.text(
            Face::Ui,
            12.5,
            inner.x,
            inner.y + 9.0,
            "Nothing yet.",
            pal.muted,
            inner.w,
        );
    }
    let time_ink = if ui.hc { pal.text } else { pal.accent };
    let shown = v.run.feed.visible();
    for (i, e) in log.iter().enumerate() {
        let lr = v.run.feed.rect(inner, i);
        let time = v.run.log.get(i).cloned().unwrap_or_default();
        // A gap line (the watch off, events missed) says so by name.
        let said = if e.gap {
            format!("{time}, {}, gap: {}", e.source.word(), e.text)
        } else {
            format!("{time}, {}: {}", e.source.word(), e.text)
        };
        if !shown.contains(&i) {
            // Out of view: in the tree, at the list's edge, with nothing drawn.
            ui.reg(
                Id("RunLogLine", i as u32 + 1),
                crate::ui::within(lr, inner),
                Role::Entry("RunLog"),
                &said,
                false,
            );
            continue;
        }
        ui.p.text(
            Face::Mono,
            12.0,
            lr.x,
            lr.y + 9.0,
            &time,
            time_ink,
            LOG_TIME_W,
        );
        // A gap (the watch off, events dropped) is marked in the quieter ink.
        let ink = if e.gap { pal.muted } else { pal.text };
        ui.p.paragraph_wrapped(
            Face::Mono,
            12.0,
            lr.x + LOG_TIME_W + LOG_GAP,
            lr.y,
            text_w,
            &e.text,
            ink,
            Wrap::Anywhere,
        );
        ui.reg(
            Id("RunLogLine", i as u32 + 1),
            crate::ui::within(lr, inner),
            Role::Entry("RunLog"),
            &said,
            false,
        );
    }
    ui.p.restore(old);
    ui.ring(id("RunLog"), well, 8.0);
    let (content, view, off) = (
        v.run.feed.content() as f32,
        inner.h,
        v.run.feed.scroll() as f32,
    );
    if content > view + 0.5
        && let Some((track, thumb)) = mdshared_ui::scroll::scrollbar(
            Rect::new(well.x, well.y + 2.0, well.w - 3.0, well.h - 4.0),
            content,
            view,
            off,
        )
    {
        mdshared_ui::scroll::draw_scrollbar(ui.p, &pal, track, thumb, false);
    }
    let fy = well.bottom() + 8.0 + 9.0;
    let (fid, text) = match &pv.trace_text {
        Some(text) => (id("TraceStatusText"), text.as_str()),
        None => (
            id("RunLogSource"),
            "Source: Purge\u{2019}s watch of the uninstaller \u{b7} gaps are marked when monitoring is off.",
        ),
    };
    let shown = ui.p.elide(Face::Ui, 12.0, text, w);
    ui.text(fid, Face::Ui, 12.0, x, fy, &shown, pal.muted, w);
    ui.say_whole(text);
}

/// The Queue card (mockup): each program with its tile, its line and its chip (Done, Now,
/// Queued, Paused); the one running now on the selected row fill. Returns its height.
fn queue_card(ui: &mut Ui, rows: &[QueueRow], r: Rect) -> f32 {
    let pal = ui.pal;
    let row_h = 44.0;
    let h = PAD_Y + 22.0 + 8.0 + rows.len() as f32 * (row_h + 2.0) + PAD_Y - 2.0;
    let card = Rect::new(r.x, r.y, r.w, h);
    ui.card(card);
    let x = card.x + PAD_X - 8.0;
    let w = card.w - 2.0 * (PAD_X - 8.0);
    ui.text(
        id("QueueTitle"),
        Face::Semibold,
        14.0,
        card.x + PAD_X,
        card.y + PAD_Y + 11.0,
        "Queue",
        pal.text,
        w,
    );
    let mut y = card.y + PAD_Y + 22.0 + 8.0;
    ui.reg(
        id("QueueList"),
        Rect::new(x, y, w, rows.len() as f32 * (row_h + 2.0)),
        Role::List,
        "Queue",
        false,
    );
    for (k, row) in rows.iter().enumerate() {
        let rr = Rect::new(x, y, w, row_h);
        if row.state == QueueState::Now {
            let fill = super::programs::rowsel(ui);
            ui.p.rbox(rr, 5.0, fill);
        }
        let tile = Rect::new(rr.x + 8.0, rr.cy() - 14.0, 28.0, 28.0);
        ui.tile(tile, &row.name, &row.name);
        let word = row.state.word();
        let tone = match row.state {
            QueueState::Done => Tone::Good,
            QueueState::Now => Tone::Accent,
            QueueState::Queued | QueueState::Paused => Tone::Neutral,
        };
        let cw = ui.chip_w(word);
        ui.chip(rr.right() - 8.0 - cw, rr.cy(), word, tone);
        let tx = tile.right() + 10.0;
        let tw = rr.right() - 8.0 - cw - 10.0 - tx;
        let name = ui.p.elide(Face::Ui, 13.0, &row.name, tw);
        ui.p.text(Face::Ui, 13.0, tx, rr.cy() - 8.0, &name, pal.text, tw);
        let d = ui.p.elide(Face::Ui, 12.0, &row.detail, tw);
        ui.p.text(Face::Ui, 12.0, tx, rr.cy() + 9.0, &d, pal.muted, tw);
        let said = format!("{}, {word}, {}", row.name, row.detail);
        ui.reg(
            Id("QueueRow", k as u32 + 1),
            rr,
            Role::Entry("QueueList"),
            &said,
            false,
        );
        y += row_h + 2.0;
    }
    h
}

/// The Safety net (mockup; TK-16's checklist rows): the restore point's actual outcome,
/// quarantine first and the way back, each "State: sentence" for a reader; guarantees are "In
/// place", never "Done". Returns its height.
fn safety_card(ui: &mut Ui, m: &Model, v: &View, r: Rect) -> f32 {
    let pal = ui.pal;
    // The restore point is made at the cleanup step: its outcome is this program's only once
    // its move is done (the leftovers page may still hold the last program's).
    let l = &m.flow.leftovers;
    let ours = !m.flow.showing_external()
        && l.scan()
            .is_none_or(|scan| scan.mode != purge_model::ScanMode::External)
        && matches!(l.phase(), LeftoversPhase::Result | LeftoversPhase::Undone)
        && l.program_name() == v.run.program;
    let rows = safety::rows(
        m.flow.page.controller().restore_point(),
        if ours { l.restore_outcome() } else { None },
        v.run.restore_at.as_deref(),
    );
    let x = r.x + PAD_X;
    let w = r.w - 2.0 * PAD_X;
    let tw = w - 24.0;
    let mut heights = Vec::with_capacity(rows.len());
    for row in &rows {
        heights.push(
            ui.p.paragraph_height(Face::Ui, 12.5, tw, &row.text)
                .max(18.0),
        );
    }
    let list_h: f32 = heights.iter().map(|h| h + 6.0).sum::<f32>() - 6.0;
    let h = PAD_Y + 22.0 + 8.0 + list_h + PAD_Y;
    let card = Rect::new(r.x, r.y, r.w, h);
    ui.card(card);
    ui.text(
        id("SafetyTitle"),
        Face::Semibold,
        14.0,
        x,
        card.y + PAD_Y + 11.0,
        safety::TITLE,
        pal.text,
        w,
    );
    let mut y = card.y + PAD_Y + 22.0 + 8.0;
    ui.reg(
        id("SafetyNet"),
        Rect::new(x, y, w, list_h),
        Role::List,
        safety::TITLE,
        false,
    );
    for (k, (row, rh)) in rows.iter().zip(&heights).enumerate() {
        let (g, tone) = match row.state {
            SafetyState::Done | SafetyState::InPlace => (glyph::CHECK, Some(LeadTone::Success)),
            SafetyState::Planned => (glyph::CLOCK, None),
            SafetyState::Warning => (glyph::WARN, Some(LeadTone::Warning)),
            SafetyState::Off => (glyph::MINUS, None),
        };
        // The glyph is decoration: the row's name says its state.
        // The toolkit's tone ink; a contrast theme draws every glyph in the text colour.
        let ink = match tone {
            _ if ui.hc => pal.text,
            Some(t) => t.colour(&pal),
            None => pal.muted,
        };
        ui.p.icon(g, 14.0, x + 9.0, y + 9.0, ink);
        ui.p.paragraph(Face::Ui, 12.5, x + 24.0, y, tw, &row.text, pal.text);
        ui.reg(
            Id("SafetyRow", k as u32 + 1),
            Rect::new(x, y, w, *rh),
            Role::Entry("SafetyNet"),
            &row.said(),
            false,
        );
        y += rh + 6.0;
    }
    h
}

/// The card of the next queued program, with Skip (DESIGN_1_0: Skip and Resume are kept).
/// Returns its height, when there is one.
fn next_card(
    ui: &mut Ui,
    pv: &UninstallPageView,
    paused: bool,
    left: f32,
    y: f32,
    w: f32,
) -> Option<f32> {
    let pal = ui.pal;
    let next = pv.next.as_ref()?;
    let card = Rect::new(left, y, w, 66.0);
    ui.card(card);
    ui.p.icon(glyph::RIGHT, 18.0, card.x + 27.0, card.cy(), pal.accent);
    let mut list = Vec::new();
    // A paused queue goes on from here too (the review, the receipt and the skipped card have
    // no run header with its Resume queue).
    if paused {
        list.push((
            id("ResumeQueueButton"),
            strings::RESUME_QUEUE,
            Style::Standard,
            Some(glyph::PLAY),
            true,
        ));
    }
    list.extend([
        (id("SkipButton"), "Skip", Style::Standard, None, true),
        (
            id("NextButton"),
            next.button.as_str(),
            Style::Accent,
            None,
            next.enabled,
        ),
    ]);
    let bx = ui.buttons_right(card.right() - 18.0, card.cy() - BUTTON_H / 2.0, &list);
    if let Some(tip) = next.tooltip {
        ui.describe(tip);
    }
    // The Skip button's name says whom it skips.
    if let Some(c) = ui.ctls.iter_mut().rev().find(|c| c.id == id("SkipButton")) {
        c.label = next.skip_name.clone();
    }
    let tw = bx - 16.0 - (card.x + 50.0);
    let t = ui.p.elide(Face::Semibold, 14.0, &next.text, tw);
    ui.text(
        id("NextText"),
        Face::Semibold,
        14.0,
        card.x + 50.0,
        card.cy() - 9.0,
        &t,
        pal.text,
        tw,
    );
    ui.say_whole(&next.text);
    let detail = next.tooltip.unwrap_or(next.detail);
    let d = ui.p.elide(Face::Ui, 12.0, detail, tw);
    ui.text(
        id("NextDetail"),
        Face::Ui,
        12.0,
        card.x + 50.0,
        card.cy() + 10.0,
        &d,
        pal.muted,
        tw,
    );
    ui.say_whole(detail);
    Some(card.h)
}

/// 1.0's idle Uninstall page (mockup `centre`): a card up to 620 wide, centred, padding 28 and
/// 10 between its parts: the bin on a 52 tile of the `on` colour, "No uninstall in progress",
/// what an uninstall does, and the primary "Go to Programs".
fn idle_card(ui: &mut Ui, left: f32, right: f32, y: f32, text: &str) {
    const TITLE: &str = "No uninstall in progress";
    const GO: &str = "Go to Programs";
    let pal = ui.pal;
    let cw = (right - left).min(620.0);
    let tw = cw - 56.0;
    let lines = ui.p.paragraph_lines(Face::Ui, 13.0, tw, text, pal.muted);
    let line_h = lines.last().map_or(0.0, |l| l.y + l.height);
    let card = Rect::new(
        (left + (right - left - cw) / 2.0).round(),
        y,
        cw,
        28.0 + 52.0 + 10.0 + 22.0 + 10.0 + line_h + 10.0 + BUTTON_H + 28.0,
    );
    ui.card(card);
    ui.reg(id("EmptyCard"), card, Role::Text, TITLE, false);
    let cx = card.cx();
    let tile = Rect::new((cx - 26.0).round(), card.y + 28.0, 52.0, 52.0);
    let (on, _) = mdshared_ui::tokens::selected(&pal, ui.hc);
    ui.p.rbox(tile, 14.0, on);
    let ink = if ui.hc { pal.text } else { pal.accent };
    ui.p.icon(glyph::DELETE, 24.0, tile.cx(), tile.cy(), ink);
    let ty = tile.bottom() + 10.0;
    ui.p.text_center(
        Face::Semibold,
        16.0,
        Rect::new(card.x, ty, cw, 22.0),
        TITLE,
        pal.text,
    );
    let py = ty + 22.0 + 10.0;
    for l in &lines {
        let piece = text.get(l.range.clone()).unwrap_or("").trim_end();
        ui.p.text_center(
            Face::Ui,
            13.0,
            Rect::new(card.x + 28.0, py + l.y, tw, l.height),
            piece,
            pal.muted,
        );
    }
    ui.reg(
        id("EmptyText"),
        Rect::new(card.x + 28.0, py, tw, line_h),
        Role::Text,
        text,
        false,
    );
    let bw = ui.button_w(GO, Some(glyph::OUTLINE));
    ui.button(
        id("GoPrograms"),
        Rect::new((cx - bw / 2.0).round(), py + line_h + 10.0, bw, BUTTON_H),
        GO,
        Style::Accent,
        Some(glyph::OUTLINE),
        true,
    );
}
