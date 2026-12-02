//! The toolkit dialog's window: the toolkit's host loop ([`mdshared_ui::host`]) around one
//! [`Prompt`] at a time. It turns the host's events into calls on the prompt, draws it
//! ([`super::draw`]), gives UI Automation its tree ([`super::access`]) and tells its [`Desk`] when the
//! dialog is up and how it ended. It decides nothing itself: every rule is the prompt's.
//!
//! **One window for the whole process.** The host's loop can be made once in a process, and only on
//! the thread the process started on, so the window lives as long as the broker and is hidden between
//! dialogs. Before it is hidden it is painted blank, and a dialog is drawn before it counts as shown,
//! so that the words of one dialog are never on screen as another.
//!
//! **The window is the broker's alone.** It has no owner window and is never made a child of
//! another; the host creates it as a top-level window of this process. It asks for the foreground
//! once per dialog with a plain `SetForegroundWindow` ([`purge_win::topwindow::raise`]), which works
//! because the UI called `AllowSetForegroundWindow` for the broker, and flashes otherwise.

use std::sync::Arc;

use mdshared_text::FixedFonts;
use mdshared_ui::a11y::{self, Request, Tree};
use mdshared_ui::cursor::Cursor;
use mdshared_ui::gfx::{Gfx, Painter, Rect};
use mdshared_ui::host::{App, Button, Config, Cx, Event, Proxy};
use mdshared_ui::scroll::offset_for_thumb;
use purge_win::taskdialog::Outcome;
use purge_win::topwindow::{self, Placement};
use winit::dpi::LogicalSize;
use winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
use winit::window::WindowButtons;

use super::super::sheet::Sheet;
use super::access;
use super::draw::{Frame, Hit, Layout, MIN_HEIGHT, Metrics, WIDTH, draw, measure, saw};
use super::look::Look;
#[cfg(feature = "rig-panic")]
use super::rig::{self, RigPanic};
use super::state::{Did, Prompt, Scroll};

/// What reaches the window from other threads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Msg {
    /// Dialog `id` is waiting at the desk: take it and show it.
    Show(u64),
    /// Dialog `id` is no longer wanted (the broker is ending): take it down. Its answer is the
    /// desk's business already.
    Close(u64),
    /// End the loop. Only the preview sends it: the broker's window lives as long as the broker.
    Quit,
}

/// Who the window shows dialogs for: the broker's consent service, or the preview.
pub trait Desk: 'static {
    /// The loop runs; `proxy` reaches it from any thread.
    fn started(&self, proxy: Proxy<Msg>);
    /// The dialog to show: `id`'s, or with `None` whichever is waiting. `None` when it is no
    /// longer wanted. A dialog is handed out once.
    fn take(&self, id: Option<u64>) -> Option<(u64, Arc<Sheet>)>;
    /// Dialog `id` is on screen and can be answered.
    fn shown(&self, id: u64);
    /// Dialog `id` was answered.
    fn answered(&self, id: u64, outcome: Outcome);
    /// The window exists and `hwnd` is its handle, for as long as the loop runs. Nothing by
    /// default.
    fn window(&self, hwnd: isize) {
        let _ = hwnd;
    }
    /// A frame of dialog `id` was drawn into `p`; `open_for_ms` since it was first on screen. For
    /// the preview's pictures; nothing by default.
    fn frame(&self, id: u64, p: &mut Painter, open_for_ms: u128) {
        let _ = (id, p, open_for_ms);
    }
}

/// The dialog on screen.
struct Open {
    id: u64,
    prompt: Prompt,
    metrics: Option<Metrics>,
    layout: Option<Layout>,
    scroll: f32,
    /// A frame of it was drawn for the window while the window was on screen. The host presents a
    /// frame when the drawing returns, so the frame after this one finds the dialog on screen.
    drawn: bool,
    /// The desk was told it is up.
    told: bool,
    /// Which dialog of the window's it is, counted from 1 when the desk is told it is up; 0
    /// before.
    #[cfg(feature = "rig-panic")]
    nth: u32,
}

impl Open {
    /// The window's size or scale changed: the next frame measures the sheet again, and what was
    /// seen of an attention row not yet wholly seen is forgotten, since its parts are not where
    /// they were (review S-E; the Fable review's S7: dropping the metrics here alone made the
    /// draw's own check see nothing to forget).
    fn remeasure(&mut self) {
        if self.metrics.take().is_some() {
            self.prompt.measured_again();
        }
    }
}

/// The window's application.
pub struct ConsentApp<D: Desk> {
    desk: D,
    client_pid: Option<u32>,
    /// Measures a sheet before its first frame, to size the window.
    gfx: Gfx,
    look: Look,
    /// A look given by hand (the preview); the system's otherwise.
    fixed_look: Option<Look>,
    open: Option<Open>,
    hover: Option<Hit>,
    pressed: Option<Hit>,
    /// The thumb is dragged: where on it the pointer took hold.
    grip: Option<f32>,
    /// The blank frame is drawn; the window is hidden at the next wake.
    hide: bool,
    /// Held for this window's lifetime, on its owning thread.
    close_guard: Option<topwindow::ConsentCloseGuard>,
    /// Dialogs the desk was told are up.
    #[cfg(feature = "rig-panic")]
    shown: u32,
    /// The rig's panic (S-F, [`rig`]); `None` but in a rig run.
    #[cfg(feature = "rig-panic")]
    rig: Option<RigPanic>,
}

/// The host's configuration for the initially hidden consent window, including the fonts (TK-1).
/// The window gets its final size and position when the application takes a prompt from the desk.
pub fn window_config(dark: bool, fonts: &FixedFonts) -> Config {
    // The toolkit rasterises glyphs with DirectWrite from `f70174e` on, unless the environment
    // (`MDSHARED_DIRECTWRITE`, the caller's, T7) says otherwise. Said here, the environment no
    // longer counts: the elevated window draws the same way whoever started it.
    mdshared_text::text::set_directwrite_default(true);
    Config::new(super::super::text::TITLE)
        .size(WIDTH, MIN_HEIGHT)
        .min_size(WIDTH, MIN_HEIGHT)
        .app_id("Purge")
        .dark(dark)
        .fonts(fonts.clone())
}

/// The size a dialog for `sheet` opens at, logical px, on a screen whose work area is `work_h` high.
fn opening_size(gfx: &mut Gfx, sheet: &Sheet, scale: f32, work_h: f32) -> (f32, f32) {
    let mut scratch = mdshared_text::Bitmap::new(1, 1);
    let m = measure(
        &mut Painter::new(&mut scratch, gfx, scale),
        sheet,
        WIDTH,
        scale,
    );
    (WIDTH, m.window_height(work_h - 48.0))
}

impl<D: Desk> ConsentApp<D> {
    /// An application that shows the desk's dialogs. `look`: a look given by hand, or `None` for
    /// the system's. `fonts`: what it measures with, the files the host draws with
    /// (`Config::fonts`, [`super::fonts`]).
    pub fn new(desk: D, look: Option<Look>, fonts: &FixedFonts, client_pid: Option<u32>) -> Self {
        ConsentApp {
            desk,
            client_pid,
            gfx: Gfx::with_fonts(fonts),
            look: look.unwrap_or_else(|| Look::of(false, false)),
            fixed_look: look,
            open: None,
            hover: None,
            pressed: None,
            grip: None,
            hide: false,
            close_guard: None,
            #[cfg(feature = "rig-panic")]
            shown: 0,
            #[cfg(feature = "rig-panic")]
            rig: None,
        }
    }

    /// The rig's panic (S-F): this window's thread panics in the first frame of the dialog
    /// [`RigPanic`] names that is drawn its time after that dialog was on screen. `None` changes
    /// nothing.
    #[cfg(feature = "rig-panic")]
    pub fn with_rig_panic(mut self, rig: Option<RigPanic>) -> ConsentApp<D> {
        self.rig = rig;
        self
    }

    /// When the dialog up must panic for the rig, if it must.
    #[cfg(feature = "rig-panic")]
    fn rig_due(&self, open: &Open) -> Option<std::time::Instant> {
        self.rig?.due(open.nth, open.prompt.opened_at()?)
    }

    fn hwnd(cx: &Cx<'_, Msg>) -> Option<isize> {
        match cx.window().window_handle().ok()?.as_raw() {
            RawWindowHandle::Win32(h) => Some(h.hwnd.get()),
            _ => None,
        }
    }

    fn retheme(&mut self, cx: &mut Cx<'_, Msg>) {
        self.look = self
            .fixed_look
            .unwrap_or_else(|| Look::system(cx.high_contrast()));
        cx.set_dark(self.look.pal.dark);
        cx.request_redraw_all();
    }

    /// Takes a prompt from the desk and computes its placement before making the window visible.
    fn show(&mut self, cx: &mut Cx<'_, Msg>, id: Option<u64>) {
        let Some((id, sheet)) = self.desk.take(id) else {
            return;
        };
        if let Some(old) = self.open.take() {
            // Never two at once: the one before is closed as Cancel.
            self.desk.answered(old.id, Outcome::Declined);
        }
        Self::restore(cx);
        cx.hide_window();
        if !self.place(cx, &sheet) {
            // The toolkit did not show this prompt. The service can use the TaskDialog.
            cx.exit();
            return;
        }
        self.open = Some(Open {
            id,
            prompt: Prompt::new(sheet),
            metrics: None,
            layout: None,
            scroll: 0.0,
            drawn: false,
            told: false,
            #[cfg(feature = "rig-panic")]
            nth: 0,
        });
        self.hover = None;
        self.pressed = None;
        self.grip = None;
        self.hide = false;
        self.reveal_if_sized(cx);
    }

    fn place(&mut self, cx: &Cx<'_, Msg>, sheet: &Sheet) -> bool {
        let (Some(hwnd), Some(placement)) =
            (Self::hwnd(cx), Placement::for_client(self.client_pid))
        else {
            return false;
        };
        if !placement.prepare_hidden(hwnd) {
            return false;
        }
        let mut monitor = topwindow::window_monitor(hwnd);
        let mut scale = cx.window().scale_factor();
        for _ in 0..2 {
            let work_h = placement.work_height() as f32 / scale as f32;
            let (w, h) = opening_size(&mut self.gfx, sheet, scale as f32, work_h);
            let size = LogicalSize::new(w, h).to_physical::<i32>(scale);
            // The host's non-resizable frameless window has the specified client size.
            if !placement.size_and_center(hwnd, (size.width, size.height)) {
                return false;
            }
            let next_monitor = topwindow::window_monitor(hwnd);
            let next_scale = cx.window().scale_factor();
            if (next_monitor, next_scale) == (monitor, scale) {
                return true;
            }
            // The final size can finish crossing a monitor boundary that the pre-move alone
            // did not cross. Winit may have moved and resized the window inside SetWindowPos.
            (monitor, scale) = (next_monitor, next_scale);
        }
        false
    }

    /// SetWindowPos runs synchronously, but the host learns the new size and scale from winit
    /// events. Wait for that layout before asking the host to paint and reveal the prompt.
    fn reveal_if_sized(&self, cx: &mut Cx<'_, Msg>) {
        if self.open.is_some() && cx.hidden() {
            let (w, h) = cx.size();
            let scale = f64::from(cx.scale());
            if scale as f32 == cx.window().scale_factor() as f32
                && LogicalSize::new(w, h).to_physical::<u32>(scale) == cx.window().inner_size()
            {
                cx.show_window();
            }
        }
    }

    /// Brings the window back from the taskbar if it is there (review S8). The host draws nothing
    /// in a minimized window, so a dialog put in one would never count as shown, and one taken
    /// down in one would keep its words (the taskbar shows them) and never be hidden. The window
    /// has no minimize box ([`App::start`]); this is for whatever minimizes it all the same.
    fn restore(cx: &mut Cx<'_, Msg>) {
        if cx.window().is_minimized() == Some(true) {
            cx.window().set_minimized(false);
        }
    }

    /// The dialog ended: the desk is told, and the window is painted blank and then hidden.
    fn finish(&mut self, cx: &mut Cx<'_, Msg>, outcome: Outcome) {
        if let Some(open) = self.open.take() {
            self.desk.answered(open.id, outcome);
        }
        self.take_down(cx);
    }

    fn take_down(&mut self, cx: &mut Cx<'_, Msg>) {
        self.open = None;
        self.hover = None;
        self.pressed = None;
        self.grip = None;
        self.hide = false;
        // The blank frame must be drawn for the window to be hidden: see `restore`.
        Self::restore(cx);
        cx.request_redraw_all();
    }

    fn did(&mut self, cx: &mut Cx<'_, Msg>, did: Did) {
        match did {
            Did::Nothing => {}
            Did::Changed => cx.request_redraw_all(),
            Did::Scroll(by) => self.scroll(cx, by),
            Did::Answered(outcome) => self.finish(cx, outcome),
        }
    }

    fn scroll_to(&mut self, cx: &mut Cx<'_, Msg>, to: f32) {
        let Some(open) = self.open.as_mut() else {
            return;
        };
        let max = open.layout.as_ref().map_or(0.0, |l| l.max_scroll);
        let to = if to.is_finite() {
            to.clamp(0.0, max)
        } else {
            0.0
        };
        if to != open.scroll {
            open.scroll = to;
            cx.request_redraw_all();
        }
    }

    fn scroll(&mut self, cx: &mut Cx<'_, Msg>, by: Scroll) {
        let Some(open) = self.open.as_ref() else {
            return;
        };
        // Before the first layout nothing moves: there is nothing to scroll yet.
        let Some(to) = open.layout.as_ref().map(|l| l.scrolled(by)) else {
            return;
        };
        self.scroll_to(cx, to);
    }

    fn hit(&self, x: f32, y: f32) -> Option<Hit> {
        self.open
            .as_ref()
            .and_then(|o| o.layout.as_ref())
            .and_then(|l| l.hit(x, y))
    }

    fn pointer_move(&mut self, cx: &mut Cx<'_, Msg>, x: f32, y: f32) {
        if let (Some(grip), Some(open)) = (self.grip, self.open.as_ref())
            && let (Some(lay), Some(m)) = (open.layout.as_ref(), open.metrics.as_ref())
            && let Some((track, thumb)) = lay.bar
        {
            let to = offset_for_thumb(track, thumb.h, y - grip, m.content_h, lay.body.h);
            self.scroll_to(cx, to);
            return;
        }
        let hover = self.hit(x, y);
        if hover != self.hover {
            self.hover = hover;
            cx.request_redraw_all();
        }
        cx.set_cursor(Cursor::Default);
    }

    fn press(&mut self, cx: &mut Cx<'_, Msg>, x: f32, y: f32) {
        let now = cx.now();
        let hit = self.hit(x, y);
        let Some(open) = self.open.as_mut() else {
            return;
        };
        match hit {
            Some(Hit::Ctl(ctl)) => {
                self.pressed = hit;
                open.prompt.pointer_on(ctl, now);
            }
            Some(Hit::Thumb) => {
                self.pressed = hit;
                let top = open
                    .layout
                    .as_ref()
                    .and_then(|l| l.bar)
                    .map_or(y, |(_, thumb)| thumb.y);
                self.grip = Some(y - top);
                open.prompt.pointer_used();
            }
            Some(Hit::Track) => {
                open.prompt.pointer_used();
                let above = open
                    .layout
                    .as_ref()
                    .and_then(|l| l.bar)
                    .is_some_and(|(_, thumb)| y < thumb.y);
                self.scroll(cx, Scroll::Pages(if above { -1 } else { 1 }));
            }
            Some(Hit::Title) => {
                open.prompt.pointer_used();
                cx.drag_window();
            }
            None => {
                open.prompt.pointer_used();
            }
        }
        cx.request_redraw_all();
    }

    fn release(&mut self, cx: &mut Cx<'_, Msg>, x: f32, y: f32) {
        let now = cx.now();
        self.pressed = None;
        self.grip = None;
        cx.request_redraw_all();
        // What a click is, and whether this was one, is the prompt's to say.
        let over = match self.hit(x, y) {
            Some(Hit::Ctl(ctl)) => Some(ctl),
            _ => None,
        };
        let Some(open) = self.open.as_mut() else {
            return;
        };
        let did = open.prompt.pointer_up(over, now);
        self.did(cx, did);
    }

    /// The press held, if any, is gone without a release.
    fn let_go(&mut self) {
        self.pressed = None;
        self.grip = None;
        if let Some(open) = self.open.as_mut() {
            open.prompt.let_go();
        }
    }

    fn action(&mut self, cx: &mut Cx<'_, Msg>, request: Request) {
        let now = cx.now();
        let Some(open) = self.open.as_mut() else {
            return;
        };
        let did = match request {
            Request::Click(node) => match access::ctl_of(node) {
                Some(ctl) => open.prompt.press(ctl, now),
                None => Did::Nothing,
            },
            Request::Focus(node) => match access::ctl_of(node) {
                Some(ctl) => open.prompt.focus_on(ctl, now),
                None => Did::Nothing,
            },
            _ => Did::Nothing,
        };
        self.did(cx, did);
    }
}

impl<D: Desk> App for ConsentApp<D> {
    type Message = Msg;

    fn start(&mut self, cx: &mut Cx<'_, Msg>) {
        cx.hide_window();
        // The pinned toolkit's host owns the EventLoopBuilder and does not expose with_msg_hook.
        // Guard the consent thread before showing a prompt. Start the contrast watcher here
        // so its separate thread is guarded too; the host supplies its actual wake after start.
        // Keep the host's AccessKit adapter alive for the guarded window's lifetime: its
        // window-procedure swap at teardown would evict our subclass while the window is live.
        let Some((hwnd, filter)) = Self::hwnd(cx).and_then(|hwnd| {
            let mut guard = topwindow::ConsentCloseGuard::install(hwnd).ok()?;
            mdshared_ui::platform::watch_contrast(|| {});
            guard.protect_companion("mdshared-contrast").ok()?;
            Some((hwnd, guard))
        }) else {
            // Treat a missing filter like any other failure to create the toolkit window.
            cx.exit();
            return;
        };
        self.close_guard = Some(filter);
        self.desk.started(cx.proxy());
        self.desk.window(hwnd);
        cx.window().set_resizable(false);
        // The close box only: a dialog is not put away on the taskbar, where it could not be
        // drawn (review S8), and it has one size.
        cx.window().set_enabled_buttons(WindowButtons::CLOSE);
        self.retheme(cx);
        self.show(cx, None);
    }

    fn event(&mut self, cx: &mut Cx<'_, Msg>, event: Event) {
        let now = cx.now();
        match event {
            Event::PointerMove { x, y } => self.pointer_move(cx, x, y),
            Event::PointerLeave => {
                if self.hover.take().is_some() {
                    cx.request_redraw_all();
                }
            }
            Event::Press {
                x,
                y,
                button: Button::Left,
                ..
            } => self.press(cx, x, y),
            Event::Release {
                x,
                y,
                button: Button::Left,
            } => self.release(cx, x, y),
            Event::Wheel { dy, .. } => {
                if let Some(open) = self.open.as_mut() {
                    open.prompt.pointer_used();
                    let to = open.scroll - dy;
                    self.scroll_to(cx, to);
                }
            }
            Event::Key(press) => {
                let (Some(name), Some(open)) = (press.name, self.open.as_mut()) else {
                    return;
                };
                let did = open.prompt.key(&name, press.mods, press.repeat, now);
                self.did(cx, did);
            }
            // Every held press can be lost (AGENTS.md rule 3): winit on Windows sends no release
            // when the window loses the mouse in the middle of a press, so the host says so
            // after `Focus(false)`. The press, the thumb's grip and the pressed look all go; no
            // click comes of a release that follows, wherever it is.
            Event::PressLost { .. } | Event::Focus(false) => {
                self.let_go();
                cx.request_redraw_all();
            }
            Event::Focus(true) => cx.request_redraw_all(),
            Event::Scale(_) | Event::Resize { .. } => {
                if let Some(open) = self.open.as_mut() {
                    open.remeasure();
                }
                self.reveal_if_sized(cx);
                cx.request_redraw_all();
            }
            Event::Theme { .. } | Event::Contrast(_) => self.retheme(cx),
            Event::Wake(_) => {
                if self.hide && self.open.is_none() {
                    // The blank frame is on screen: nothing more is drawn until the next dialog.
                    self.hide = false;
                    cx.hide_window();
                    return;
                }
                // The button arms by the clock, and a first frame drawn before the window was
                // shown is drawn again now that it is.
                cx.request_redraw_all();
            }
            // Direct close (including Alt+F4 via the keyboard hook): Cancel. The custom close box
            // cancels through the pointer path; the taskbar's queued close is filtered.
            Event::CloseRequested => {
                let did = self.open.as_mut().map(|o| o.prompt.cancel());
                match did {
                    Some(did) => self.did(cx, did),
                    None => self.take_down(cx),
                }
            }
            Event::Action(request) => self.action(cx, a11y::request(request)),
            _ => {}
        }
    }

    fn draw(&mut self, cx: &mut Cx<'_, Msg>, p: &mut Painter, _damage: Rect) {
        let now = cx.now();
        let size = cx.size();
        let scale = cx.scale();
        // The rig's panic (S-F): in a frame of the dialog it names, once its time has come. The
        // window's panic hook takes it from here (`service::stop_on_panic`).
        #[cfg(feature = "rig-panic")]
        if let Some(open) = self.open.as_ref()
            && let Some(due) = self.rig_due(open)
            && now >= due
        {
            rig::panic_now(open.nth);
        }
        let Some(open) = self.open.as_mut() else {
            // Blank, so that nothing of the last dialog is in the window when it is hidden, nor
            // when it is next shown.
            p.fill(Rect::new(0.0, 0.0, size.0, size.1), self.look.pal.popup);
            self.hide = true;
            cx.wake_at(now);
            cx.accessibility_changed();
            return;
        };
        let visible = cx.window().is_visible().unwrap_or(true);
        let stale = open
            .metrics
            .as_ref()
            .is_none_or(|m| m.width != size.0 || m.scale != scale);
        if stale {
            if open.metrics.is_some() {
                // The rows moved: what was seen of a row not wholly seen is forgotten (review S-E).
                open.prompt.measured_again();
            }
            open.metrics = Some(measure(p, open.prompt.sheet(), size.0, scale));
        }
        let Some(m) = open.metrics.as_ref() else {
            return;
        };
        let lay = Layout::new(m, size, open.scroll);
        open.scroll = lay.scroll;
        let mut raise = false;
        if !visible {
            // The host draws the first frame before it shows the window: come back once it has.
            cx.wake_at(now);
        } else if open.prompt.opened_at().is_none() {
            if open.drawn {
                // On screen: a frame of this dialog was drawn for the visible window and
                // presented, and `now` was read after that. The delay of the button runs from
                // here, not from a frame that was still to be measured, drawn and presented
                // (review S5).
                open.prompt.opened(now);
            } else {
                // This frame is the first the window on screen gets: it is presented when this
                // call returns. Come back then.
                open.drawn = true;
                raise = true;
                cx.wake_at(now);
            }
        }
        // The end of the list and the parts of the rows in view: they count only once the dialog
        // is on screen, and start the delays of the end and of the attention rows (review S6, S-E).
        saw(&mut open.prompt, m, &lay, now);
        if let Some(at) = open.prompt.arms_at(now) {
            cx.wake_at(at);
        }
        open.prompt.tick(now);
        let frame = Frame {
            now,
            hover: self.hover,
            pressed: self.pressed,
        };
        draw(p, &self.look, &open.prompt, m, &lay, &frame);
        cx.set_no_resize(&[Rect::new(0.0, 0.0, size.0, size.1)]);
        if let Some(at) = open.prompt.opened_at() {
            self.desk
                .frame(open.id, p, now.saturating_duration_since(at).as_millis());
        }
        open.layout = Some(lay);
        if raise && let Some(hwnd) = Self::hwnd(cx) {
            topwindow::raise(hwnd);
        }
        // Up, and answerable, once it is on screen by the same measure as the delay.
        if open.prompt.opened_at().is_some() && !open.told {
            open.told = true;
            #[cfg(feature = "rig-panic")]
            {
                self.shown += 1;
                open.nth = self.shown;
            }
            self.desk.shown(open.id);
        }
        // The rig's panic comes in a frame: ask for one then.
        #[cfg(feature = "rig-panic")]
        if let Some(open) = self.open.as_ref()
            && let Some(due) = self.rig_due(open)
        {
            cx.wake_at(due);
        }
        cx.accessibility_changed();
    }

    fn message(&mut self, cx: &mut Cx<'_, Msg>, message: Msg) {
        match message {
            Msg::Show(id) => self.show(cx, Some(id)),
            Msg::Close(id) => {
                if self.open.as_ref().is_some_and(|o| o.id == id) {
                    self.take_down(cx);
                }
            }
            Msg::Quit => cx.exit(),
        }
    }

    fn accessibility(&mut self, cx: &mut Cx<'_, Msg>, tree: &mut Tree) -> a11y::accesskit::NodeId {
        let now = cx.now();
        let scale = cx.scale();
        match self.open.as_ref() {
            Some(Open {
                prompt,
                metrics: Some(m),
                layout: Some(lay),
                ..
            }) => access::build(tree, scale, prompt, m, lay, now),
            _ => access::build_empty(tree, cx.title(), scale),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// TK-1 review S2: the configuration the broker's window is made with carries the three
    /// files. The toolkit's `Config` has no getter; its `Debug` shows the fonts (`FixedFonts`
    /// prints its file count and families).
    #[test]
    fn the_window_draws_with_the_fixed_fonts() {
        let fonts = super::super::fonts::system().unwrap();
        let config = format!("{:?}", window_config(false, &fonts));
        assert!(
            config.contains(
                r#"fonts: Some(FixedFonts { files: 3, families: ["Segoe UI", "Segoe UI Symbol"] })"#
            ),
            "{config}"
        );
    }

    /// The Fable review's S7: a change of scale or size forgets what was seen of a row not yet
    /// wholly seen, as the event drops the metrics (the draw then finds none to compare).
    #[test]
    fn a_new_scale_forgets_the_parts_of_rows_seen_before_it() {
        use super::super::super::sheet::Block;
        use std::time::Instant;
        let fonts = super::super::fonts::system().unwrap();
        let sheet = Arc::new(Sheet {
            title: "Purge security prompt".into(),
            icon: super::super::super::view::Icon::Shield,
            instruction: "Move 1 leftover to quarantine?".into(),
            blocks: vec![
                Block::AttentionHeading("heading".into()),
                Block::Attention("one".into()),
            ],
            verification: Some("I reviewed the item".into()),
            approve: "Move 1 item to quarantine".into(),
            footer: "Code A1B2-C3D4".into(),
        });
        let mut gfx = Gfx::with_fonts(&fonts);
        let mut scratch = mdshared_text::Bitmap::new(1, 1);
        let m = measure(
            &mut Painter::new(&mut scratch, &mut gfx, 1.0),
            &sheet,
            WIDTH,
            1.0,
        );
        let mut open = Open {
            id: 1,
            prompt: Prompt::new(sheet),
            metrics: Some(m),
            layout: None,
            scroll: 0.0,
            drawn: true,
            told: false,
            #[cfg(feature = "rig-panic")]
            nth: 0,
        };
        let t0 = Instant::now();
        open.prompt.opened(t0);
        assert!(!open.prompt.saw_rows(&[(1, 0.0, 15.0, 30.0)], t0));
        open.remeasure();
        assert!(open.metrics.is_none());
        assert!(!open.prompt.saw_rows(&[(1, 15.0, 30.0, 30.0)], t0));
        assert_eq!(open.prompt.unread_lines(), vec![1]);
        // Without metrics (before the first frame) there is nothing to forget, and a second
        // event in a row forgets nothing new.
        open.remeasure();
        assert!(open.prompt.saw_rows(&[(1, 0.0, 30.0, 30.0)], t0));
        open.remeasure();
        assert!(open.prompt.read_all(), "a row read stays read");
    }
}
